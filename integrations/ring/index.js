// Ring publishes no API. This follows public descriptions of what its own app asks its cloud:
// https://github.com/dgreif/ring/wiki and https://python-ring-doorbell.readthedocs.io
const RING_MS = 120000, MOTION_MS = 60000;

const spec = {
    id: "ring",
    name: "Ring",
    category: "security",
    summary: "Button presses, motion and battery levels from Ring devices.",
    capabilities: {
        cloudHttp: {
            baseUrl: "https://api.ring.com",
            headers: {
                hardware_id: "secret://hardware_id",
                "User-Agent": "android:com.ringapp",
            },
            auth: {
                scheme: "oauth2",
                tokenUrl: "https://oauth.ring.com/oauth/token",
                tokenAuth: "body",
                clientId: "ring_official_android",
                secret: "secret://refresh_token",
            },
        },
    },
    discovery: { probe: "/clients_api/ring_devices", every_secs: 900 },
    profiles: { doorbell: ["button", "motion", "battery"] },
    fields: [
        {
            key: "refresh_token",
            label: "Refresh token",
            kind: "secret",
            required: true,
            help: "Raw refresh token for your Ring account (if you used ring-auth-cli, base64-decode its output and paste the rt field, not the whole string). Ring replaces it on every use, so do not reuse it elsewhere.",
        },
        {
            key: "hardware_id",
            label: "Hardware ID",
            kind: "secret",
            required: true,
            help: "The device ID paired with that refresh token (the hid field if you used ring-auth-cli).",
        },
    ],
};

function identify(reply) {
    const body = reply.json(), found = [];
    for (const bell of [...(body.doorbots || []), ...(body.authorized_doorbots || [])]) {
        if (!bell || !/^[0-9]+$/.test(String(bell.id))) continue;
        const level = bell.battery_life == null ? NaN : Number(bell.battery_life);
        const data = { id: String(bell.id), online: bell.alerts?.connection !== "offline" };
        if (!data.online) data.since = Date.now();
        if (Number.isFinite(level)) data.battery = Math.min(100, Math.max(0, level));
        found.push({
            id: wrath.deviceId(bell.id),
            profile: "doorbell",
            name: bell.description || String(bell.id),
            data,
        });
    }
    return found;
}

function pollRequest(dev) {
    const raw = dev.data.id || dev.id;
    return { path: "/clients_api/doorbots/" + raw + "/history", query: { limit: "10" } };
}

async function decodeState(ctx, published, dev, reply) {
    const events = reply.json();
    if (!Array.isArray(events)) return {};
    const data = dev.data || {}, now = Date.now();
    const at = (e) => (e && e.id != null ? Date.parse(e.created_at) : NaN);
    const recent = (e, kind, window) => e && e.kind === kind && now - at(e) >= 0 && now - at(e) < window;
    const rings = events.filter((e) => recent(e, "ding", RING_MS)).reverse();
    if (rings.length) {
        if (!published.has(dev.id)) {
            const saved = await ctx.kv.get("published:" + dev.id);
            published.set(dev.id, Array.isArray(saved) ? saved.map(String) : []);
        }
        const known = published.get(dev.id);
        let changed = false;
        for (const e of rings) {
            const key = String(e.id);
            if (known.includes(key)) continue;
            await ctx.bus.emit(dev.id, "button", { action: "press" });
            known.push(key);
            changed = true;
        }
        if (changed) {
            while (known.length > 64) known.shift();
            await ctx.kv.set("published:" + dev.id, known);
        }
    }
    const facts = {};
    const back = events.some((e) => at(e) > data.since && at(e) <= now);
    if (data.online === false && !back) throw new Error("doorbell offline");
    facts.motion = { detected: events.some((e) => recent(e, "motion", MOTION_MS)) };
    if (data.battery !== undefined) facts.battery = { level: data.battery };
    return facts;
}

const run = (ctx) => {
    const published = new Map();
    return wrath.definePollingIntegration({
        pollEveryMs: 20000,
        discover: async (inner) => {
            const reply = await inner.http.fetch({ method: "GET", path: "/clients_api/ring_devices" });
            if (!reply.ok) throw new Error("ring discovery failed");
            return identify(reply);
        },
        poll: (dev) => pollRequest(dev),
        decode: (dev, reply) => decodeState(ctx, published, dev, reply),
    })(ctx);
};
