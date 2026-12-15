// Schlage Encode Wi-Fi locks through the Allegion cloud API.
// One list request reads every lock. Only writes address an individual device.

const deviceId = (id) => typeof id === "string" && /^[a-zA-Z0-9_:+/=-]{1,128}$/.test(id);

function locks(reply) {
    const rows = reply.json();
    return Array.isArray(rows) ? rows.slice(0, 256) : [];
}

export const spec = {
    id: "schlage",
    name: "Schlage Encode",
    category: "security",
    summary: "Read battery level and lock or unlock Schlage Encode Wi-Fi locks.",
    capabilities: {
        cloudHttp: {
            baseUrl: "https://api.allegion.yonomi.cloud",
            headers: { "x-api-key": "secret://api_key" },
            auth: { scheme: "bearer", secret: "secret://access_token" },
        },
    },
    discovery: { probe: "/v1/devices?archetype=lock", every_secs: 900 },
    profiles: { lock: ["lock", "battery"] },
    fields: [
        { key: "access_token", label: "Access token", kind: "secret", required: true },
        { key: "api_key", label: "Allegion API key", kind: "secret", required: true },
    ],
};

export const run = wrath.definePollingIntegration({
    pollEveryMs: 60000,
    discover: async (ctx) => {
        const reply = await ctx.http.fetch({
            path: "/v1/devices",
            query: { archetype: "lock" },
        });
        if (!reply.ok) throw new Error("discovery failed");
        const found = [];
        for (const lock of locks(reply)) {
            if (!deviceId(lock?.deviceId) || !lock.attributes) continue;
            const record = {
                id: wrath.deviceId(lock.deviceId),
                profile: "lock",
                data: { deviceId: lock.deviceId },
            };
            if (typeof lock.name === "string") record.name = lock.name.slice(0, 128);
            found.push(record);
        }
        return found;
    },
    poll: () => ({
        path: "/v1/devices",
        query: { archetype: "lock" },
    }),
    decode: (dev, reply) => {
        const a = locks(reply).find((lock) => lock?.deviceId === dev.data.deviceId)?.attributes;
        const facts = {};
        if (!a) return facts;
        const raw = a.lockState;
        const level = a.batteryLevel;
        const state = typeof raw === "string"
            ? raw.toLowerCase()
            : Number.isInteger(raw)
                ? ["unlocked", "locked", "jammed"][raw]
                : undefined;
        if (["locked", "unlocked", "jammed"].includes(state)) {
            facts.lock = { locked: state === "locked", state };
        }
        if (Number.isFinite(level) && level >= 0 && level <= 100) {
            facts.battery = { level };
        }
        return facts;
    },
    actuate: async (ctx, dev, cmd) => {
        const locked = cmd.payload?.locked;
        const id = dev.data?.deviceId;
        if (cmd.trait !== "lock" || typeof locked !== "boolean" || !deviceId(id)) {
            throw new Error("unsupported command");
        }
        const reply = await ctx.http.fetch({
            method: "PUT",
            path: "/v1/devices/" + encodeURIComponent(id),
            body: { attributes: { lockState: locked ? 1 : 0 } },
        });
        if (!reply.ok) throw new Error("write failed");
    },
});
