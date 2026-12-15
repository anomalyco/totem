// Nuki smart locks through a Nuki Bridge's local HTTP API.
// /list answers for every lock paired with the bridge. The hub adds the bridge token to each call.

const STATES = {
    1: [true, "locked"],
    2: [true, "unlocking"],
    3: [false, "unlocked"],
    4: [false, "locking"],
    5: [false, "unlocked"],
    6: [false, "unlocked"],
    7: [false, "unlocked"],
    254: [false, "jammed"],
};

export const spec = {
    id: "nuki",
    name: "Nuki",
    category: "security",
    summary: "Nuki smart locks, through the Nuki Bridge on your own network.",
    capabilities: {
        lanHttp: {
            port: 8080,
            query: { token: "secret://token" },
            cleartext: true,
        },
    },
    discovery: { probe: "/list", targetsField: "bridges" },
    profiles: { lock: ["lock", "battery"] },
    fields: [{
        key: "token",
        label: "Bridge token",
        kind: "secret",
        required: true,
        help: "In the Nuki app: Manage Bridge, turn on the HTTP API and copy the token it shows.",
    }],
};

export const run = wrath.definePollingIntegration({
    pollEveryMs: 30000,
    discover: async (ctx, target) => {
        const reply = await ctx.http.fetch({ host: target.host, path: "/list" });
        if (!reply.ok) throw new Error("discovery failed");
        const list = reply.json();
        if (!Array.isArray(list)) return [];
        const found = [];
        for (const l of list) {
            if (!l || l.nukiId === undefined) continue;
            const record = {
                id: wrath.deviceId("nuki-" + l.nukiId),
                profile: "lock",
                data: { nukiId: l.nukiId, deviceType: l.deviceType ?? 0 },
            };
            if (typeof l.name === "string") record.name = l.name;
            found.push(record);
        }
        return found;
    },
    poll: (dev) => ({ host: dev.host, path: "/list" }),
    decode: (dev, reply) => {
        const list = reply.json();
        const lock = Array.isArray(list)
            ? list.find((l) => l?.nukiId === dev.data.nukiId)
            : undefined;
        const s = lock?.lastKnownState;
        if (!s || !STATES[s.state]) return {};
        const [locked, state] = STATES[s.state];
        const facts = { lock: { locked, state } };
        const level = s.batteryChargeState;
        if (Number.isFinite(level) && level >= 0 && level <= 100) {
            facts.battery = { level };
        }
        return facts;
    },
    actuate: async (ctx, dev, cmd) => {
        const locked = cmd.payload?.locked;
        if (cmd.trait !== "lock" || typeof locked !== "boolean") {
            throw new Error("unsupported command");
        }
        const { nukiId, deviceType } = dev.data;
        const reply = await ctx.http.fetch({
            host: dev.host,
            path: "/lockAction",
            query: {
                nukiId: String(nukiId),
                deviceType: String(deviceType),
                action: String(locked ? 2 : 1),
            },
        });
        if (!reply.ok) throw new Error("write failed");
    },
});
