// August and Yale Wi-Fi locks over the August cloud API.
// The account lists locks by ID. Each lock's detail reply carries the bolt, DoorSense and battery.

const lockId = (id) => typeof id === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(id);

export const spec = {
    id: "august-yale",
    name: "August and Yale Access",
    category: "security",
    summary: "Check Wi-Fi locks, DoorSense and battery level, and lock or unlock a door.",
    capabilities: {
        cloudHttp: {
            baseUrl: "https://api-production.august.com",
            headers: {
                "x-august-access-token": "secret://access_token",
                "x-august-api-key": "secret://api_key",
                "Accept-Version": "0.0.1",
            },
        },
    },
    discovery: { probe: "/users/locks/mine", every_secs: 900 },
    profiles: { lock: ["lock", "contact", "battery"] },
    fields: [
        { key: "access_token", label: "Access token", kind: "secret", required: true },
        { key: "api_key", label: "August API key", kind: "secret", required: true },
    ],
};

export const run = wrath.definePollingIntegration({
    pollEveryMs: 60000,
    discover: async (ctx) => {
        const reply = await ctx.http.fetch({ path: "/users/locks/mine" });
        if (!reply.ok) throw new Error("discovery failed");
        const locks = reply.json();
        if (!locks || typeof locks !== "object" || Array.isArray(locks)) return [];
        const found = [];
        for (const id of Object.keys(locks).slice(0, 256)) {
            const name = locks[id]?.LockName;
            if (lockId(id) && typeof name === "string") {
                found.push({
                    id: wrath.deviceId(id),
                    profile: "lock",
                    name: name.slice(0, 128),
                    data: { lockId: id },
                });
            }
        }
        return found;
    },
    poll: (dev) => {
        const id = dev.data?.lockId;
        if (!lockId(id)) throw new Error("invalid lock id");
        return { path: "/locks/" + id };
    },
    decode: (dev, reply) => {
        const lock = reply.json();
        const facts = {};
        if (!lock || (lock.LockID !== undefined && lock.LockID !== dev.data.lockId)) {
            return facts;
        }
        const status = lock.LockStatus;
        if (status && status.valid !== false) {
            const state = status.status;
            const door = status.doorState;
            if (["locked", "unlocked", "jammed"].includes(state)) {
                facts.lock = { locked: state === "locked", state };
            }
            if (door === "open" || door === "closed") {
                facts.contact = { open: door === "open" };
            }
        }
        const charge = lock.battery;
        if (Number.isFinite(charge) && charge >= 0 && charge <= 1) {
            facts.battery = { level: Math.round(charge * 100) };
        }
        return facts;
    },
    actuate: async (ctx, dev, cmd) => {
        const locked = cmd.payload?.locked;
        const id = dev.data?.lockId;
        if (cmd.trait !== "lock" || typeof locked !== "boolean" || !lockId(id)) {
            throw new Error("unsupported command");
        }
        const reply = await ctx.http.fetch({
            method: "PUT",
            path: "/remoteoperate/" + id + (locked ? "/lock" : "/unlock"),
        });
        if (!reply.ok) throw new Error("write failed");
    },
});
