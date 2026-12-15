// A gate's own command list says how to run it: the numbers differ between control boards,
// so none is assumed, and a device that does not name all three commands is left out.
const NAMES = { opentotal: "open", close: "close", stop: "stop" };
// States[].Data of CommandId 1 is [phase, percent]; 18 and 19 stand part way open.
const PHASES = { 16: "open", 17: "closed", 18: "stopped", 19: "stopped", 32: "opening", 33: "closing" };
const whole = (n) => Number.isSafeInteger(n) && n >= 0;

function usable(commands) {
    const ids = commands ? Object.values(NAMES).map((action) => commands[action]) : [];
    return ids.length === 3 && ids.every(whole) && new Set(ids).size === 3;
}

function commandsOf(data) {
    const commands = {};
    for (const command of (data && data.Commands) || []) {
        const action = NAMES[String(command.Name).trim().toLowerCase()];
        if (!action) continue;
        if (!whole(command.Id) || commands[action] !== undefined) return null;
        commands[action] = command.Id;
    }
    return usable(commands) ? commands : null;
}

const spec = {
    id: "came-connect",
    name: "CAME Connect",
    category: "security",
    summary: "Check and control gates through your CAME Connect account.",
    capabilities: {
        cloudHttp: {
            baseUrl: "https://app.cameconnect.net",
            auth: {
                scheme: "oauth2",
                tokenAuth: "basic",
                tokenUrl: "https://app.cameconnect.net/api/oauth/token",
                authCodeUrl: "https://app.cameconnect.net/api/oauth/auth-code",
                redirectUri: "https://www.cameconnect.net/role",
                clientId: "field://client_id",
                clientSecret: "secret://client_secret",
                username: "field://username",
                password: "secret://password",
            },
        },
    },
    discovery: { probe: "/api/sites", every_secs: 900 },
    profiles: { gate: ["cover"] },
    fields: [
        { key: "client_id", label: "Client ID", kind: "text", required: true },
        { key: "client_secret", label: "Client secret", kind: "secret", required: true },
        { key: "username", label: "CAME Connect username", kind: "text", required: true },
        { key: "password", label: "CAME Connect password", kind: "secret", required: true },
    ],
};

async function discover(ctx) {
    const reply = await ctx.http.fetch({ method: "GET", path: "/api/sites" });
    if (!reply.ok) throw new Error("came discovery failed");
    const data = reply.json().Data;
    if (!Array.isArray(data)) return [];
    const found = [];
    for (const site of data) {
        for (const device of site.Devices || []) {
            if (!whole(device.Id)) continue;
            const ask = await ctx.http.fetch({
                method: "GET",
                path: "/api/automations/" + device.Id + "/commands",
                query: { language: "en-US" },
            });
            if (!ask.ok) continue;
            const commands = commandsOf(ask.json().Data);
            if (!commands) continue;
            found.push({
                id: wrath.deviceId(device.Id),
                profile: "gate",
                name: device.Name || site.Name || String(device.Id),
                data: { id: String(device.Id), commands },
            });
        }
    }
    return found;
}

function pollRequest(dev) {
    const raw = dev.data.id || dev.id;
    return { path: "/api/devicestatus", query: { devices: "[" + raw + "]" } };
}

function decodeState(dev, reply) {
    const rows = reply.json().Data;
    const raw = dev.data.id || dev.id;
    const row = Array.isArray(rows) && rows.find((d) => String(d.Id) === raw);
    if (!row) return {};
    if (row.Online === false) throw new Error("gate offline");
    const entry = (row.States || []).find((s) => s && s.CommandId === 1);
    const [phase, percent] = entry && Array.isArray(entry.Data) ? entry.Data : [];
    const state = PHASES[phase];
    if (!state) return {};
    const cover = { state };
    if (state === "closed") cover.position = 0;
    else if (state === "open") cover.position = 1;
    else if (Number.isFinite(percent) && percent >= 0 && percent <= 100) cover.position = percent / 100;
    return { cover };
}

function encodeCommand(dev, cmd) {
    if (cmd.trait !== "cover" || dev.profile !== "gate" || cmd.payload.position !== undefined) return null;
    const commands = dev.data && dev.data.commands;
    if (!usable(commands) || !Object.hasOwn(commands, cmd.payload.action)) return null;
    const raw = dev.data.id || dev.id;
    return {
        method: "POST",
        path: "/api/automations/" + raw + "/commands/" + commands[cmd.payload.action],
    };
}

const run = wrath.definePollingIntegration({
    pollEveryMs: 30000,
    discover: (ctx) => discover(ctx),
    poll: (dev) => pollRequest(dev),
    decode: (dev, reply) => decodeState(dev, reply),
    actuate: async (ctx, dev, cmd) => {
        const request = encodeCommand(dev, cmd);
        if (!request) throw new Error("unsupported command");
        const reply = await ctx.http.fetch(request);
        if (!reply.ok) throw new Error("came command failed");
    },
});
