// Somfy TaHoma and Connectivity Kit blinds and shutters over the local HTTPS API on port 8443.
// GET /setup/devices lists every paired device; the vault supplies the developer token.

const BLIND_RE = /(shutter|blind|curtain|screen|awning|shade)/i;

const spec = {
    id: "somfy-tahoma",
    name: "Somfy TaHoma",
    category: "hubs",
    summary: "Somfy io and RTS blinds and roller shutters through a local TaHoma hub.",
    capabilities: {
        lanHttp: {
            port: 8443,
            tls: { pinByHost: true },
            headers: { Authorization: "Bearer secret://token" },
        },
    },
    discovery: {
        probe: "/enduser-mobile-web/1/enduserAPI/setup/devices",
        targetsField: "hubs",
    },
    profiles: { blind: ["blind"] },
    fields: [
        {
            key: "hubs",
            label: "Hubs",
            kind: "group",
            required: true,
            items: [
                { key: "name", label: "Name", kind: "text", required: true },
                { key: "host", label: "Address", kind: "host", required: true },
                {
                    key: "tls_spki_pin",
                    label: "Hub public key (SHA-256)",
                    kind: "text",
                    help: "For a self-signed hub, enter its verified SPKI SHA-256 digest as 64 hex digits. Leave blank for public certificate authorities.",
                },
            ],
        },
        {
            key: "token",
            label: "Developer token",
            kind: "secret",
            required: true,
            help: "Turn on Developer Mode in your Somfy account, then create a local API token for your hub.",
        },
    ],
};

function identify(reply) {
    const list = reply.json();
    if (!Array.isArray(list)) return [];
    return list
        .filter((d) => d && d.deviceURL && d.controllableName && BLIND_RE.test(d.controllableName))
        .map((d) => ({
            id: wrath.deviceId(d.deviceURL),
            profile: "blind",
            name: d.label || d.deviceURL,
            data: { deviceURL: d.deviceURL },
        }));
}

function decodeState(dev, reply) {
    const list = reply.json();
    if (!Array.isArray(list)) return {};
    const item = list.find((d) => d && d.deviceURL === dev.data.deviceURL);
    if (!item || !Array.isArray(item.states)) return {};
    const value = (name) => item.states.find((s) => s.name === name)?.value;
    const closure = value("core:ClosureState");
    const openClosed = value("core:OpenClosedState");
    if (closure !== undefined) {
        const pct = Math.min(100, Math.max(0, Number(closure)));
        const position = Math.round(100 - pct) / 100;
        const state = position === 1 ? "open" : position === 0 ? "closed" : "stopped";
        return { blind: { state, position } };
    }
    if (openClosed === "open" || openClosed === "closed") return { blind: { state: openClosed } };
    return {};
}

function encodeCommand(dev, cmd) {
    if (cmd.trait !== "blind") return null;
    const p = cmd.payload || {};
    const pos = p.position !== undefined ? p.position : p.target_position;
    let command = null;
    if (pos !== undefined) {
        const clamped = Math.min(1, Math.max(0, Number(pos)));
        command = { name: "setClosure", parameters: [Math.round((1 - clamped) * 100)] };
    } else if (p.action === "open" || p.action === "close" || p.action === "stop") {
        command = { name: p.action, parameters: [] };
    }
    if (!command) return null;
    return {
        method: "POST",
        path: "/enduser-mobile-web/1/enduserAPI/exec/apply",
        body: { label: "Wrath", actions: [{ deviceURL: dev.data.deviceURL, commands: [command] }] },
    };
}

const run = wrath.definePollingIntegration({
    pollEveryMs: 15000,
    discover: async (inner, target) => {
        const reply = await inner.http.fetch({
            method: "GET",
            host: target.host,
            path: "/enduser-mobile-web/1/enduserAPI/setup/devices",
        });
        if (!reply.ok) throw new Error("somfy discovery failed");
        return identify(reply);
    },
    poll: (dev) => ({
        method: "GET",
        host: dev.host,
        path: "/enduser-mobile-web/1/enduserAPI/setup/devices",
    }),
    decode: (dev, reply) => decodeState(dev, reply),
    actuate: async (inner, dev, cmd) => {
        const request = encodeCommand(dev, cmd);
        if (!request) throw new Error("unsupported command");
        request.host = dev.host;
        const reply = await inner.http.fetch(request);
        if (!reply.ok) throw new Error("somfy command failed");
    },
});
