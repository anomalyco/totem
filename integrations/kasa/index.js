// TP-Link Kasa smart plugs and power strips over the legacy local protocol.
// One encrypted datagram asks for both device identity and its current state.

const SYSINFO = '{"system":{"get_sysinfo":{}},"emeter":{"get_realtime":{}}}';

function encrypt(text) {
    let key = 171;
    return new TextEncoder().encode(text).map((b) => (key ^= b));
}

function decrypt(bytes) {
    let key = 171;
    const plain = bytes.map((b) => {
        const p = key ^ b;
        key = b;
        return p;
    });
    return JSON.parse(new TextDecoder().decode(plain));
}

function identify(reply) {
    const info = decrypt(reply.bytes).system?.get_sysinfo;
    const id = info && (info.deviceId || info.mac);
    if (!id) return [];
    if (!info.children || info.children.length === 0) {
        const metered = (info.feature || "").includes("ENE");
        return [{
            id,
            profile: metered ? "metered" : "plug",
            name: info.alias,
        }];
    }
    return info.children.map((o) => ({
        id: o.id,
        profile: "plug",
        name: o.alias,
        data: { outlet: o.id },
    }));
}

function decodeState(dev, reply) {
    const v = decrypt(reply.bytes);
    const info = v.system?.get_sysinfo;
    if (!info) return null;
    const outlet = dev.data?.outlet;
    const on = outlet
        ? (info.children || []).find((o) => o.id === outlet)?.state
        : info.relay_state;
    const m = v.emeter?.get_realtime || {};
    const watts = m.power_mw !== undefined ? m.power_mw / 1000 : m.power;
    const kwh = m.total_wh !== undefined ? m.total_wh / 1000 : m.total;
    const facts = {};
    if (on !== undefined) facts.switch = { on: on === 1 };
    if (dev.profile === "metered") {
        if (watts !== undefined) facts.power = { watts };
        if (kwh !== undefined) facts.energy = { kwh };
    }
    return facts;
}

function encodeCommand(dev, cmd) {
    if (cmd.trait !== "switch") return null;
    const on = cmd.payload?.on;
    if (typeof on !== "boolean") return null;
    const msg = { system: { set_relay_state: { state: on ? 1 : 0 } } };
    if (dev.data?.outlet) msg.context = { child_ids: [dev.data.outlet] };
    return encrypt(JSON.stringify(msg));
}

export const spec = {
    id: "kasa",
    name: "TP-Link Kasa",
    category: "energy",
    summary: "Kasa smart plugs and power strips that answer on your own network.",
    capabilities: { udp: { port: 9999 } },
    discovery: { broadcast: true, targetsField: "devices" },
    profiles: {
        plug: ["switch"],
        metered: ["switch", "power", "energy"],
    },
};

export const run = wrath.definePollingIntegration({
    pollEveryMs: 10000,
    discoverAll: ctx => wrath.discoverUdp(ctx, encrypt(SYSINFO), identify),
    poll: (dev, ctx) => wrath.udpRequest(ctx, dev.host, encrypt(SYSINFO), reply => decodeState(dev, reply)),
    decode: (dev, facts) => facts,
    actuate: async (ctx, dev, cmd) => {
        const bytes = encodeCommand(dev, cmd);
        if (!bytes) throw new Error("unsupported command");
        const code = await wrath.udpRequest(ctx, dev.host, bytes, reply =>
            decrypt(reply.bytes).system?.set_relay_state?.err_code);
        if (code !== 0) throw new Error("device refused");
    },
});
