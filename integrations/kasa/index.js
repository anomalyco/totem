// TP-Link Kasa lights, smart plugs and power strips over the legacy local protocol.
// One encrypted message asks for both device identity and its current state.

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

function identify(reply, targets) {
    const info = decrypt(reply.bytes).system?.get_sysinfo;
    const id = info && (info.deviceId || info.mac);
    if (!id) return [];
    const target = targets.find(t => t.host === reply.host && t.name !== t.host);
    if (!info.children || info.children.length === 0) {
        const metered = (info.feature || "").includes("ENE");
        const profile = info.light_state || info.type === "IOT.SMARTBULB" ? "bulb"
            : info.brightness !== undefined ? "dimmer" : metered ? "metered" : "plug";
        const kind = profile === "metered" ? "plug" : profile;
        return [{
            id: target ? target.name + "-" + kind + "0" : id,
            profile,
            name: target?.name || info.alias,
        }];
    }
    return info.children.map((o, i) => ({
        id: target ? target.name + "-outlet" + i : o.id,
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
    const light = info.light_state || info;
    const on = outlet
        ? (info.children || []).find((o) => o.id === outlet)?.state
        : light.on_off ?? info.relay_state;
    const m = v.emeter?.get_realtime || {};
    const watts = m.power_mw !== undefined ? m.power_mw / 1000 : m.power;
    const kwh = m.total_wh !== undefined ? m.total_wh / 1000 : m.total;
    const facts = {};
    if (on !== undefined) facts.switch = { on: on === 1 };
    if (dev.profile === "bulb" || dev.profile === "dimmer") {
        if (light.brightness !== undefined) facts.brightness = { level: light.brightness / 100 };
        if (light.color_temp > 0) facts.color_temp = { kelvin: light.color_temp };
        else if (light.hue !== undefined && light.saturation !== undefined) {
            facts.color = { hue: light.hue, saturation: light.saturation / 100 };
        }
    }
    if (dev.profile === "metered") {
        if (watts !== undefined) facts.power = { watts };
        if (kwh !== undefined) facts.energy = { kwh };
    }
    return facts;
}

function command(dev, cmd) {
    const p = cmd.payload;
    if (dev.profile === "bulb") {
        const state = { on_off: p.on === false ? 0 : 1, transition_period: 0 };
        if (cmd.trait === "brightness") state.brightness = Math.round(p.level * 100);
        if (cmd.trait === "color_temp") state.color_temp = p.kelvin;
        if (cmd.trait === "color") {
            const hs = p.r === undefined ? p : wrath.rgbToHs(p);
            state.hue = Math.round(hs.hue) % 360;
            state.saturation = Math.round((hs.saturation ?? 1) * 100);
            state.color_temp = 0;
        }
        return ["smartlife.iot.smartbulb.lightingservice", "transition_light_state", state];
    }
    if (cmd.trait === "brightness" && dev.profile === "dimmer") {
        return ["smartlife.iot.dimmer", "set_brightness", { brightness: Math.round(p.level * 100) }];
    }
    if (cmd.trait !== "switch") throw new Error("unsupported command");
    return ["system", "set_relay_state", { state: p.on ? 1 : 0 }];
}

async function exchange(ctx, host, bytes, parse) {
    if (ctx.udp) return wrath.udpRequest(ctx, host, bytes, parse);
    await ctx.tcp.connect({ host });
    await ctx.tcp.send({ bytes });
    const response = await ctx.tcp.recv();
    await ctx.tcp.close();
    if (!response) throw new Error("Kasa connection closed");
    return parse({ host, bytes: response });
}

async function discover(ctx, target) {
    const devices = await exchange(ctx, target.host, encrypt(SYSINFO), reply => identify(reply, [target]));
    if (!devices.length) throw new Error("No device information");
    return devices.map(device => ({ ...device, id: wrath.deviceId(device.id) }));
}

// The host selects one transport at compile time. Both use the same codec.
export const spec = (() => {
    const useTcp = false;
    return {
        id: "kasa",
        name: "TP-Link Kasa",
        category: "energy",
        summary: "Kasa lights, smart plugs and power strips that answer on your own network.",
        capabilities: useTcp ? { tcp: { port: 9999, framing: "length_u32_be" } } : { udp: { port: 9999 } },
        discovery: { broadcast: !useTcp, targetsField: "devices" },
        fields: [{ key: "tcp", kind: "toggle", label: "Use TCP", help: "Enter each address when using TCP. Leave off for automatic discovery over UDP." }],
        profiles: {
            bulb: ["switch", "brightness", "color", "color_temp"],
            dimmer: ["switch", "brightness"],
            plug: ["switch"],
            metered: ["switch", "power", "energy"],
        },
    };
})();

export const run = wrath.definePollingIntegration({
    pollEveryMs: 10000,
    discover,
    discoverAll: spec.capabilities.udp ? ctx => wrath.discoverUdp(ctx, encrypt(SYSINFO), reply => identify(reply, ctx.targets)) : null,
    poll: (dev, ctx) => exchange(ctx, dev.host, encrypt(SYSINFO), reply => decodeState(dev, reply)),
    decode: (dev, facts) => facts,
    actuate: async (ctx, dev, cmd) => {
        const [service, method, params] = command(dev, cmd);
        const msg = { [service]: { [method]: params } };
        if (dev.data?.outlet) msg.context = { child_ids: [dev.data.outlet] };
        const bytes = encrypt(JSON.stringify(msg));
        const code = await exchange(ctx, dev.host, bytes, reply =>
            decrypt(reply.bytes)[service]?.[method]?.err_code);
        if (code !== 0) throw new Error("device refused");
    },
});
