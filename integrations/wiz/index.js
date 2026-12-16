// WiZ lights and plugs: JSON datagrams on UDP port 38899.
// getSystemConfig says what a device is, getPilot what it is doing, setPilot changes it.

export const spec = {
  id: "wiz",
  name: "WiZ",
  category: "lights",
  summary: "Wi-Fi bulbs and plugs that answer on your own network.",
  capabilities: { udp: { port: 38899 } },
  discovery: {
    probe: '{"method":"getSystemConfig","params":{}}',
    broadcast: true,
    targetsField: "lights",
    every_secs: 300,
  },
  profiles: {
    plug: ["switch"],
    dimmable: ["switch", "brightness"],
    tunable: ["switch", "brightness", "color_temp"],
    color: ["switch", "brightness", "color", "color_temp"],
  },
  ranges: { kelvin: [2200, 6500] },
};

// ESP10_SOCKET_06 is a plug, ESP01_SHDW_01 dims, ESP05_SHTW_21 also tunes white and
// ESP01_SHRGB_03 does colour. Unknown means colour: the bulb refuses what it lacks.
function profileFor(module) {
  const m = String(module || "").toUpperCase();
  if (m.includes("SOCK") || m.includes("SHSW")) return "plug";
  if (m.includes("RGB")) return "color";
  if (m.includes("SHTW") || m.includes("_TW")) return "tunable";
  if (m.includes("SHDW") || m.includes("_DW")) return "dimmable";
  return "color";
}

function decodeState(device, r) {
  const supported = spec.profiles[device.profile];
  const facts = wrath.lightReadings(
    supported.includes("brightness") ? (r.state === false ? 0 : r.dimming) : undefined,
    supported.includes("color_temp") ? r.temp : undefined,
    supported.includes("color") ? r : undefined,
  );
  if (typeof r.state === "boolean") facts.switch = { on: r.state };
  if (facts.color) {
    facts.color.hue = Math.round(facts.color.hue * 10) / 10;
    facts.color.saturation = Math.round(facts.color.saturation * 1000) / 1000;
  }
  return facts;
}

// WiZ dims from 10 to 100 percent; the read-back says where it landed.
function encodeCommand(cmd) {
  const p = cmd.payload || {};
  const params = {
    switch: () => ({ state: p.on }),
    brightness: () => p.level <= 0 ? { state: false } : ({ state: true, dimming: Math.min(100, Math.max(10, Math.round(p.level * 100))) }),
    color_temp: () => ({ state: true, temp: p.kelvin }),
    color: () => ({ state: true, ...(p.r !== undefined ? { r: p.r, g: p.g, b: p.b } : wrath.hsToRgb(p.hue, p.saturation ?? 1)) }),
  }[cmd.trait];
  return params ? { method: "setPilot", params: params() } : null;
}

function decode(reply) {
  return JSON.parse(new TextDecoder().decode(reply.bytes));
}

export const run = wrath.definePollingIntegration({
  pollEveryMs: 5000,
  discoverAll: ctx => wrath.discoverUdp(ctx, spec.discovery.probe, reply => {
    const r = decode(reply).result;
    if (!r?.mac || !r.moduleName) return [];
    const profile = profileFor(r.moduleName);
    const named = ctx.targets.find(t => t.host === reply.host && t.name && t.name !== t.host);
    const id = named ? named.name : (profile === "plug" ? "plug-" : "light-") + r.mac;
    return [{ id, profile }];
  }),
  poll: (device, ctx) => wrath.udpRequest(ctx, device.host, '{"method":"getPilot","params":{}}', reply => {
    const message = decode(reply);
    return message?.method === "getPilot" && message.result ? message.result : null;
  }),
  decode: decodeState,
  actuate: async (ctx, device, cmd) => {
    const request = encodeCommand(cmd);
    if (!request) throw new Error("unsupported command");
    await ctx.udp.send({ host: device.host, bytes: JSON.stringify(request) });
  },
});
