// LAN Control protocol: https://app-h5.govee.com/user-manual/wlan-guide
export const spec = {
  id: "govee",
  name: "Govee LAN",
  category: "lights",
  summary: "Lights with LAN Control turned on in the Govee Home app.",
  capabilities: { udp: { port: 4003 } },
  discovery: { broadcast: true, targetsField: "lights", every_secs: 300 },
  profiles: { color: ["switch", "brightness", "color", "color_temp"] },
  ranges: { kelvin: [2000, 9000] },
};

function frame(cmd, data = {}) {
  return JSON.stringify({ msg: { cmd, data } });
}

// Fixed-port replies arrive with the sender's IPv4 address in the first four bytes.
async function receive(ctx) {
  let { host, bytes } = await ctx.udp.recv();
  if (host === "127.0.0.1" && bytes[0] !== 123) {
    host = [bytes[0], bytes[1], bytes[2], bytes[3]].join(".");
    bytes = bytes.slice(4);
  }
  const { cmd, data } = JSON.parse(new TextDecoder().decode(bytes)).msg;
  return { host, cmd, data };
}

async function discoverAll(ctx) {
  const scan = frame("scan", { account_topic: "reserve" });
  if (ctx.udp.broadcast) await ctx.udp.broadcast({ bytes: scan });
  const names = new Map();
  for (const target of ctx.targets) {
    names.set(target.host, target.name);
    await ctx.udp.send({ host: target.host, bytes: scan });
  }
  const found = new Map();
  for (let i = 0; i < 256; i++) {
    let reply;
    try {
      reply = await receive(ctx);
    } catch (failure) {
      break;
    }
    const { host, cmd, data } = reply;
    if (cmd !== "scan" || !data?.device || !data.sku) continue;
    const id = wrath.deviceId(data.sku + "-" + data.device);
    found.set(id, { id, host, name: names.get(host) || data.sku, profile: "color" });
  }
  return [...found.values()];
}

async function poll(device, ctx) {
  await ctx.udp.send({ host: device.host, bytes: frame("devStatus") });
  for (let i = 0; i < 16; i++) {
    const { host, cmd, data } = await receive(ctx);
    if (host === device.host && cmd === "devStatus" && data && typeof data === "object") return data;
  }
  throw new Error("No status from this light");
}

function decode(device, state) {
  const facts = wrath.lightReadings(state.brightness, state.colorTemInKelvin, state.color);
  if (facts.color_temp) delete facts.color;
  if (state.onOff === 0 || state.onOff === 1) facts.switch = { on: state.onOff === 1 };
  if (!Object.keys(facts).length) throw Error("No valid light readings");
  return facts;
}

function command(cmd) {
  const p = cmd.payload;
  switch (cmd.trait) {
    case "switch": return frame("turn", { value: p.on ? 1 : 0 });
    case "brightness": return frame("brightness", { value: Math.max(1, Math.round(p.level * 100)) });
    case "color_temp": return frame("colorwc", { color: { r: 0, g: 0, b: 0 }, colorTemInKelvin: p.kelvin });
    case "color": {
      const color = p.r !== undefined ? { r: p.r, g: p.g, b: p.b } : wrath.hsToRgb(p.hue, p.saturation ?? 1);
      return frame("colorwc", { color, colorTemInKelvin: 0 });
    }
    default: throw new Error("Unsupported command");
  }
}

export const run = wrath.definePollingIntegration({
  pollEveryMs: 5000,
  discoverAll, poll, decode,
  actuate: (ctx, device, cmd) => ctx.udp.send({ host: device.host, bytes: command(cmd) }),
});
