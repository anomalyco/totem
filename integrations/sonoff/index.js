// eWeLink DIY protocol: https://sonoff.tech/diy-developer/
export const spec = {
  id: "sonoff", name: "Sonoff", category: "lights",
  summary: "Switches, dimmers and plugs in LAN or DIY mode.",
  capabilities: { lanHttp: { port: 8081, auth: { scheme: "encryptedcbc", secret: "key" } } },
  discovery: { targetsField: "devices", every_secs: 60 },
  profiles: {
    relay: ["switch", "power", "temperature", "humidity"],
    dimmer: ["switch", "brightness", "power", "temperature", "humidity"],
    outlet: ["outlet", "power", "temperature", "humidity"],
  },
  fields: [
    { key: "devices", label: "Devices", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "device_id", label: "Device ID", kind: "text", required: true },
      { key: "dimmer", label: "Dimmer", kind: "toggle" },
    ] },
    { key: "key", label: "Device key", kind: "secret", help: "For encrypted LAN mode. Leave empty for DIY mode." },
  ],
};

async function request(ctx, host, method, data) {
  const deviceid = ctx.settings.devices.find(d => d.host === host)?.device_id;
  if (!deviceid || !/^[a-zA-Z0-9._-]{1,96}$/.test(deviceid)) throw Error("Invalid device ID");
  const reply = await ctx.http.fetch({ host, path: "/zeroconf/" + method, method: "POST", body: { deviceid, data } });
  if (!reply.ok) throw Error("No response");
  const result = reply.json();
  if (!result || (result.error !== undefined && result.error !== 0)) throw Error("Device refused request");
  return result.data;
}

let latest;
async function read(ctx, host, confirming) {
  if (!confirming && latest && latest.host === host && ctx.clock.now() < latest.until) return latest.data;
  const data = await request(ctx, host, "info", {});
  if (!data || typeof data !== "object" || data.online === false) throw Error("Missing device information");
  latest = { host, data, until: ctx.clock.now() + 800 };
  return data;
}

async function discover(ctx, target) {
  let info;
  try {
    info = await read(ctx, target.host);
  } catch (failure) {
    if (latest) throw failure;
  }
  if (Array.isArray(info?.switches)) {
    const found = [];
    const seen = new Set();
    for (const [i, item] of info.switches.entries()) {
      const n = item?.outlet ?? i;
      if (!Number.isInteger(n) || n < 0 || n > 3 || seen.has(n)) continue;
      seen.add(n);
      found.push({ id: wrath.deviceId(target.name + "-outlet" + n), name: target.name + " " + (n + 1), profile: "outlet", data: { n } });
    }
    return found;
  }
  const dimmer = ctx.settings.devices.find(d => d.host === target.host)?.dimmer || info?.brightness !== undefined;
  return [{ id: wrath.deviceId(target.name + "-switch0"), name: target.name, profile: dimmer ? "dimmer" : "relay" }];
}

function number(raw, low, high) {
  if (typeof raw === "string" && raw.trim()) raw = Number(raw);
  return Number.isFinite(raw) && raw >= low && raw <= high ? raw : undefined;
}

function decode(device, info) {
  const facts = {};
  const n = device.data?.n;
  const row = n === undefined ? info : info.switches?.find((s, i) => (s?.outlet ?? i) === n);
  const state = String(row?.switch).toLowerCase();
  if (["on", "off", "1", "0", "true", "false"].includes(state)) {
    facts[n === undefined ? "switch" : "outlet"] = { on: ["on", "1", "true"].includes(state) };
  }
  const brightness = number(info.brightness, 0, 100);
  if (device.profile === "dimmer" && brightness !== undefined) facts.brightness = { level: Math.round(brightness) / 100 };
  if (!n) {
    const watts = number(info.power, 0, 100000);
    const volts = number(info.voltage, 0, 1000);
    const amps = number(info.current, 0, 1000);
    const celsius = number(info.temperature, -60, 125);
    const percent = number(info.humidity, 0, 100);
    if (watts !== undefined) {
      facts.power = { watts };
      if (volts !== undefined) facts.power.volts = volts;
      if (amps !== undefined) facts.power.amps = amps;
    }
    if (celsius !== undefined) facts.temperature = { celsius };
    if (percent !== undefined) facts.humidity = { percent };
  }
  if (!Object.keys(facts).length) throw Error("No readings");
  return facts;
}

async function actuate(ctx, device, cmd) {
  const p = cmd.payload;
  if (cmd.trait === "brightness" && Number.isFinite(p.level)) {
    return request(ctx, device.host, "dimmable", { switch: "on", brightness: Math.round(p.level * 100) });
  }
  if (typeof p.on !== "boolean") throw Error("Expected a switch state");
  const value = p.on ? "on" : "off";
  if (cmd.trait === "switch") return request(ctx, device.host, "switch", { switch: value });
  if (cmd.trait === "outlet") return request(ctx, device.host, "switches", { switches: [{ outlet: device.data.n, switch: value }] });
  throw Error("Unknown control");
}

const devices = wrath.definePollingIntegration({
  pollEveryMs: 15000, downAfter: 1, authoritative: true, discover,
  poll: (device, ctx, confirming) => read(ctx, device.host, confirming), decode, actuate,
});

export async function run(ctx) {
  await devices(ctx);
}
