// SunSpec Modbus: https://sunspec.org/sunspec-modbus-specifications/
// DSMR P1: https://www.netbeheernederland.nl/
export const spec = (() => {
  // Do not reformat: crates/wrath-daemon/src/plugins/bundled.rs rewrites these two lines verbatim per device.
  const transport = "https";
  const authenticated = true;
  const fields = [{ key: "devices", label: "Meters", kind: "group", required: true, items: [
    { key: "name", label: "Name", kind: "text", required: true },
    { key: "dialect", label: "Type", kind: "select", options: ["envoy", "sunspec", "dsmr"], required: true },
    { key: "transport", label: "Connection", kind: "select", options: ["tcp", "mqtt"] },
    { key: "host", label: "Address", kind: "host" },
    { key: "port", label: "Port", kind: "number" },
    { key: "topic", label: "MQTT topic", kind: "text" },
    { key: "scheme", label: "Envoy connection", kind: "select", options: ["https", "http"] },
    { key: "sunspec_base", label: "SunSpec base register", kind: "number" },
    { key: "unit_id", label: "Modbus unit", kind: "number" },
    { key: "meter_role", label: "Meter role", kind: "select", options: ["grid", "production", "consumption"] },
  ] }];
  if (authenticated && transport === "https") fields.push({ key: "token", label: "Envoy access token", kind: "secret" });
  return {
    id: "solar", name: "Solar and smart meters", category: "energy",
    summary: "Read production, consumption and grid use from an inverter or smart meter.",
    capabilities: transport === "https" ? { lanHttp: { port: 443, tls: true, auth: authenticated ? { scheme: "bearer", secret: "token" } : undefined } }
      : transport === "http" ? { lanHttp: { port: 80 } }
      : transport === "sunspec" ? { tcp: { port: 502, raw: true } }
      : { tcp: { port: 1502, framing: "newline" } },
    discovery: { targetsField: "devices", every_secs: 60 },
    profiles: { meter: ["power", "energy"], storage: ["power", "battery"] }, fields,
  };
})();

const roles = { production: "solar", "grid-import": "grid_import", "grid-export": "grid_export",
                "grid-net": "grid_net", battery: "battery_net" };
const round = n => Math.round(n * 1000) / 1000;
function record(out, channel, watts, wh, percent) {
  const facts = out[channel] ?? {};
  const role = roles[channel] ? { role: roles[channel] } : {};
  const signed = channel === "grid-net" || channel === "battery";
  if (Number.isFinite(watts) && Math.abs(watts) <= 1e7 && (signed || watts >= 0)) {
    facts.power = { watts: round(watts), ...role };
  }
  if (channel !== "battery" && Number.isFinite(wh) && wh >= 0 && wh <= 1e15) {
    facts.energy = { kwh: round(wh / 1000), cumulative: true, ...role };
  }
  if (channel === "battery" && Number.isFinite(percent) && percent >= 0 && percent <= 100) {
    facts.battery = { level: round(percent), percent: round(percent) };
    if (facts.power) Object.assign(facts.battery, { watts: facts.power.watts, charging: facts.power.watts > 0 });
  }
  if (Object.keys(facts).length) out[channel] = facts;
}

function meter(out, kind, watts, imported, exported) {
  if (kind === "net" || kind === "grid") {
    record(out, "grid-net", watts);
    record(out, "grid-import", Number.isFinite(watts) ? Math.max(0, watts) : undefined, imported);
    record(out, "grid-export", Number.isFinite(watts) ? Math.max(0, -watts) : undefined, exported);
  } else if (kind === "production" || kind === "consumption") {
    record(out, kind, watts, kind === "production" ? exported : imported);
  }
}

function envoy(production, meters) {
  const out = {};
  for (const key of ["production", "consumption", "storage"]) {
    const rows = production?.[key];
    for (const r of Array.isArray(rows) ? rows : [rows]) {
      if (!r || r.activeCount === 0) continue;
      const channel = key === "storage" ? "battery" : r.measurementType === "net-consumption" ? "grid-net" : key;
      record(out, channel, r.wNow, r.whLifetime, r.percentFull ?? r.soc);
    }
  }
  if (Array.isArray(meters)) {
    for (const r of meters.slice(0, 16)) {
      if (r) meter(out, String(r.meterType ?? r.type).toLowerCase(), r.activePower ?? r.wNow,
                   r.energyImported ?? r.whImported, r.energyExported ?? r.whExported);
    }
  }
  return out;
}

function telegram(lines) {
  if (!lines[0]?.startsWith("/") || !/^![0-9a-fA-F]{4}$/.test(lines[lines.length - 1])) throw Error("Incomplete telegram");
  const body = lines.slice(0, -1).join("\r\n") + "\r\n!";
  let crc = 0;
  for (let i = 0; i < body.length; i++) {
    crc ^= body.charCodeAt(i);
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xa001 : 0);
  }
  if (crc !== parseInt(lines[lines.length - 1].slice(1), 16)) throw Error("Checksum mismatch");
  const values = {};
  for (const line of lines) {
    const match = /^1-0:([12])\.([78])\.([012])\((\d+(?:\.\d+)?)\*(kWh?)\)$/.exec(line);
    if (match && match[5] === (match[2] === "7" ? "kW" : "kWh")) {
      values[match[1] + match[2] + match[3]] = Number(match[4]) * 1000;
    }
  }
  const out = {};
  for (const [id, key] of [["1", "grid-import"], ["2", "grid-export"]]) {
    const a = values[id + "81"], b = values[id + "82"];
    const wh = values[id + "80"] ?? (a !== undefined || b !== undefined ? (a ?? 0) + (b ?? 0) : undefined);
    record(out, key, values[id + "70"], wh);
  }
  return out;
}

async function dsmr(tcp) {
  const lines = [];
  let size = 0;
  for (let i = 0; i < 96; i++) {
    const bytes = await tcp.recv();
    if (!bytes || bytes.length > 256 || (size += bytes.length + 2) > 8192) break;
    const line = new TextDecoder().decode(bytes);
    if (line.startsWith("/")) lines.length = 0;
    if (lines.length || line.startsWith("/")) lines.push(line);
    if (lines.length && line.startsWith("!")) return telegram(lines);
  }
  throw Error("No complete telegram");
}

const word = (bytes, n) => bytes[n] * 256 + bytes[n + 1];
const signed = n => n >= 32768 ? n - 65536 : n;
function scaled(reg, index, sf, wide = false) {
  const value = wide ? reg[index] * 65536 + reg[index + 1] : signed(reg[index]);
  const scale = signed(reg[sf]);
  if (value === (wide ? 0xffffffff : -32768) || Math.abs(scale) > 10) return;
  return value * 10 ** scale;
}

async function sunspec(tcp, config) {
  const unit = config.unit_id ?? 1;
  let address = config.sunspec_base ?? 40000, seq = 0;
  if (!Number.isInteger(unit) || unit < 1 || unit > 247) throw Error("Invalid unit");
  async function read(start, count) {
    if (!Number.isInteger(start) || start < 0 || start + count > 65536 || ++seq > 40) throw Error("Invalid register range");
    await tcp.send({ bytes: new Uint8Array([0, seq, 0, 0, 0, 6, unit, 3, start >> 8, start & 255, 0, count]) });
    const h = await tcp.recv(9);
    if (word(h, 0) !== seq || word(h, 2) !== 0 || word(h, 4) !== count * 2 + 3 || h[6] !== unit
        || h[7] !== 3 || h[8] !== count * 2) throw Error("Invalid register reply");
    const bytes = await tcp.recv(count * 2);
    const regs = [];
    for (let i = 0; i < count; i++) regs.push(word(bytes, i * 2));
    return regs;
  }
  const signature = await read(address, 2);
  if (signature[0] !== 0x5375 || signature[1] !== 0x6e53) throw Error("Missing SunSpec signature");
  address += 2;
  const out = {};
  for (let i = 0; i < 32; i++) {
    const [id, length] = await read(address, 2);
    if (id === 65535) return out;
    if (!length || length === 65535) throw Error("Invalid model");
    if (id >= 101 && id <= 103 && length >= 37) {
      const regs = await read(address + 2, 37);
      record(out, "production", scaled(regs, 12, 13), scaled(regs, 22, 24, true));
    }
    if (id >= 201 && id <= 204 && length >= 53) {
      const regs = await read(address + 2, 53);
      meter(out, config.meter_role ?? "grid", scaled(regs, 16, 20), scaled(regs, 44, 52, true), scaled(regs, 36, 52, true));
    }
    address += length + 2;
  }
  throw Error("Too many models");
}

let latest;
async function read(ctx, host) {
  if (latest && latest.host === host && ctx.clock.now() < latest.until) return latest.out;
  const config = ctx.settings.devices.find(d => d.host === host);
  let out;
  if (config.dialect === "envoy") {
    const get = async path => {
      const reply = await ctx.http.fetch({ host, path });
      return reply.ok ? reply.json() : null;
    };
    out = envoy(await get("/production.json"), await get("/ivp/meters/readings"));
  } else {
    await ctx.tcp.connect({ host });
    try {
      out = config.dialect === "sunspec" ? await sunspec(ctx.tcp, config) : await dsmr(ctx.tcp);
    } finally {
      await ctx.tcp.close();
    }
  }
  if (!Object.keys(out).length) throw Error("No meter readings");
  latest = { host, out, until: ctx.clock.now() + 1000 };
  return out;
}

function decodeMqtt(bytes) {
  if (!bytes?.length) throw Error("Invalid telegram");
  const text = new TextDecoder().decode(bytes);
  const lines = text.replace(/\r\n$/, "").split("\r\n");
  if (lines.length > 96 || lines.some(line => line.length > 256)) throw Error("Invalid telegram");
  const out = telegram(lines);
  if (!Object.keys(out).length) throw Error("No meter readings");
  return out;
}

const channelRecord = (t, channel) => ({
  host: t.host, id: wrath.deviceId(t.name + "-" + channel),
  name: t.name + " " + channel.replace("-", " "),
  profile: channel === "battery" ? "storage" : "meter", data: { channel },
});

const options = {
  pollEveryMs: 15000, downAfter: 4,
  discover: async (ctx, t) => Object.keys(await read(ctx, t.host)).map(c => channelRecord(t, c)),
  poll: (d, ctx) => read(ctx, d.host),
  decode: (d, out) => {
    const facts = out[d.data.channel];
    if (!facts) throw Error("Missing channel");
    return facts;
  },
};

// Read receive-only MQTT frames continuously in arrival order so meters publishing faster
// than pollEveryMs never build a backlog or stall the broker event loop, and stateful
// decoders that process every frame in sequence never miss one.
async function runMqtt(ctx, target) {
  const mounted = new Map();
  let failures = 0;
  async function markDown() {
    if (++failures < options.downAfter) return;
    for (const entry of mounted.values()) {
      if (entry.down) continue;
      try {
        await ctx.bus.emit(entry.id, "availability", { status: "down" });
        entry.down = true;
      } catch {
        // Keep entry.down false so a later cycle can retry reporting down.
      }
    }
  }
  while (true) {
    let bytes;
    try {
      bytes = await ctx.tcp.recv();
    } catch {
      await markDown();
      await ctx.clock.sleep(wrath.backoff(failures - 1, 1000, 5000));
      continue;
    }
    let out;
    try {
      out = decodeMqtt(bytes);
    } catch {
      await markDown();
      // Yield without sleeping so valid frames queued behind malformed ones are not stalled.
      if (failures >= options.downAfter) await ctx.clock.sleep(0);
      continue;
    }
    try {
      for (const [channel, facts] of Object.entries(out)) {
        let entry = mounted.get(channel);
        if (!entry) {
          const rec = channelRecord(target, channel);
          await ctx.bus.mount(rec);
          entry = { id: rec.id, down: true };
          mounted.set(channel, entry);
        }
        for (const name of Object.keys(facts)) await ctx.bus.emit(entry.id, name, facts[name]);
        if (entry.down) {
          if (!facts.availability) await ctx.bus.emit(entry.id, "availability", { status: "up" });
          entry.down = false;
        }
      }
      failures = 0;
    } catch {
      await markDown();
    }
  }
}

export async function run(ctx) {
  const first = ctx.settings.devices[0];
  if (first?.transport === "mqtt") {
    await runMqtt(ctx, first);
    return;
  }
  await wrath.definePollingIntegration(options)(ctx);
}
