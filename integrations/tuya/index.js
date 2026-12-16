// Tuya LAN protocol: https://developer.tuya.com/en/docs/iot/
export const spec = {
  id: "tuya", name: "Tuya", category: "lights",
  summary: "Control Tuya plugs, switches, lights, blinds and fans on your network.",
  capabilities: { tcp: { port: 6668, raw: true, secret: "local_key" } },
  discovery: { targetsField: "devices", every_secs: 300 },
  profiles: {
    relay: ["switch"], socket: ["outlet"], light: ["switch", "brightness", "color", "color_temp"],
    shade: ["blind"], fan: ["fan"], meter: ["power"],
  },
  fields: [
    { key: "devices", label: "Devices", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number" },
      { key: "device_id", label: "Device ID", kind: "text", required: true },
      { key: "uid", label: "User ID", kind: "text" },
      { key: "version", label: "Protocol version", kind: "select", options: ["3.3", "3.4", "3.5"] },
      { key: "dp_map", label: "Data point map", kind: "text", help: "Leave blank for a switch on data point 1." },
    ] },
    { key: "local_key", label: "Local key", kind: "secret", required: true, help: "Enter the 16 characters shown on the Tuya developer site." },
  ],
};

const utf8 = s => new TextEncoder().encode(s);
function join(...parts) {
  const data = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    data.set(part, offset);
    offset += part.length;
  }
  return data;
}
const u32 = n => new Uint8Array([n >>> 24, n >>> 16, n >>> 8, n]);
const word = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
const versioned = b => b.length >= 15 && b[0] === 51 && b[1] === 46;

async function send(ctx, version, seq, cmd, data) {
  const header = cmd === 7 ? join(utf8(version), new Uint8Array(12)) : new Uint8Array(0);
  const plain = version === "3.3" ? data : join(header, data);
  let bytes;
  if (version === "3.5") {
    const iv = ctx.crypto.random().slice(0, 12);
    const aad = join([0, 0], u32(seq), u32(cmd), u32(28 + plain.length));
    const sealed = await ctx.tcp.crypt({ op: "seal", data: plain, iv, aad });
    bytes = join(u32(0x6699), aad, iv, sealed, u32(0x9966));
  } else {
    const encrypted = await ctx.tcp.crypt({ op: "encrypt", data: plain });
    const body = version === "3.3" ? join(header, encrypted) : encrypted;
    const signed = version === "3.4" && cmd > 5;
    const frame = join(u32(0x55aa), u32(seq), u32(cmd), u32(body.length + (signed ? 36 : 8)), body);
    const tag = signed ? await ctx.tcp.crypt({ op: "mac", data: frame }) : u32(ctx.crypto.crc32(frame));
    bytes = join(frame, tag, u32(0xaa55));
  }
  await ctx.tcp.send({ bytes });
}

async function receive(ctx, version, negotiating) {
  const modern = version === "3.5";
  const head = await ctx.tcp.recv(modern ? 18 : 16);
  const cmd = word(head, head.length - 8);
  if (modern && (head[4] || head[5])) throw Error("Bad frame header");
  const n = word(head, head.length - 4) + (modern ? 4 : 0);
  if (word(head, 0) !== (modern ? 0x6699 : 0x55aa) || n < (modern ? 32 : 8) || head.length + n > 65536) throw Error("Bad frame length");
  const body = await ctx.tcp.recv(n);
  if (word(body, n - 4) !== (modern ? 0x9966 : 0xaa55)) throw Error("Bad footer");
  let data;
  if (modern) {
    data = await ctx.tcp.crypt({ op: "open", data: body.slice(12, -4), iv: body.slice(0, 12), aad: head.slice(4) });
    if (negotiating ? data.length === 52 : data.length >= 4 && data[0] !== 123 && !versioned(data)) {
      if (word(data, 0)) throw Error("Device rejected request");
      data = data.slice(4);
    }
  } else {
    const signed = version === "3.4" && !negotiating;
    const end = n - (signed ? 36 : 8);
    if (end < 0) throw Error("Short reply");
    const covered = join(head, body.slice(0, end));
    if (signed) await ctx.tcp.crypt({ op: "verify", data: covered, tag: body.slice(end, -4) });
    else if (ctx.crypto.crc32(covered) !== word(body, end)) throw Error("Bad checksum");
    data = body.slice(0, end);
    if (end >= 4 && (end % 16 === 4 || end % 16 === 3 || word(data, 0) === 0) && data[0] !== 123 && !versioned(data)) {
      if (word(data, 0)) throw Error("Device rejected request");
      data = data.slice(4);
    }
    if (version === "3.3" && data.length % 16 === 15 && versioned(data)) data = data.slice(15);
    if (data.length && !(version === "3.3" && data[0] === 123)) data = await ctx.tcp.crypt({ op: "decrypt", data });
  }
  return { cmd, data: !negotiating && versioned(data) ? data.slice(15) : data };
}

async function negotiate(ctx, version) {
  const client = ctx.crypto.random();
  await send(ctx, version, 1, 3, client);
  const reply = await receive(ctx, version, true);
  if (reply.cmd !== 4 || reply.data.length !== 48) throw Error("Invalid key response");
  const server = reply.data.slice(0, 16);
  await ctx.tcp.crypt({ op: "verify", data: client, tag: reply.data.slice(16) });
  await send(ctx, version, 2, 5, await ctx.tcp.crypt({ op: "mac", data: server }));
  const data = client.map((v, i) => v ^ server[i]);
  if (version === "3.5") await ctx.tcp.crypt({ op: "deriveGcm", data, iv: client.slice(0, 12), aad: new Uint8Array(0) });
  else await ctx.tcp.crypt({ op: "derive", data });
}

const readings = new Map();
async function exchange(ctx, host, dps) {
  const device = ctx.settings.devices.find(d => d.host === host);
  const version = device.version || "3.3";
  const id = device.device_id, uid = device.uid || "";
  if (!id || !/^[a-zA-Z0-9_-]{1,64}$/.test(id) || !/^[a-zA-Z0-9_-]{0,64}$/.test(uid)) throw Error("Invalid identifier");
  const t = Math.floor(ctx.clock.now() / 1000);
  const request = version === "3.3" ? { devId: id, uid, t: String(t) } : { t };
  if (dps) request.dps = dps;
  else if (version === "3.3") request.gwId = id;
  await ctx.tcp.connect({ host });
  try {
    if (version !== "3.3") await negotiate(ctx, version);
    await send(ctx, version, version === "3.3" ? 1 : 3, dps ? 7 : 10, utf8(JSON.stringify(request)));
    for (let i = 0; i < 8; i++) {
      const reply = await receive(ctx, version, false);
      if (reply.cmd === 9) continue;
      if (dps && [7, 13].includes(reply.cmd)) return;
      if (![8, 10, 16].includes(reply.cmd) || !reply.data.length) continue;
      const obj = JSON.parse(new TextDecoder().decode(reply.data));
      const values = obj?.dps ?? obj?.data?.dps;
      if (!values || typeof values !== "object" || Array.isArray(values) || Object.keys(values).length > 256) throw Error("Missing data points");
      const state = readings.get(host)?.state ?? {};
      for (const [dp, value] of Object.entries(values)) {
        if (/^[1-9]\d{0,2}$/.test(dp) && Number(dp) <= 255 && (typeof value === "boolean" || Number.isInteger(value)
            || typeof value === "string" && value.length <= 256)) state[dp] = value;
      }
      readings.set(host, { state, until: ctx.clock.now() + 1000 });
      if (!dps) return state;
    }
    throw Error("No matching reply");
  } finally {
    await ctx.tcp.close();
  }
}

const fields = new Map([
  ["switch", ["on"]], ["outlet", ["on", "in_use"]], ["brightness", ["level"]], ["color", ["color"]],
  ["color_temp", ["kelvin"]], ["blind", ["position", "tilt"]], ["fan", ["on", "speed"]], ["power", ["watts", "volts", "amps"]],
]);
function bindings(raw) {
  const list = raw ? JSON.parse(raw)?.bindings : [{ dp: 1, surface: "switch" }];
  if (!Array.isArray(list) || !list.length || list.length > 255) throw Error("Invalid data point map");
  const seen = new Set();
  for (const b of list) {
    if (b.invert !== undefined && typeof b.invert !== "boolean") throw Error("Invalid inversion");
    const valid = fields.get(b.surface);
    b.field = b.field ?? valid?.[0];
    b.channel = b.channel ?? 0;
    if (!valid?.includes(b.field) || !Number.isInteger(b.dp) || b.dp < 1 || b.dp > 255 || seen.has(b.dp)
        || !Number.isInteger(b.channel) || b.channel < 0 || b.channel > 31) throw Error("Invalid binding");
    seen.add(b.dp);
  }
  return list;
}

function convert(b, value, writing) {
  const s = b.scale ?? {};
  if (["on", "in_use"].includes(b.field)) {
    if (typeof value !== "boolean") throw Error("Expected a switch state");
    return b.invert ? !value : value;
  }
  if (b.field === "color") {
    if (writing) {
      // The host resolves hex commands to exact RGB channels before dispatch.
      let rgb = [value.r, value.g, value.b];
      if (rgb.every(n => n === undefined)) {
        if (!Number.isFinite(value.hue) || !Number.isFinite(value.saturation) || value.hue < 0 || value.hue > 360
            || value.saturation < 0 || value.saturation > 1) throw Error("Invalid color");
        const { r, g, b } = wrath.hsToRgb(value);
        rgb = [r, g, b];
      }
      if (!rgb.every(n => Number.isInteger(n) && n >= 0 && n <= 255)) throw Error("Invalid color");
      return rgb.map(n => n.toString(16).padStart(2, "0")).join("");
    }
    if (typeof value !== "string" || !/^[0-9a-fA-F]{6}$/.test(value)) throw Error("Invalid color");
    const [r, g, blue] = [0, 2, 4].map(i => parseInt(value.slice(i, i + 2), 16));
    return { r, g, b: blue, ...wrath.rgbToHs(r, g, blue) };
  }
  if (!Number.isFinite(value)) throw Error("Expected a number");
  if (b.surface === "power") {
    const divisor = s.divisor ?? 1;
    if (!(divisor > 0)) throw Error("Bad scale");
    const scaled = value / divisor;
    if (!Number.isFinite(scaled) || (b.field !== "watts" && scaled < 0)) throw Error("Bad reading");
    return scaled;
  }
  const kelvin = b.field === "kelvin";
  const min = kelvin ? s.min_kelvin ?? 1000 : 0;
  const max = kelvin ? s.max_kelvin ?? 20000 : b.field === "speed" ? 100 : 1;
  const low = kelvin ? s.dp_min ?? min : s.min ?? 0;
  const high = kelvin ? s.dp_max ?? max : s.max ?? 100;
  if (![low, high, min, max].every(Number.isFinite) || !(high > low && max > min)
      || (kelvin && (min < 1000 || max > 20000))) throw Error("Bad range");
  const f = writing ? (value - min) / (max - min) : (value - low) / (high - low);
  if (!Number.isFinite(f) || f < 0 || f > 1) throw Error("Out of range");
  const fraction = b.invert ? 1 - f : f;
  if (writing) return Math.round(low + fraction * (high - low));
  return max === 1 ? fraction : Math.round(min + fraction * (max - min));
}

const maps = new Map();
function decode(device, state) {
  const facts = {};
  for (const b of maps.get(device.id)) {
    if (state[b.dp] === undefined) continue;
    let field;
    try {
      field = convert(b, state[b.dp], false);
    } catch {
      // One malformed data point must not hide the other bindings.
      continue;
    }
    if (!facts[b.surface]) facts[b.surface] = {};
    if (b.field === "color") facts.color = field;
    else facts[b.surface][b.field] = field;
  }
  if (!Object.keys(facts).length) throw Error("No mapped readings");
  return facts;
}

function encode(list, trait, p) {
  if (trait === "blind" && p.action !== undefined && !["open", "close"].includes(p.action)) throw Error("Invalid blind command");
  const dps = {};
  for (const b of list) {
    if (trait === "brightness" && b.surface === "switch" && b.field === "on") {
      dps[b.dp] = convert(b, p.level > 0, true);
      continue;
    }
    if (b.surface !== trait || b.field === "in_use" || trait === "power") continue;
    let value = p[b.field];
    if (b.field === "color") value = p;
    if (b.field === "kelvin" && value === undefined) value = Math.round(1000000 / p.mireds);
    if (b.field === "position") value = p.action === "open" ? 1 : p.action === "close" ? 0 : value ?? p.target_position;
    if (b.field === "tilt") value = value ?? p.target_tilt;
    if (value !== undefined) dps[b.dp] = convert(b, value, true);
  }
  if (!Object.keys(dps).length || !list.some(b => b.surface === trait && dps[b.dp] !== undefined)) throw Error("Unknown control");
  return dps;
}

const devices = wrath.definePollingIntegration({
  pollEveryMs: 15000, downAfter: 1, decode,
  discover: async (ctx, t) => {
    const list = bindings(ctx.settings.devices.find(d => d.host === t.host).dp_map);
    const found = [];
    for (const n of new Set(list.map(b => b.channel))) {
      for (const power of [false, true]) {
        const group = list.filter(b => b.channel === n && (b.surface === "power") === power);
        if (!group.length) continue;
        const has = s => group.some(b => b.surface === s);
        const profile = power ? "meter" : has("blind") ? "shade" : has("fan") ? "fan" : has("outlet") ? "socket"
          : group.some(b => b.surface !== "switch") ? "light" : "relay";
        const id = wrath.deviceId(t.name + (power ? "-power" : "-channel") + n);
        maps.set(id, group);
        found.push({ id, name: t.name + (n ? " " + (n + 1) : "") + (power ? " power" : ""), profile });
      }
    }
    return found;
  },
  poll: (d, ctx, confirm) => {
    const old = readings.get(d.host);
    if (!confirm && old && ctx.clock.now() < old.until) return old.state;
    return exchange(ctx, d.host);
  },
  actuate: (ctx, d, cmd) => exchange(ctx, d.host, encode(maps.get(d.id), cmd.trait, cmd.payload)),
});

export async function run(ctx) {
  await devices(ctx);
}
