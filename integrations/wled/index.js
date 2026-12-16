// WLED JSON API: https://kno.wled.ge/interfaces/json-api/
export const spec = {
  id: "wled", name: "WLED", category: "lights",
  summary: "Light strips and individual segments on WLED controllers.",
  capabilities: { lanHttp: { port: 80 } },
  discovery: { targetsField: "devices", every_secs: 30 },
  profiles: { strip: ["switch", "brightness", "color", "color_temp"] },
  ranges: { kelvin: [2000, 6500] },
  fields: [{
    key: "devices", label: "Controllers", kind: "group", required: true,
    items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
    ],
  }],
};

const path = "/json/state";
const states = new Map();

function integer(n, max) {
  return Number.isInteger(n) && n >= 0 && n <= max;
}

async function read(ctx, host, confirming) {
  const last = states.get(host);
  if (!confirming && last && ctx.clock.now() - last.at < 800) return last;
  const reply = await ctx.http.fetch({ host, path });
  if (!reply.ok) throw Error("No strip state");
  let state = reply.json();
  const segments = new Map();
  if (Array.isArray(state?.seg)) {
    for (const s of state.seg) {
      if (integer(s?.id, 63) && !segments.has(s.id)) segments.set(s.id, s);
    }
  }
  if (typeof state?.on !== "boolean" && !integer(state?.bri, 255) && !segments.size) {
    throw Error("Missing strip readings");
  }
  if (!Array.isArray(state.seg) && last) {
    state = { ...last.state, ...state };
    for (const [id, segment] of last.segments) segments.set(id, segment);
  }
  const result = { state, segments, at: ctx.clock.now() };
  states.set(host, result);
  return result;
}

async function discover(ctx, target) {
  const name = target.name || target.host;
  const strip = { id: wrath.deviceId(name + "-strip0"), name, profile: "strip" };
  let reply;
  try {
    reply = await read(ctx, target.host);
  } catch (failure) {
    if (states.has(target.host)) throw failure;
    return [strip];
  }
  const found = [strip];
  if (reply.segments.size > 1) {
    for (const id of reply.segments.keys()) {
      found.push({ id: wrath.deviceId(name + "-seg" + id), name: name + " segment " + (id + 1), profile: "strip", data: { id } });
    }
  }
  return found;
}

function decode(device, reply) {
  const segment = reply.segments.get(device.data?.id ?? reply.state.mainseg);
  const source = device.data ? segment : reply.state;
  if (!source) throw Error("Missing segment");
  const facts = {};
  if (typeof source.on === "boolean") facts.switch = { on: source.on };
  if (integer(source.bri, 255)) facts.brightness = { level: source.bri / 255 };
  const rgb = segment?.col?.[0];
  if (Array.isArray(rgb) && rgb.length >= 3 && rgb.slice(0, 3).every(n => integer(n, 255))) {
    const [r, g, b] = rgb;
    facts.color = { ...wrath.rgbToHs(r, g, b), r, g, b };
  }
  if (integer(segment?.cct, 255)) facts.color_temp = { kelvin: Math.round(2000 + 4500 * segment.cct / 255) };
  return facts;
}

function patch(cmd) {
  const p = cmd.payload;
  if (cmd.trait === "switch" && typeof p.on === "boolean") return { on: p.on };
  if (cmd.trait === "brightness" && Number.isFinite(p.level)) return { bri: Math.round(p.level * 255) };
  if (cmd.trait === "color_temp" && Number.isFinite(p.kelvin)) return { cct: Math.round((p.kelvin - 2000) * 255 / 4500) };
  if (cmd.trait === "color") {
    const rgb = p.r !== undefined ? p : wrath.hsToRgb(p.hue, p.saturation);
    const col = [rgb.r, rgb.g, rgb.b];
    if (col.every(n => integer(n, 255))) return { col: [col] };
  }
  throw Error("Invalid strip command");
}

async function actuate(ctx, device, cmd) {
  const host = device.host;
  let body = patch(cmd);
  if (device.data || body.col || body.cct !== undefined) {
    const id = device.data?.id ?? states.get(host)?.state.mainseg;
    if (!integer(id, 63)) throw Error("No main segment");
    body = { seg: [{ id, ...body }] };
  }
  const reply = await ctx.http.fetch({ host, path, method: "POST", body });
  if (!reply.ok) throw Error("Strip refused command");
}

const poll = wrath.definePollingIntegration({
  pollEveryMs: 5000, downAfter: 1, authoritative: true, discover,
  poll: (device, ctx, confirming) => read(ctx, device.host, confirming), decode, actuate,
});

export async function run(ctx) {
  await poll(ctx);
}
