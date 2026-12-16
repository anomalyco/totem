// Venstar Local API: https://developer.venstar.com/documentation/
export const spec = (() => {
  const useTcp = true;
  const fields = [{ key: "devices", label: "Controllers", kind: "group", required: true, items: [
    { key: "name", label: "Name", kind: "text", required: true },
    { key: "host", label: "Address", kind: "host", required: true },
    { key: "port", label: "Port", kind: "number" },
    { key: "kind", label: "Type", kind: "select", options: ["venstar", "midea"], required: true },
    { key: "venstar_unit", label: "Default unit", kind: "select", options: ["fahrenheit", "celsius"] },
    { key: "midea_version", label: "Midea version", kind: "select", options: ["3", "2"] },
  ] }];
  if (useTcp) fields.push({ key: "key", label: "Midea token and key", kind: "secret", help: "For version 2, enter the hex token and key separated by a colon." });
  return {
    id: "hvac", name: "Heating and cooling", category: "climate",
    summary: "Adjust Venstar thermostats and Midea air conditioners on your network.",
    capabilities: useTcp ? { tcp: { port: 6444, raw: true, secret: "key" } } : { lanHttp: { port: 80 } },
    discovery: { targetsField: "devices", every_secs: 300 },
    profiles: { climate: ["thermostat", "temperature", "humidity"] }, fields,
  };
})();

const modes = ["off", "heat", "cool", "auto"];
const acModes = ["auto", "cool", "dry", "heat", "fan"];
const fans = ["auto", "low", "medium", "high"];
const within = (n, low, high) => Number.isFinite(n) && n >= low && n <= high;
const half = n => Math.round(n * 2) / 2;
const round = n => Math.round(n * 100) / 100;

function venstar(info, unit) {
  if (!Number.isInteger(info?.mode) || !modes[info.mode]) throw Error("Invalid mode");
  const metric = info.tempunits === 1 || info.tempunits === "C" || (info.tempunits === undefined && unit === "celsius");
  const c = n => Number.isFinite(n) ? round(metric ? n : (n - 32) / 1.8) : undefined;
  const heat = c(info.heat_setpoint), cool = c(info.cool_setpoint), indoor = c(info.temp);
  if (!within(heat, 5, 40) || !within(cool, 5, 40)) throw Error("Invalid setpoints");
  const state = {
    mode: modes[info.mode], heat_setpoint_celsius: heat, cool_setpoint_celsius: cool,
    target_celsius: info.mode >= 2 ? cool : heat, fan_mode: info.fan ? "high" : "auto",
    away: !!info.away, schedule: !!info.schedule, metric,
  };
  if (within(indoor, -40, 80)) state.current_celsius = indoor;
  if (within(info.humidity, 0, 100)) state.humidity = info.humidity;
  return state;
}

function control(state, patch, tcp) {
  const target = patch.target_celsius ?? patch.target;
  const fan = patch.fan_mode ?? patch.fan_speed;
  if (![patch.mode, patch.power, target, fan, patch.eco, patch.swing, patch.away,
        patch.heat_setpoint_celsius, patch.cool_setpoint_celsius].some(v => v !== undefined)) throw Error("Empty command");
  for (const key of ["power", "eco", "swing", "away"]) {
    if (patch[key] !== undefined && typeof patch[key] !== "boolean") throw Error("Invalid flag");
  }
  if (patch.mode !== undefined && patch.power !== undefined && patch.power === (patch.mode === "off")) throw Error("Conflicting mode");
  for (const value of [target, patch.heat_setpoint_celsius, patch.cool_setpoint_celsius]) {
    if (value !== undefined && !within(value, 16, 30)) throw Error("Invalid setpoint");
  }
  const mode = patch.mode ?? (patch.power === false ? "off" : patch.power && state.mode === "off" ? "auto" : state.mode);
  const speed = fan ?? state.fan_mode;
  if (!fans.includes(speed)) throw Error("Invalid fan speed");
  if (tcp) {
    if (patch.away !== undefined || patch.heat_setpoint_celsius !== undefined || patch.cool_setpoint_celsius !== undefined) throw Error("Unknown control");
    const code = mode === "off" ? 0 : acModes.indexOf(mode);
    const flags = (mode === "off" ? 0 : 1) | ((patch.eco ?? state.eco) ? 2 : 0) | ((patch.swing ?? state.swing) ? 4 : 0);
    if (code < 0) throw Error("Unknown mode");
    return [flags, code, fans.indexOf(speed), Math.round((target ?? state.target_celsius) * 2)];
  }
  if (!modes.includes(mode) || patch.eco !== undefined || patch.swing !== undefined) throw Error("Unknown control");
  const unit = n => half(state.metric ? n : n * 1.8 + 32);
  const heating = mode === "heat" || mode === "off";
  const heat = patch.heat_setpoint_celsius ?? (heating ? target : undefined) ?? state.heat_setpoint_celsius;
  const cool = patch.cool_setpoint_celsius ?? (!heating ? target : undefined) ?? state.cool_setpoint_celsius;
  if (mode === "auto" && heat >= cool) throw Error("Invalid temperature range");
  return { mode: modes.indexOf(mode), fan: Number(speed !== "auto"), heat_setpoint: unit(heat),
           cool_setpoint: unit(cool), away: Number(patch.away ?? state.away), schedule: Number(state.schedule) };
}

const xor = bytes => bytes.reduce((a, b) => a ^ b, 0);
async function midea(ctx, host, version, fields) {
  const header = [0xaa, 0xac, version, fields.length ? 0x41 : 0x40];
  await ctx.tcp.connect({ host });
  try {
    const body = version === 2
      ? [...header, ...await ctx.tcp.crypt({ op: "encrypt", data: new Uint8Array([...fields, xor(fields)]) })]
      : [...header, ...fields, xor(header) ^ xor(fields)];
    await ctx.tcp.send({ bytes: new Uint8Array([0x5a, 0x5a, body.length, ...body]) });
    const h = await ctx.tcp.recv(3);
    if (h[0] !== 0x5a || h[1] !== 0x5a || h[2] < 5) throw Error("Invalid header");
    const raw = await ctx.tcp.recv(h[2]);
    if (raw[0] !== 0xaa || raw[1] !== 0xac || raw[2] !== version) throw Error("Invalid reply");
    const clear = version === 2 ? await ctx.tcp.crypt({ op: "decrypt", data: raw.slice(4) }) : raw;
    if (xor(clear)) throw Error("Checksum mismatch");
    const data = clear.slice(version === 2 ? 0 : 4, -1);
    if (fields.length && raw[3] === 0x41 && data[0] === 0) return;
    if (raw[3] !== 0xa0 || data.length !== 9 || !acModes[data[1]] || !fans[data[2]] || !within(data[3], 32, 60)) throw Error("Invalid status");
    const state = {
      mode: data[0] & 1 ? acModes[data[1]] : "off", fan_mode: fans[data[2]],
      eco: !!(data[0] & 2), swing: !!(data[0] & 4), target_celsius: data[3] / 2,
    };
    for (const [n, key] of [[4, "current_celsius"], [6, "outdoor_celsius"]]) {
      const t = (data[n] << 24 | data[n + 1] << 16) >> 16;
      if (t === 32767) continue;
      if (!within(t, -400, 800)) throw Error("Invalid temperature");
      state[key] = t / 10;
    }
    if (data[8] <= 100) state.humidity = data[8];
    else if (data[8] !== 255) throw Error("Invalid humidity");
    return state;
  } finally {
    await ctx.tcp.close();
  }
}

function comfort(t, rh) {
  const vapor = Math.log(rh / 100) + 17.62 * t / (243.12 + t);
  const ah = 6.112 * Math.exp(17.67 * t / (t + 243.5)) * rh * 2.1674 / (273.15 + t);
  const value = {
    dew_point_celsius: round(243.12 * vapor / (17.62 - vapor)), absolute_humidity_gm3: round(ah),
    mold_risk: t < 5 || t > 40 ? "none" : rh >= 75 || ah >= 17 ? "high" : rh >= 65 || ah >= 12 ? "moderate" : rh >= 55 ? "low" : "none",
    frost_risk: t <= 0,
  };
  if (t >= 26.7 && rh >= 40) {
    const f = 32 + 1.8 * t;
    const index = -42.379 + 2.04901523 * f + 10.14333127 * rh - 0.22475541 * f * rh
      - 0.00683783 * f * f - 0.05481717 * rh * rh + 0.00122874 * f * f * rh
      + 0.00085282 * f * rh * rh - 0.00000199 * f * f * rh * rh;
    value.heat_index_celsius = round((index - 32) / 1.8);
  }
  if (t <= 0) value.frost_point_celsius = round(272.62 * vapor / (22.46 - vapor));
  return value;
}

const controllers = wrath.definePollingIntegration({
  pollEveryMs: 30000, downAfter: 1,
  discover: async (ctx, t) => {
    const config = ctx.settings.devices.find(d => d.host === t.host);
    return [{ id: wrath.deviceId(t.name + "-climate0"), name: t.name, profile: "climate",
              data: { unit: config.venstar_unit, tcp: config.kind === "midea", version: Number(config.midea_version || "3") } }];
  },
  poll: async (d, ctx) => {
    if (d.data.tcp) return midea(ctx, d.host, d.data.version, []);
    const reply = await ctx.http.fetch({ host: d.host, path: "/query/info" });
    if (!reply.ok) throw Error("Thermostat unavailable");
    return venstar(reply.json(), d.data.unit);
  },
  decode: (d, state) => {
    d.data.last = state;
    const facts = { thermostat: state };
    if (state.current_celsius !== undefined) facts.temperature = { celsius: state.current_celsius };
    if (state.humidity !== undefined) facts.humidity = { percent: state.humidity };
    if (facts.temperature && state.humidity >= 0.1) Object.assign(state, comfort(state.current_celsius, state.humidity));
    return facts;
  },
  actuate: async (ctx, d, cmd) => {
    if (!d.data.last) throw Error("Missing thermostat state");
    const body = control(d.data.last, cmd.payload, d.data.tcp);
    if (d.data.tcp) return midea(ctx, d.host, d.data.version, body);
    const reply = await ctx.http.fetch({ host: d.host, path: "/control", method: "POST", body });
    if (!reply.ok) throw Error("Thermostat unavailable");
    const result = reply.json();
    if (result.success !== true && (result.success === false || !Number.isInteger(result.mode))) throw Error("Control rejected");
  },
});

export async function run(ctx) {
  await controllers(ctx);
}
