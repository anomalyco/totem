// Valetudo REST v2: https://valetudo.cloud/pages/integrations/rest.html
export const spec = {
  id: "vacuum", name: "Robot vacuums", category: "other",
  summary: "Run a Valetudo robot, clean selected rooms and check the battery.",
  capabilities: { lanHttp: { port: 80 } },
  discovery: { targetsField: "devices", every_secs: 300 },
  profiles: { robot: ["select", "battery"] },
  fields: [{ key: "devices", label: "Robots", kind: "group", required: true, items: [
    { key: "name", label: "Name", kind: "text", required: true },
    { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number" },
  ] }],
};

const api = "/api/v2/robot/";
const caps = api + "capabilities/";
const preset = s => typeof s === "string" && /^[a-z0-9_-]{1,24}$/.test(s);
const segment = s => typeof s === "string" && /^[a-zA-Z0-9_-]{1,32}$/.test(s);
const modes = new Map([["cleaning", "start"], ["paused", "pause"], ["returning", "dock"],
                       ["docked", "dock"], ["idle", "stop"], ["error", "error"]]);

async function properties(ctx, host, capability, field, max) {
  const reply = await ctx.http.fetch({ host, path: caps + capability + "Capability" });
  if (!reply.ok) return;
  const list = reply.json()?.properties?.[field];
  if (!Array.isArray(list)) return;
  const values = new Set();
  for (const item of list) {
    if (field === "segments") {
      let id = item?.id ?? item;
      if (Number.isSafeInteger(id) && id >= 0) id = String(id);
      if (segment(id)) values.add(id);
    } else if (typeof item === "string" && preset(item.toLowerCase())) {
      values.add(item.toLowerCase());
    }
    if (values.size === max) break;
  }
  return [...values].sort();
}

async function poll(device, ctx, confirming) {
  if (!confirming) device.data.pending = undefined;
  const host = device.host;
  const reply = await ctx.http.fetch({ host, path: api + "state" });
  if (!reply.ok) throw Error("Robot unavailable");
  const state = reply.json();
  if (!Array.isArray(state?.attributes)) throw Error("Missing robot state");
  const data = device.data;
  if (!data.until || ctx.clock.now() >= data.until) {
    data.presets = await properties(ctx, host, "FanSpeedControl", "availablePresets", 32) ?? data.presets;
    data.segments = await properties(ctx, host, "MapSegmentation", "segments", 64) ?? data.segments;
    data.until = ctx.clock.now() + 300000;
  }
  return state.attributes;
}

function decode(device, attributes) {
  const data = device.data;
  let detail, known = false, freshState = false, freshFan = false;
  for (const a of attributes) {
    switch (a?.__class) {
      case "StatusStateAttribute":
        if (!modes.has(a.value)) continue;
        freshState = true;
        data.state = a.value;
        break;
      case "BatteryStateAttribute":
        if (!Number.isInteger(a.level) || a.level < 0 || a.level > 100) continue;
        data.battery = { level: a.level, low: a.level <= 20 };
        if (typeof a.flag === "string") data.battery.charging = a.flag.toLowerCase() === "charging";
        break;
      case "FanSpeedStateAttribute":
        if (typeof a.value !== "string" || !preset(a.value.toLowerCase())) continue;
        freshFan = true;
        data.fan = a.value.toLowerCase();
        break;
      case "ErrorStateAttribute":
        detail = typeof a.error === "string" ? a.error : a.error?.message ?? a.error?.subsystem ?? a.error?.code;
        break;
      default: continue;
    }
    known = true;
  }
  if (!known) throw Error("No robot readings");
  const facts = {};
  if (data.battery) facts.battery = data.battery;
  if (data.state) {
    const error = String(detail ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 48);
    // Locate has no state of its own; the robot acknowledges it by HTTP.
    const pending = data.pending;
    let action = modes.get(data.state);
    if (pending) {
      const requested = pending.action ?? pending.option;
      if (requested === "set_fan_speed" ? !freshFan : !freshState) throw Error("Missing command readback");
      if (requested === "locate"
          || requested === "clean_segments" && data.state === "cleaning"
          || requested === "set_fan_speed" && data.fan === pending.fan_speed
          || requested === "stop" && data.state === "docked") action = requested;
    }
    facts.select = {
      option: action, options: ["start", "stop", "pause", "dock"], action, state: data.state, fan_speed: data.fan ?? null,
      segments: data.segments ?? [], presets: data.presets ?? [],
      error_code: data.state === "error" ? error || "error" : "none",
    };
  }
  return facts;
}

function command(data, p) {
  if (Object.keys(p).some(k => !["option", "action", "segment_ids", "repeat", "fan_speed"].includes(k))) throw Error("Unknown field");
  const action = p.action ?? p.option;
  if (action !== "clean_segments" && (p.segment_ids !== undefined || p.repeat !== undefined)
      || action !== "set_fan_speed" && p.fan_speed !== undefined) throw Error("Invalid command fields");
  if (p.option && p.action && p.option !== p.action) throw Error("Conflicting actions");
  if (["start", "stop", "pause", "dock"].includes(action)) {
    return { method: "POST", path: caps + "BasicControlCapability/" + (action === "dock" ? "home" : action) };
  }
  if (action === "locate") return { method: "POST", path: caps + "LocateCapability/locate" };
  if (action === "set_fan_speed" && preset(p.fan_speed) && (!data.presets || data.presets.includes(p.fan_speed))) {
    return { method: "PUT", path: caps + "FanSpeedControlCapability/preset", body: { name: p.fan_speed } };
  }
  if (action === "clean_segments" && Array.isArray(p.segment_ids)) {
    const repeat = p.repeat ?? 1;
    const ids = [...new Set(p.segment_ids)];
    if (ids.length && ids.length <= 64 && [1, 2, 3].includes(repeat)
        && ids.every(s => segment(s) && (!data.segments || data.segments.includes(s)))) {
      return { method: "PUT", path: caps + "MapSegmentationCapability/clean", body: { segment_ids: ids, repeat_count: repeat } };
    }
  }
  throw Error("Invalid robot command");
}

const robots = wrath.definePollingIntegration({
  pollEveryMs: 30000, poll, decode,
  discover: async (_, t) => [{ id: wrath.deviceId(t.name + "-robot"), name: t.name, profile: "robot", data: {} }],
  actuate: async (ctx, device, cmd) => {
    const req = command(device.data, cmd.payload);
    if (!(await ctx.http.fetch({ host: device.host, ...req })).ok) throw Error("Robot refused command");
    device.data.pending = cmd.payload;
  },
});

export async function run(ctx) {
  await robots(ctx);
}
