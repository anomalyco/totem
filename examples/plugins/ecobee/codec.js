// Ecobee temperatures are tenths of a degree Fahrenheit.
const c = (f) => Math.round((f - 320) * 5 / 9) / 10;
const f = (celsius) => Math.round(celsius * 18 + 320);
const modes = ["heat", "cool", "auto", "off"];
const modeOf = (m) => m === "auxHeatOnly" ? "heat" : modes.includes(m) ? m : "off";

function identify(reply) {
  const found = [];
  for (const t of reply.json().thermostatList || []) {
    if (!t.identifier) continue;
    const id = String(t.identifier), r = t.runtime || {}, s = t.settings || {};
    const data = { mode: modeOf(s.hvacMode), gap: s.heatCoolMinDelta || 50, heat: r.desiredHeat, cool: r.desiredCool };
    found.push({ id, profile: "thermostat", name: t.name, data });
    for (const sensor of t.remoteSensors || []) {
      if (sensor.type !== "ecobee3_remote_sensor") continue;
      found.push({ id: id + "-" + sensor.id, profile: "sensor", name: sensor.name, data: { parent: id, sensor: sensor.id } });
    }
  }
  return found;
}
function poll(dev) {
  const selection = { selectionType: "thermostats", selectionMatch: dev.data.parent || dev.id,
    includeRuntime: true, includeSettings: true, includeSensors: true };
  return { path: "/1/thermostat", query: { format: "json", body: JSON.stringify({ selection }) } };
}

function decodeState(dev, reply) {
  const t = (reply.json().thermostatList || []).find((x) => String(x.identifier) === (dev.data.parent || dev.id));
  if (!t || t.runtime?.connected === false) return { availability: { status: "down" } };
  if (dev.profile === "sensor") {
    const sensor = (t.remoteSensors || []).find((s) => s.id === dev.data.sensor);
    if (!sensor?.capability) return { availability: { status: "down" } };
    const value = (type) => sensor.capability.find((v) => v.type === type)?.value;
    const temp = value("temperature"), occupied = value("occupancy"), facts = {};
    if (temp != null && temp !== "" && Number.isFinite(Number(temp))) facts.temperature = { celsius: c(Number(temp)) };
    if (occupied === "true" || occupied === "false") facts.occupancy = { occupied: occupied === "true" };
    return facts.temperature || facts.occupancy ? facts : { availability: { status: "down" } };
  }
  const r = t.runtime, mode = modeOf(t.settings.hvacMode);
  const current_celsius = c(r.actualTemperature), heat_celsius = c(r.desiredHeat), cool_celsius = c(r.desiredCool);
  const target_celsius = mode === "auto" ? c((r.desiredHeat + r.desiredCool) / 2) : mode === "cool" ? cool_celsius : heat_celsius;
  return { thermostat: { mode, current_celsius, target_celsius, heat_celsius, cool_celsius },
    temperature: { celsius: current_celsius }, humidity: { percent: r.actualHumidity } };
}

function encodeCommand(dev, cmd) {
  if (cmd.trait !== "thermostat" || dev.profile !== "thermostat") return null;
  const p = cmd.payload, last = cmd.current || {}, d = dev.data;
  const body = { selection: { selectionType: "thermostats", selectionMatch: dev.id } };
  if (p.mode !== undefined) {
    if (!modes.includes(p.mode)) return null;
    body.thermostat = { settings: { hvacMode: p.mode } };
  }
  if (p.target_celsius !== undefined || p.heat_celsius !== undefined || p.cool_celsius !== undefined) {
    const mode = p.mode || last.mode || d.mode, gap = d.gap;
    let heat = last.heat_celsius === undefined ? d.heat : f(last.heat_celsius);
    let cool = last.cool_celsius === undefined ? d.cool : f(last.cool_celsius);
    if (p.target_celsius !== undefined) {
      const target = f(p.target_celsius);
      if (mode === "auto") { heat = target - Math.floor(gap / 2); cool = heat + gap; }
      else if (mode === "cool") cool = target;
      else heat = target;
    }
    if (p.heat_celsius !== undefined) heat = f(p.heat_celsius);
    if (p.cool_celsius !== undefined) cool = f(p.cool_celsius);
    if (cool - heat < gap) {
      if (p.heat_celsius !== undefined && p.cool_celsius !== undefined) return null;
      if (p.cool_celsius !== undefined || mode === "cool" && p.heat_celsius === undefined) heat = cool - gap;
      else cool = heat + gap;
    }
    if (!Number.isFinite(heat) || !Number.isFinite(cool)) return null;
    body.functions = [{ type: "setHold", params: { holdType: "nextTransition", heatHoldTemp: heat, coolHoldTemp: cool } }];
  }
  return body.thermostat || body.functions ? { method: "POST", path: "/1/thermostat", query: { format: "json" }, body } : null;
}
