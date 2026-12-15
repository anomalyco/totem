// https://rachio.readme.io/reference/publicdeviceidcurrent_schedule
const validId = (id) => typeof id === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(id);

function identify(reply, asked) {
  const person = reply.json(), found = [];
  if (!validId(person?.id)) return [];
  if (!asked) return [{ id: person.id, ask: { path: "/person/" + person.id } }];
  if (person.id !== asked.id || !Array.isArray(person.devices)) return [];
  for (const device of person.devices.slice(0, 32)) {
    if (!validId(device?.id) || !Array.isArray(device.zones)) continue;
    for (const zone of device.zones.slice(0, 64)) {
      if (!validId(zone?.id)) continue;
      const enabled = device.on === true && zone.enabled === true;
      const name = typeof zone.name === "string" ? zone.name.slice(0, 128) : undefined;
      found.push({ id: zone.id, name, profile: "zone", data: { controller: device.id, enabled } });
      if (found.length === 256) return found;
    }
  }
  return found;
}

// All zones on one controller share one read. An empty object means no schedule.
function poll(dev) {
  const id = dev.data?.controller;
  return validId(id) ? "/device/" + id + "/current_schedule" : null;
}

function decodeState(dev, reply) {
  const run = reply.json();
  if (!run || typeof run !== "object" || Array.isArray(run)) return null;
  if (run.deviceId !== undefined && run.deviceId !== dev.data.controller) return null;
  if (Object.keys(run).length && !validId(run.zoneId)) return null;
  const active = run.zoneId === dev.id;
  return { valve: { active, in_use: active, on: active, valve_type: "irrigation", disabled: !dev.data.enabled } };
}

function encodeCommand(dev, cmd) {
  const controller = dev.data?.controller, p = cmd.payload;
  if (cmd.trait !== "valve" || !validId(controller) || !validId(dev.id) || !p) return null;
  // Valve commands can use either spelling, but both must agree when supplied.
  const { on, active = on } = p;
  if (typeof active !== "boolean" || (on !== undefined && on !== active)) return null;
  // Rachio stops the entire controller, even when a different zone is running.
  if (!active) return { method: "PUT", path: "/device/stop_water", body: { id: controller } };
  if (dev.data.enabled !== true) return null;
  const times = [p.set_duration_secs, p.set_duration, p.duration].filter((n) => n !== undefined);
  const seconds = times.length ? times[0] : 600;
  if (!Number.isSafeInteger(seconds) || seconds < 1 || times.some((n) => n !== seconds)) return null;
  return { method: "PUT", path: "/zone/start", body: { id: dev.id, duration: Math.min(seconds, 1800) } };
}
