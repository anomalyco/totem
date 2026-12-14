// A gate's own command list says how to run it: the numbers differ between control boards,
// so none is assumed, and a device that does not name all three commands is left out.
const NAMES = { opentotal: "open", close: "close", stop: "stop" };
// States[].Data of CommandId 1 is [phase, percent]; 18 and 19 stand part way open.
const PHASES = { 16: "open", 17: "closed", 18: "stopped", 19: "stopped", 32: "opening", 33: "closing" };
const whole = (n) => Number.isSafeInteger(n) && n >= 0;
// A number for each of the three, and no number for two of them: a board set up so that
// opening and closing share one would close on "open".
const usable = (commands) => {
  const ids = commands ? Object.values(NAMES).map((action) => commands[action]) : [];
  return ids.length === 3 && ids.every(whole) && new Set(ids).size === 3;
};

function identify(reply, asked) {
  const data = reply.json().Data;
  if (!asked) {
    const found = [];
    for (const site of Array.isArray(data) ? data : []) {
      for (const device of site.Devices || []) {
        if (!whole(device.Id)) continue;
        const ask = { path: "/api/automations/" + device.Id + "/commands", query: { language: "en-US" } };
        found.push({ id: String(device.Id), name: device.Name || site.Name, ask });
      }
    }
    return found;
  }
  const commands = {};
  for (const command of (data && data.Commands) || []) {
    const action = NAMES[String(command.Name).trim().toLowerCase()];
    if (!action) continue;
    // Two numbers for one action, or a number that is not one: not a list to act on.
    if (!whole(command.Id) || commands[action] !== undefined) return [];
    commands[action] = command.Id;
  }
  return usable(commands) ? [{ id: asked.id, profile: "gate", name: asked.name, data: { commands } }] : [];
}

function poll(dev) {
  return { path: "/api/devicestatus", query: { devices: "[" + dev.id + "]" } };
}

function decodeState(dev, reply) {
  const rows = reply.json().Data;
  const row = Array.isArray(rows) && rows.find((d) => String(d.Id) === dev.id);
  if (!row) return null;
  if (row.Online === false) return { availability: { status: "down" } };
  const entry = (row.States || []).find((s) => s && s.CommandId === 1);
  const [phase, percent] = entry && Array.isArray(entry.Data) ? entry.Data : [];
  const state = PHASES[phase];
  if (!state) return null;
  const cover = { state };
  if (state === "closed") cover.position = 0;
  else if (state === "open") cover.position = 1;
  else if (Number.isFinite(percent) && percent >= 0 && percent <= 100) cover.position = percent / 100;
  return { cover };
}

function encodeCommand(dev, cmd) {
  if (cmd.trait !== "cover" || dev.profile !== "gate" || cmd.payload.position !== undefined) return null;
  const commands = dev.data && dev.data.commands;
  if (!usable(commands) || !Object.hasOwn(commands, cmd.payload.action)) return null;
  return { method: "POST", path: "/api/automations/" + dev.id + "/commands/" + commands[cmd.payload.action] };
}