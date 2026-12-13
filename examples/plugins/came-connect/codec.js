// The device id belongs to the automation, not its site or gateway.
function identify(reply) {
  const found = [];
  for (const site of reply.json().Data || []) {
    for (const device of site.Devices || []) {
      const id = device.Id ?? device.DeviceId;
      const type = device.Type ?? device.DeviceType;
      if (id == null || !/^[0-9]+$/.test(String(id))) continue;
      if (typeof type === "string" && !/^(gate|automation|garage|barrier)$/i.test(type)) continue;
      found.push({ id: String(id), profile: "gate", name: device.Name || site.Name });
    }
  }
  return found;
}

function poll(dev) {
  return { path: "/api/devicestatus", query: { devices: "[" + dev.id + "]" } };
}

function decodeState(dev, reply) {
  const rows = reply.json().Data;
  if (!Array.isArray(rows)) return null;
  const row = rows.find((d) => String(d.Id ?? d.DeviceId) === dev.id);
  if (!row) return null;
  const online = row.Online ?? row.IsOnline;
  if (online === false || online === 0 || online === "false") return { availability: { status: "down" } };

  const status = row.Status ?? row.State;
  const states = ["closed", "open", "opening", "closing", "stopped"];
  let state = /^[0-4]$/.test(String(status)) ? states[status] : String(status).toLowerCase();
  if (!states.includes(state)) return null;
  const moving = row.Moving ?? row.IsMoving;
  if (moving === true || moving === 1) {
    if (state === "closed") state = "opening";
    else if (state === "open") state = "closing";
  }
  const cover = { state };
  if (state === "closed") cover.position = 0;
  else if (state === "open") cover.position = 1;
  else if (typeof row.Position === "number" && row.Position >= 0 && row.Position <= 100) {
    cover.position = row.Position / 100;
  }
  return { cover };
}

function encodeCommand(dev, cmd) {
  if (cmd.trait !== "cover" || dev.profile !== "gate") return null;
  const action = cmd.payload.action;
  const code = action === "open" ? 2 : action === "close" ? 5 : action === "stop" ? 129 : null;
  if (code === null || cmd.payload.position !== undefined) return null;
  return { method: "POST", path: "/api/automations/" + dev.id + "/commands/" + code };
}
