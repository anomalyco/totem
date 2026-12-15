// https://community.home-assistant.io/t/schlage-encode-wifi/108826?page=3
// A single list request reads every lock. Only writes address an individual device.
function locks(reply) {
  const rows = reply.json();
  return Array.isArray(rows) ? rows.slice(0, 256) : [];
}

const deviceId = (id) => typeof id === "string" && /^[a-zA-Z0-9_:+/=-]{1,128}$/.test(id);

function identify(reply) {
  return locks(reply)
    .filter((lock) => deviceId(lock?.deviceId) && lock.attributes)
    .map((lock) => ({ id: lock.deviceId, profile: "lock",
      name: typeof lock.name === "string" ? lock.name.slice(0, 128) : undefined }));
}

function poll(dev) {
  return { path: "/v1/devices", query: { archetype: "lock" } };
}

function decodeState(dev, reply) {
  const a = locks(reply).find((lock) => lock?.deviceId === dev.id)?.attributes;
  if (!a) return null;
  const facts = {}, raw = a.lockState, level = a.batteryLevel;
  const state = typeof raw === "string" ? raw.toLowerCase()
    : Number.isInteger(raw) ? ["unlocked", "locked", "jammed"][raw] : undefined;
  if (["locked", "unlocked", "jammed"].includes(state)) facts.lock = { locked: state === "locked", state };
  if (Number.isFinite(level) && level >= 0 && level <= 100) facts.battery = { level };
  return facts;
}

function encodeCommand(dev, cmd) {
  const locked = cmd.payload?.locked;
  if (cmd.trait !== "lock" || typeof locked !== "boolean" || !deviceId(dev.id)) return null;
  return { method: "PUT", path: "/v1/devices/" + encodeURIComponent(dev.id),
    body: { attributes: { lockState: locked ? 1 : 0 } } };
}
