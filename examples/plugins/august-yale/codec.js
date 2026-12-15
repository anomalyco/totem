// https://nolanbrown.medium.com/august-lock-rest-apis-the-basics-7ec7f31e7874
// The account lists locks by ID. The detail reply includes both DoorSense and battery.
const lockId = (id) => typeof id === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(id);

function identify(reply) {
  const locks = reply.json(), found = [];
  if (!locks || typeof locks !== "object" || Array.isArray(locks)) return [];
  for (const id of Object.keys(locks).slice(0, 256)) {
    const name = locks[id]?.LockName;
    if (lockId(id) && typeof name === "string") {
      found.push({ id, profile: "lock", name: name.slice(0, 128) });
    }
  }
  return found;
}

function poll(dev) {
  return lockId(dev.id) ? "/locks/" + dev.id : null;
}

function decodeState(dev, reply) {
  const lock = reply.json(), facts = {};
  if (!lock || (lock.LockID !== undefined && lock.LockID !== dev.id)) return null;
  const status = lock.LockStatus;
  if (status && status.valid !== false) {
    const state = status.status, door = status.doorState;
    if (["locked", "unlocked", "jammed"].includes(state)) facts.lock = { locked: state === "locked", state };
    if (door === "open" || door === "closed") facts.contact = { open: door === "open" };
  }
  // August reports the remaining fraction, e.g. 0.72 for 72 percent.
  const charge = lock.battery;
  if (Number.isFinite(charge) && charge >= 0 && charge <= 1) facts.battery = { level: Math.round(charge * 100) };
  return facts;
}

function encodeCommand(dev, cmd) {
  const locked = cmd.payload?.locked;
  if (cmd.trait !== "lock" || typeof locked !== "boolean" || !lockId(dev.id)) return null;
  return { method: "PUT", path: "/remoteoperate/" + dev.id + (locked ? "/lock" : "/unlock") };
}
