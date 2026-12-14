// Ring publishes no API. This is written from public descriptions of what its own app asks
// its cloud: https://github.com/dgreif/ring/wiki and https://python-ring-doorbell.readthedocs.io
const RING_MS = 120000, MOTION_MS = 60000;

function identify(reply) {
  const body = reply.json(), found = [];
  for (const bell of [...(body.doorbots || []), ...(body.authorized_doorbots || [])]) {
    if (!bell || !/^[0-9]+$/.test(String(bell.id))) continue;
    // Battery and connection come with the device list, so they are as fresh as discovery.
    const level = bell.battery_life == null ? NaN : Number(bell.battery_life);
    const data = { online: bell.alerts?.connection !== "offline" };
    if (Number.isFinite(level)) data.battery = Math.min(100, Math.max(0, level));
    found.push({ id: String(bell.id), profile: "doorbell", name: bell.description, data });
  }
  return found;
}

function poll(dev) {
  return { path: "/clients_api/doorbots/" + dev.id + "/history", query: { limit: "5" } };
}

function decodeState(dev, reply) {
  const events = reply.json();
  if (!Array.isArray(events)) return null;
  const data = dev.data || {};
  if (data.online === false) return { availability: { status: "down" } };
  // The newest event of a kind, if it happened within `window` of now. History is newest first.
  const recent = (kind, window) => events.find((e) => {
    const age = e && e.kind === kind ? Date.now() - Date.parse(e.created_at) : NaN;
    return age >= 0 && age < window && e.id != null;
  });
  const facts = { motion: { detected: Boolean(recent("motion", MOTION_MS)) } };
  // The same press is in every reply until it ages out: `event` names it, so the hub
  // publishes it once.
  const ring = recent("ding", RING_MS);
  if (ring) facts.button = { action: "press", event: String(ring.id) };
  if (data.battery !== undefined) facts.battery = { level: data.battery };
  return facts;
}