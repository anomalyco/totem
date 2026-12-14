// Ring publishes no API. This is written from public descriptions of what its own app asks
// its cloud: https://github.com/dgreif/ring/wiki and https://python-ring-doorbell.readthedocs.io
const RING_MS = 120000, MOTION_MS = 60000;

function identify(reply) {
  const body = reply.json(), found = [];
  for (const bell of [...(body.doorbots || []), ...(body.authorized_doorbots || [])]) {
    if (!bell || !/^[0-9]+$/.test(String(bell.id))) continue;
    // Battery and connection come with the device list, so they are as fresh as discovery:
    // "offline" is kept with the time it was read, and holds until the history says otherwise.
    const level = bell.battery_life == null ? NaN : Number(bell.battery_life);
    const data = { online: bell.alerts?.connection !== "offline" };
    if (!data.online) data.since = Date.now();
    if (Number.isFinite(level)) data.battery = Math.min(100, Math.max(0, level));
    found.push({ id: String(bell.id), profile: "doorbell", name: bell.description, data });
  }
  return found;
}

function poll(dev) {
  return { path: "/clients_api/doorbots/" + dev.id + "/history", query: { limit: "10" } };
}

function decodeState(dev, reply) {
  const events = reply.json();
  if (!Array.isArray(events)) return null;
  const data = dev.data || {}, now = Date.now();
  const at = (e) => (e && e.id != null ? Date.parse(e.created_at) : NaN);
  // Whether an event is of a kind and happened within `window` of now.
  const recent = (e, kind, window) => e && e.kind === kind && now - at(e) >= 0 && now - at(e) < window;
  const facts = {};
  // Every recent press, oldest first (the history is newest first): two can fall between two
  // reads. Each is in every reply until it ages out: `event` names it, so the hub publishes
  // it once.
  const rings = events.filter((e) => recent(e, "ding", RING_MS)).reverse();
  if (rings.length) facts.button = rings.map((e) => ({ action: "press", event: String(e.id) }));
  // The device list is read every 15 minutes and this history every 20 seconds, so "offline"
  // is old news once the doorbell has recorded anything since: a press is told either way.
  const back = events.some((e) => at(e) > data.since && at(e) <= now);
  if (data.online === false && !back) return { ...facts, availability: { status: "down" } };
  facts.motion = { detected: events.some((e) => recent(e, "motion", MOTION_MS)) };
  if (data.battery !== undefined) facts.battery = { level: data.battery };
  return facts;
}