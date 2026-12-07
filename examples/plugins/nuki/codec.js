// Nuki smart locks through a Nuki Bridge's local HTTP API.
// /list answers for every lock paired with the bridge, so the hub sends it once a tick for all
// of them. The hub adds the bridge token to each call's query; this file never sees it.

// [{"nukiId":123,"deviceType":4,"name":"Front door","lastKnownState":{...}}, ...]
function identify(reply) {
  return reply.json()
    .filter((l) => l.nukiId !== undefined)
    .map((l) => ({
      id: `nuki-${l.nukiId}`,
      profile: "lock",
      name: l.name,
      data: { nukiId: l.nukiId, deviceType: l.deviceType ?? 0 },
    }));
}

function poll(dev) {
  return "/list";
}

// Nuki's state codes. Unlocking is still locked; locking is still unlocked.
const STATES = {
  1: [true, "locked"], 2: [true, "unlocking"], 3: [false, "unlocked"], 4: [false, "locking"],
  5: [false, "unlocked"], 6: [false, "unlocked"], 7: [false, "unlocked"], 254: [false, "jammed"],
};

// This lock's lastKnownState, out of the whole bridge's list.
function decodeState(dev, reply) {
  const s = reply.json().find((l) => l.nukiId === dev.data.nukiId)?.lastKnownState;
  if (!s || !STATES[s.state]) return null;
  const [locked, state] = STATES[s.state];
  const level = s.batteryChargeState;
  return { lock: { locked, state }, battery: level === undefined ? undefined : { level } };
}

// lockAction answers once the lock has finished turning (or given up): 2 locks, 1 unlocks.
function encodeCommand(dev, cmd) {
  if (cmd.trait !== "lock") return null;
  const { nukiId, deviceType } = dev.data;
  return { path: "/lockAction", query: { nukiId, deviceType, action: cmd.payload.locked ? 2 : 1 } };
}
