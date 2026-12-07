// Shelly Plus and Pro (Gen2 and Gen3) relays and shutters, over local HTTP RPC.
// Shelly.GetStatus lists a device's components as "<kind>:<n>"; each switch:<n> and cover:<n>
// is one Thing. The hub answers the digest challenge from [http] auth: this file never sees
// the password.

function identify(reply) {
  const v = reply.json();
  const mac = v.sys && v.sys.mac;
  if (!mac) throw new Error("Shelly.GetStatus has no sys.mac");
  const found = [];
  for (const [key, status] of Object.entries(v)) {
    const [kind, n] = key.split(":");
    if (n === undefined || String(Number.parseInt(n, 10)) !== n) continue;
    const profile = kind === "cover" ? "shutter"
      : kind === "switch" ? (status.apower !== undefined ? "metered" : "relay") : null;
    if (profile) found.push({ id: `${mac}-${kind}${n}`, profile, data: { component: kind, id: Number(n) } });
  }
  return found;
}

// The whole device's status: every channel asks the same, so the hub sends it once a tick.
function poll(dev) {
  return "/rpc/Shelly.GetStatus";
}

// This channel's entry: {"output":true,"apower":12.5,"aenergy":{"total":1234.5}} for a relay,
// {"state":"stopped","current_pos":40} for a shutter. Energy arrives in Wh.
function decodeState(dev, reply) {
  const s = reply.json()[`${dev.data.component}:${dev.data.id}`];
  if (!s) return null;
  const cover = s.current_pos === undefined ? { state: s.state } : { state: s.state, position: s.current_pos / 100 };
  return {
    switch: s.output === undefined ? undefined : { on: s.output },
    power: s.apower === undefined ? undefined : { watts: s.apower },
    energy: s.aenergy ? { kwh: s.aenergy.total / 1000 } : undefined,
    cover: s.state === undefined ? undefined : cover,
  };
}

function encodeCommand(dev, cmd) {
  const id = dev.data.id, p = cmd.payload;
  if (cmd.trait === "switch") return { path: "/rpc/Switch.Set", query: { id, on: p.on } };
  if (cmd.trait !== "cover") return null;
  if (p.position !== undefined) {
    return { path: "/rpc/Cover.GoToPosition", query: { id, pos: Math.round(p.position * 100) } };
  }
  const method = { open: "Cover.Open", close: "Cover.Close", stop: "Cover.Stop" }[p.action];
  return method ? { path: `/rpc/${method}`, query: { id } } : null;
}
