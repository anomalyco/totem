// TP-Link Kasa plugs and power strips (the legacy local protocol), over UDP on port 9999.
// JSON obfuscated with an autokey XOR, so this codec writes its own probe and poll bytes.
// One get_sysinfo + get_realtime datagram says what a device is and what it is doing.

const SYSINFO = '{"system":{"get_sysinfo":{}},"emeter":{"get_realtime":{}}}';

// Kasa's cipher: each byte XOR the previous ciphertext byte, starting from 171.
function encrypt(text) {
  let key = 171;
  return new TextEncoder().encode(text).map((b) => (key ^= b));
}

function decrypt(bytes) {
  let key = 171;
  const plain = bytes.map((b) => { const p = key ^ b; key = b; return p; });
  return JSON.parse(new TextDecoder().decode(plain));
}

function probe() { return encrypt(SYSINFO); }
function poll(dev) { return encrypt(SYSINFO); }

// A plug is one Thing; each outlet of a strip is one, by its child id.
function identify(reply) {
  const info = decrypt(reply.bytes).system?.get_sysinfo;
  const id = info && (info.deviceId || info.mac);
  if (!id) return [];
  if (!info.children || info.children.length === 0) {
    const metered = (info.feature || "").includes("ENE");
    return [{ id, profile: metered ? "metered" : "plug", name: info.alias }];
  }
  return info.children.map((o) => ({ id: o.id, profile: "plug", name: o.alias, data: { outlet: o.id } }));
}

// Older firmware reports power in W and total in kWh; newer power_mw and total_wh.
function decodeState(dev, reply) {
  const v = decrypt(reply.bytes), info = v.system?.get_sysinfo;
  if (!info) return null;
  const outlet = dev.data?.outlet;
  const on = outlet ? (info.children || []).find((o) => o.id === outlet)?.state : info.relay_state;
  const m = v.emeter?.get_realtime || {};
  const watts = m.power_mw !== undefined ? m.power_mw / 1000 : m.power;
  const kwh = m.total_wh !== undefined ? m.total_wh / 1000 : m.total;
  return {
    switch: on === undefined ? undefined : { on: on === 1 },
    power: watts === undefined ? undefined : { watts },
    energy: kwh === undefined ? undefined : { kwh },
  };
}

function encodeCommand(dev, cmd) {
  if (cmd.trait !== "switch") return null;
  const msg = { system: { set_relay_state: { state: cmd.payload.on ? 1 : 0 } } };
  if (dev.data?.outlet) msg.context = { child_ids: [dev.data.outlet] };
  return encrypt(JSON.stringify(msg));
}
