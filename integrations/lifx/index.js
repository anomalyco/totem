// LIFX LAN protocol: https://lan.developer.lifx.com/docs/packet-contents
export const spec = {
  id: "lifx", name: "LIFX", category: "lights",
  summary: "LIFX bulbs and multizone strips on your network.",
  capabilities: { udp: { port: 56700 } },
  discovery: { targetsField: "lights", broadcast: true, every_secs: 60 },
  profiles: {
    light: ["switch", "brightness", "color", "color_temp"],
    zone: ["brightness", "color", "color_temp"],
  },
  ranges: { kelvin: [1500, 9000] },
};

let sequence = 0;
const source = 0x544f544d;

function packet(type, target, size = 0) {
  const bytes = new Uint8Array(36 + size);
  const view = new DataView(bytes.buffer);
  view.setUint16(0, bytes.length, true);
  view.setUint16(2, target ? 0x1400 : 0x3400, true);
  view.setUint32(4, source, true);
  if (target) bytes.set(target, 8);
  bytes[22] = 3;
  sequence = (sequence + 1) & 255;
  bytes[23] = sequence;
  view.setUint16(32, type, true);
  return bytes;
}

// Ignore delayed packets, unrelated datagrams and truncated replies.
function match(bytes, request, type, size) {
  if (bytes.length < 36 + size || bytes.length > 1024) return false;
  const view = new DataView(bytes.buffer);
  const length = view.getUint16(0, true);
  if (length < 36 + size || length > bytes.length || (view.getUint16(2, true) & 4095) !== 1024 ||
      view.getUint32(4, true) !== source || bytes[23] !== request[23] || view.getUint16(32, true) !== type) return false;
  for (let i = 8; i < 14; i++) {
    if (request[3] === 0x14 && bytes[i] !== request[i]) return false;
  }
  return true;
}

async function exchange(ctx, host, request, type, size) {
  return wrath.udpRequest(ctx, host, request, reply =>
    match(reply.bytes, request, type, size) ? reply.bytes : null);
}

const colors = new Map();
async function discoverAll(ctx) {
  const scan = packet(2);
  const names = new Map(ctx.targets.map(t => [t.host, t.name]));
  const answers = await wrath.discoverUdp(ctx, scan, reply => {
    const b = reply.bytes;
    if (!match(b, scan, 3, 5) || b[36] !== 1) return [];
    const mac = ctx.crypto.hexEncode(b.slice(8, 14));
    if (mac === "000000000000") return [];
    return [{ id: names.get(reply.host) || mac, data: { mac }, profile: "light" }];
  });
  const found = [];
  for (const light of answers) {
    names.delete(light.host);
    const mac = ctx.crypto.hexDecode(light.data.mac);
    try {
      const state = await exchange(ctx, light.host, packet(101, mac), 107, 12);
      if (light.name === light.data.mac && state.length >= 80) {
        const label = new TextDecoder().decode(state.slice(48, 80)).split("\x00")[0].trim();
        if (label) light.name = label;
      }
    } catch (failure) {
      // Keep the service response so the next poll can retry.
    }
    found.push(light);
    try {
      const query = packet(502, mac, 2);
      const zone = await exchange(ctx, light.host, query, 503, 10);
      for (let n = 0; n < zone[36] && found.length < 256; n++) {
        found.push({
          host: light.host, id: wrath.deviceId(light.id + "-zone-" + n),
          name: light.name + " zone " + (n + 1), profile: "zone", data: { mac: light.data.mac, zone: n },
        });
      }
    } catch (failure) {
      // Single-zone bulbs do not answer GetColorZones.
    }
  }
  for (const [host, name] of names) {
    if (!name) continue; // Unanswered passive probe, not a configured light.
    found.push({ id: wrath.deviceId(name || host), host, name: name || host, profile: "light", data: {} });
  }
  return found;
}

async function poll(device, ctx) {
  if (!device.data.mac) throw Error("Waiting for discovery");
  const mac = ctx.crypto.hexDecode(device.data.mac);
  const zone = device.data.zone;
  if (zone === undefined) return exchange(ctx, device.host, packet(101, mac), 107, 12);
  const query = packet(502, mac, 2);
  query[36] = query[37] = zone;
  const answer = await exchange(ctx, device.host, query, 503, 10);
  if (answer[37] !== zone) throw Error("Wrong zone");
  return answer;
}

function decode(device, bytes) {
  const view = new DataView(bytes.buffer);
  const start = device.profile === "zone" ? 38 : 36;
  const color = [0, 2, 4, 6].map(offset => view.getUint16(start + offset, true));
  colors.set(device.id, color);
  const facts = {
    brightness: { level: color[2] / 65535 },
    color: { hue: color[0] * 360 / 65535, saturation: color[1] / 65535 },
  };
  if (color[3] > 0) facts.color_temp = { kelvin: color[3], mireds: Math.round(1000000 / color[3]) };
  if (device.profile === "light") facts.switch = { on: view.getUint16(46, true) !== 0 };
  return facts;
}

async function actuate(ctx, device, cmd) {
  const p = cmd.payload;
  if (!device.data.mac) throw Error("Unknown light");
  const mac = ctx.crypto.hexDecode(device.data.mac);
  if (cmd.trait === "switch" && typeof p.on === "boolean") {
    const bytes = packet(117, mac, 6);
    const view = new DataView(bytes.buffer);
    view.setUint16(36, p.on ? 65535 : 0, true);
    view.setUint32(38, 250, true);
    await exchange(ctx, device.host, bytes, 118, 2);
    return;
  }
  const color = colors.get(device.id)?.slice();
  if (!color) throw Error("Read the light first");
  if (cmd.trait === "brightness" && Number.isFinite(p.level)) color[2] = Math.round(p.level * 65535);
  else if (cmd.trait === "color_temp" && Number.isFinite(p.kelvin)) color[3] = p.kelvin;
  else if (cmd.trait === "color" && p.hue >= 0 && p.hue <= 360 && p.saturation >= 0 && p.saturation <= 1) {
    color[0] = Math.round(p.hue * 65535 / 360);
    color[1] = Math.round(p.saturation * 65535);
  } else throw Error("Invalid light command");
  const zone = device.data.zone;
  const multi = zone !== undefined;
  const bytes = multi ? packet(501, mac, 15) : packet(102, mac, 13);
  const offset = multi ? 38 : 37;
  if (multi) {
    bytes[36] = bytes[37] = zone;
    bytes[50] = 1;
  }
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < 4; i++) view.setUint16(offset + i * 2, color[i], true);
  view.setUint32(offset + 8, 250, true);
  await exchange(ctx, device.host, bytes, multi ? 503 : 107, multi ? 10 : 12);
}

const devices = wrath.definePollingIntegration({ pollEveryMs: 15000, confirmGapMs: 300, downAfter: 1, discoverAll, poll, decode, actuate });

export async function run(ctx) {
  await devices(ctx);
}
