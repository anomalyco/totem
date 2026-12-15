// Yeelight Wi-Fi bulbs and light strips over local TCP JSON-RPC (port 55443).
// Each message is one JSON line; newline framing belongs to the host.

export const spec = {
  id: "yeelight",
  name: "Yeelight",
  category: "lights",
  summary: "Yeelight Wi-Fi bulbs and strips over local TCP JSON-RPC.",
  capabilities: { tcp: { port: 55443, framing: "newline" } },
  discovery: {
    probe: '{"id":1,"method":"get_prop","params":["power","bright","ct","rgb","color_mode","name"]}',
    targetsField: "lights",
    ssdpSt: "wifi_bulb",
    every_secs: 300,
  },
  profiles: {
    mono: ["switch", "brightness"],
    tunable: ["switch", "brightness", "color_temp"],
    color: ["switch", "brightness", "color", "color_temp"],
  },
  ranges: { kelvin: [1700, 6500] },
};

const PROBE = {
  id: 1,
  method: "get_prop",
  params: ["power", "bright", "ct", "rgb", "color_mode", "name"],
};

function nameSlug(raw) {
  return String(raw || "").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function ssdpIdOf(target) {
  const props = target && target.properties;
  if (!props) return "";
  let raw = props.id;
  if (raw === undefined) {
    for (const key of Object.keys(props)) {
      if (key.toLowerCase() === "id") {
        raw = props[key];
        break;
      }
    }
  }
  return nameSlug(raw);
}

async function rpc(ctx, host, request) {
  await ctx.tcp.connect({ host });
  await ctx.tcp.send(JSON.stringify(request));
  const raw = await ctx.tcp.recv();
  await ctx.tcp.close();
  if (raw === null || raw === undefined) throw new Error("Yeelight connection closed");
  return JSON.parse(new TextDecoder().decode(raw));
}

function identify(reply, target) {
  const r = reply.json().result;
  if (!Array.isArray(r) || r.length < 6 || (r[0] !== "on" && r[0] !== "off")) return [];
  const profile = r[3] !== "" ? "color" : r[2] !== "" ? "tunable" : "mono";
  const rawName = String(r[5] || "").trim();
  const ssdpId = ssdpIdOf(target);
  const slug = nameSlug(rawName);
  const idPart = ssdpId || slug || profile;
  const id = wrath.deviceId("yeelight-" + idPart);
  const name = (target && target.name) || rawName || id;
  return [{ id, profile, name }];
}

function decodeState(reply) {
  const r = reply.json().result;
  if (!Array.isArray(r) || r.length < 6 || (r[0] !== "on" && r[0] !== "off")) return {};
  const bright = r[1] === "" ? undefined : Number(r[1]);
  const ct = r[2] === "" ? 0 : Number(r[2]);
  const rgb = r[3] === "" ? -1 : Number(r[3]);
  const inCt = r[4] === "2" || (r[3] === "" && ct > 0);
  const facts = { switch: { on: r[0] === "on" } };
  if (bright !== undefined && Number.isFinite(bright)) {
    facts.brightness = { level: bright / 100 };
  }
  if (inCt && ct > 0) facts.color_temp = { kelvin: ct };
  if (!inCt && rgb >= 0) {
    const red = (rgb >> 16) & 255;
    const green = (rgb >> 8) & 255;
    const blue = rgb & 255;
    const hs = wrath.rgbToHs(red, green, blue);
    facts.color = {
      hue: Math.round(hs.hue * 10) / 10,
      saturation: Math.round(hs.saturation * 1000) / 1000,
      r: red,
      g: green,
      b: blue,
    };
  }
  return facts;
}

export const run = wrath.definePollingIntegration({
  pollEveryMs: 10000,
  discover: async (ctx, target) => {
    let reply;
    try {
      reply = await rpc(ctx, target.host, PROBE);
    } catch (failure) {
      if (target && target.properties) return [];
      throw failure;
    }
    return identify({ json: () => reply }, target);
  },
  poll: async (device, ctx) => {
    const reply = await rpc(ctx, device.host, PROBE);
    return { json: () => reply };
  },
  decode: (device, reply) => decodeState(reply),
  actuate: async (ctx, device, cmd) => {
    const p = cmd.payload || {};
    let request = null;
    if (cmd.trait === "switch") {
      request = { id: 2, method: "set_power", params: [p.on ? "on" : "off", "smooth", 300] };
    } else if (cmd.trait === "brightness") {
      request = {
        id: 3,
        method: "set_bright",
        params: [Math.min(100, Math.max(1, Math.round(p.level * 100))), "smooth", 300],
      };
    } else if (cmd.trait === "color_temp") {
      request = { id: 4, method: "set_ct_abx", params: [p.kelvin, "smooth", 300] };
    } else if (cmd.trait === "color") {
      const color = p.r !== undefined ? p : wrath.hsToRgb(p.hue, p.saturation ?? 1);
      request = {
        id: 5,
        method: "set_rgb",
        params: [color.r * 65536 + color.g * 256 + color.b, "smooth", 300],
      };
    }
    if (!request) throw new Error("unsupported command");
    const reply = await rpc(ctx, device.host, request);
    if (reply && reply.error !== undefined) throw new Error("Yeelight refused the command");
  },
});
