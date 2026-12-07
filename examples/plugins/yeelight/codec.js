// Yeelight Wi-Fi bulbs and light strips over local TCP JSON-RPC (port 55443).
// Each message is one JSON line (newline framing owned by the hub).
// get_prop reads [power, bright, ct, rgb, color_mode, name]; unsupported slots arrive empty.

function identify(reply) {
  const r = reply.json().result;
  if (!Array.isArray(r) || r.length < 6 || (r[0] !== "on" && r[0] !== "off")) return [];
  const profile = r[3] !== "" ? "color" : r[2] !== "" ? "tunable" : "mono";
  const rawName = String(r[5] || "").trim();
  const slug = rawName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  const id = slug ? `yeelight-${slug}` : `yeelight-${profile}`;
  return [{ id, profile, ...(rawName ? { name: rawName } : {}) }];
}

function rgbToHs(r, g, b) {
  const hi = Math.max(r, g, b), d = hi - Math.min(r, g, b);
  let hue = 0;
  if (d > 0 && hi === r) hue = 60 * ((((g - b) / d) % 6) + 6) % 360;
  else if (d > 0 && hi === g) hue = 60 * ((b - r) / d + 2);
  else if (d > 0) hue = 60 * ((r - g) / d + 4);
  return { hue: Math.round(hue * 10) / 10, saturation: hi === 0 ? 0 : Math.round((d / hi) * 1000) / 1000 };
}

function hsToRgb(hue, sat) {
  const ch = (n) => { const k = (n + hue / 60) % 6; return Math.round(255 * (1 - sat * Math.max(0, Math.min(k, 4 - k, 1)))); };
  return { r: ch(5), g: ch(3), b: ch(1) };
}

// A get_prop reply carries six strings; set_* replies carry ["ok"] and yield no facts.
function decodeState(dev, reply) {
  const r = reply.json().result;
  if (!Array.isArray(r) || r.length < 6 || (r[0] !== "on" && r[0] !== "off")) return null;
  const bright = r[1] === "" ? undefined : Number(r[1]);
  const ct = r[2] === "" ? 0 : Number(r[2]);
  const rgb = r[3] === "" ? -1 : Number(r[3]);
  const inCt = r[4] === "2" || (r[3] === "" && ct > 0);
  let color;
  if (!inCt && rgb >= 0) {
    const red = (rgb >> 16) & 255, green = (rgb >> 8) & 255, blue = rgb & 255;
    color = { ...rgbToHs(red, green, blue), r: red, g: green, b: blue };
  }
  return {
    switch: { on: r[0] === "on" },
    brightness: bright === undefined ? undefined : { level: bright / 100 },
    color_temp: inCt && ct > 0 ? { kelvin: ct } : undefined,
    color,
  };
}

// Yeelight brightness runs 1..100; RGB is packed as r*65536 + g*256 + b.
function encodeCommand(dev, cmd) {
  const p = cmd.payload;
  if (cmd.trait === "switch") return { id: 2, method: "set_power", params: [p.on ? "on" : "off", "smooth", 300] };
  if (cmd.trait === "brightness") {
    return { id: 3, method: "set_bright", params: [Math.min(100, Math.max(1, Math.round(p.level * 100))), "smooth", 300] };
  }
  if (cmd.trait === "color_temp") return { id: 4, method: "set_ct_abx", params: [p.kelvin, "smooth", 300] };
  if (cmd.trait === "color") {
    const c = p.r !== undefined ? p : hsToRgb(p.hue, p.saturation ?? 1);
    return { id: 5, method: "set_rgb", params: [c.r * 65536 + c.g * 256 + c.b, "smooth", 300] };
  }
  return null;
}
