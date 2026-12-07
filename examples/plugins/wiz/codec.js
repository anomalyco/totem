// WiZ lights and plugs: JSON datagrams on UDP port 38899.
// getSystemConfig says what a device is, getPilot what it is doing, setPilot changes it.
// Finding devices, polling, reading back after a write and retries belong to the hub.

// ESP10_SOCKET_06 is a plug, ESP01_SHDW_01 dims, ESP05_SHTW_21 also tunes white and
// ESP01_SHRGB_03 does colour. Unknown means colour: the bulb refuses what it lacks.
function profileFor(module) {
  const m = module.toUpperCase();
  if (m.includes("SOCK") || m.includes("SHSW")) return "plug";
  if (m.includes("RGB")) return "color";
  if (m.includes("SHTW") || m.includes("_TW")) return "tunable";
  if (m.includes("SHDW") || m.includes("_DW")) return "dimmable";
  return "color";
}

function identify(reply) {
  const r = reply.json().result;
  if (!r || !r.mac || !r.moduleName) return [];
  return [{ id: r.mac, profile: profileFor(r.moduleName) }];
}

function rgbToHs(r, g, b) {
  const max = Math.max(r, g, b), d = max - Math.min(r, g, b);
  let h = 0;
  if (d > 0 && max === r) h = 60 * ((((g - b) / d) % 6) + 6) % 360;
  else if (d > 0 && max === g) h = 60 * ((b - r) / d + 2);
  else if (d > 0) h = 60 * ((r - g) / d + 4);
  return { hue: Math.round(h * 10) / 10, saturation: max === 0 ? 0 : Math.round((d / max) * 1000) / 1000 };
}

function hsToRgb(hue, sat) {
  const f = (n) => { const k = (n + hue / 60) % 6; return Math.round(255 * (1 - sat * Math.max(0, Math.min(k, 4 - k, 1)))); };
  return { r: f(5), g: f(3), b: f(1) };
}

// A getPilot reply. Anything else (a late setPilot ack) gives no facts: the hub reads again.
function decodeState(dev, reply) {
  const v = reply.json();
  if (v.method !== "getPilot" || !v.result) return null;
  const r = v.result;
  return {
    switch: { on: r.state === true },
    brightness: r.dimming === undefined ? undefined : { level: r.dimming / 100 },
    color_temp: r.temp > 0 ? { kelvin: r.temp } : undefined,
    color: r.r === undefined ? undefined : rgbToHs(r.r, r.g, r.b),
  };
}

// WiZ dims from 10 to 100 percent; the read-back says where it landed.
function encodeCommand(dev, cmd) {
  const p = cmd.payload;
  const params = {
    switch: () => ({ state: p.on }),
    brightness: () => ({ state: true, dimming: Math.min(100, Math.max(10, Math.round(p.level * 100))) }),
    color_temp: () => ({ state: true, temp: p.kelvin }),
    color: () => ({ state: true, ...(p.r !== undefined ? { r: p.r, g: p.g, b: p.b } : hsToRgb(p.hue, p.saturation ?? 1)) }),
  }[cmd.trait];
  return params ? { method: "setPilot", params: params() } : null;
}
