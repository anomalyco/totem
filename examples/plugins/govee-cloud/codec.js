// Govee lights and plugs through the Govee cloud API (openapi.api.govee.com).
// The hub adds the Govee-API-Key header from the vault on every call; this file never sees it.

// GET /router/api/v1/user/devices: each device with its model (sku) and abilities.
function identify(reply) {
  return (reply.json().data || []).flatMap((d) => {
    const can = (i) => (d.capabilities || []).some((c) => c.instance === i);
    const profile = can("colorRgb") ? "color" : can("brightness") ? "dimmable" : can("powerSwitch") ? "plug" : null;
    return profile && d.device && d.sku ? [{ id: d.device, profile, name: d.deviceName, data: { sku: d.sku } }] : [];
  });
}

// Every call names the device by id and model. The request id comes from the seed the hub
// gives this call, so a replay sends the same bytes.
function body(dev, capability) {
  const payload = { sku: dev.data.sku, device: dev.id };
  if (capability) payload.capability = capability;
  return { requestId: `totem-${Math.floor(Math.random() * 1e9)}`, payload };
}

function poll(dev) {
  return { method: "POST", path: "/router/api/v1/device/state", body: body(dev) };
}

// {"payload":{"capabilities":[{"instance":"powerSwitch","state":{"value":1}},...]}}.
// A colour temperature of 0 means the light is showing a colour instead.
function decodeState(dev, reply) {
  const caps = (reply.json().payload || {}).capabilities || [];
  const value = (i) => caps.find((c) => c.instance === i)?.state?.value;
  const on = value("powerSwitch"), level = value("brightness"), kelvin = value("colorTemperatureK"), rgb = value("colorRgb");
  return {
    availability: value("online") === false ? { status: "down" } : undefined,
    switch: on === undefined ? undefined : { on: on === 1 },
    brightness: level === undefined ? undefined : { level: level / 100 },
    color_temp: kelvin > 0 ? { kelvin } : undefined,
    color: !(kelvin > 0) && rgb !== undefined ? { r: (rgb >> 16) & 255, g: (rgb >> 8) & 255, b: rgb & 255 } : undefined,
  };
}

function rgbOf(p) {
  if (p.r !== undefined) return (p.r << 16) | (p.g << 8) | p.b;
  const f = (n) => { const k = (n + p.hue / 60) % 6; return Math.round(255 * (1 - (p.saturation ?? 1) * Math.max(0, Math.min(k, 4 - k, 1)))); };
  return (f(5) << 16) | (f(3) << 8) | f(1);
}

// Brightness is 1 to 100 percent; colour is (r << 16) | (g << 8) | b.
function encodeCommand(dev, cmd) {
  const p = cmd.payload;
  const set = {
    switch: () => ["on_off", "powerSwitch", p.on ? 1 : 0],
    brightness: () => ["range", "brightness", Math.min(100, Math.max(1, Math.round(p.level * 100)))],
    color_temp: () => ["color_setting", "colorTemperatureK", p.kelvin],
    color: () => ["color_setting", "colorRgb", rgbOf(p)],
  }[cmd.trait];
  if (!set) return null;
  const [type, instance, value] = set();
  const capability = { type: `devices.capabilities.${type}`, instance, value };
  return { method: "POST", path: "/router/api/v1/device/control", body: body(dev, capability) };
}
