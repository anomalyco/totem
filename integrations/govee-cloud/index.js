// Govee lights and plugs through the Govee cloud API (openapi.api.govee.com).
// The host adds the Govee-API-Key header from the vault on every call; this file never sees it.

export const spec = {
  id: "govee-cloud",
  name: "Govee Cloud",
  category: "lights",
  summary: "Govee lights and plugs, through Govee's cloud with your own API key.",
  capabilities: {
    cloudHttp: {
      baseUrl: "https://openapi.api.govee.com",
      headers: { "Govee-API-Key": "secret://api_key" },
    },
  },
  discovery: {
    probe: "/router/api/v1/user/devices",
    every_secs: 3600,
  },
  profiles: {
    plug: ["switch"],
    dimmable: ["switch", "brightness"],
    tunable: ["switch", "brightness", "color_temp"],
    color: ["switch", "brightness", "color", "color_temp"],
  },
  ranges: { kelvin: [2000, 9000] },
  fields: [
    {
      key: "api_key",
      label: "API key",
      kind: "secret",
      required: true,
      help: "In the Govee Home app: Profile, Settings, Apply for API Key. It arrives by email.",
    },
  ],
};

const POLL_MS = 60000;

function body(device, capability) {
  const data = device.data || {};
  const payload = { sku: data.sku, device: data.device };
  if (capability) payload.capability = capability;
  return { requestId: `wrath-${Math.floor(Math.random() * 1e9)}`, payload };
}

function rgbOf(p) {
  if (p.r !== undefined) return (p.r << 16) | (p.g << 8) | p.b;
  const rgb = wrath.hsToRgb(p.hue, p.saturation ?? 1);
  return (rgb.r << 16) | (rgb.g << 8) | rgb.b;
}

function decodeState(reply) {
  const caps = (reply.json().payload || {}).capabilities || [];
  const value = (instance) => {
    const cap = caps.find(c => c.instance === instance);
    return cap?.state?.value;
  };
  const on = value("powerSwitch");
  const level = value("brightness");
  const kelvin = value("colorTemperatureK");
  const rgb = value("colorRgb");
  const online = value("online");
  const facts = wrath.lightReadings(level, kelvin);
  if (online === false) facts.availability = { status: "down" };
  if (on !== undefined) facts.switch = { on: on === 1 };
  if (!facts.color_temp && Number.isInteger(rgb) && rgb >= 0 && rgb <= 0xffffff) {
    const channels = { r: (rgb >> 16) & 255, g: (rgb >> 8) & 255, b: rgb & 255 };
    facts.color = { ...channels, ...wrath.rgbToHs(channels) };
  }
  return facts;
}

function encodeCommand(cmd) {
  const p = cmd.payload || {};
  const set = {
    switch: () => ["on_off", "powerSwitch", p.on ? 1 : 0],
    brightness: () => ["range", "brightness", Math.min(100, Math.max(1, Math.round(p.level * 100)))],
    color_temp: () => ["color_setting", "colorTemperatureK", p.kelvin],
    color: () => ["color_setting", "colorRgb", rgbOf(p)],
  }[cmd.trait];
  if (!set) return null;
  const [type, instance, value] = set();
  return { type: "devices.capabilities." + type, instance, value };
}

export async function run(ctx) {
  const devices = new Map();
  const retries = new Map();

  async function discover() {
    const reply = await ctx.http.fetch({ path: "/router/api/v1/user/devices" });
    if (!reply.ok) throw new Error("Govee devices request failed");
    const data = reply.json().data || [];
    const found = [];
    for (const d of data) {
      const caps = d.capabilities || [];
      const can = (instance) => caps.some(cap => cap.instance === instance);
      const profile = can("colorRgb") ? "color"
        : can("colorTemperatureK") ? "tunable"
        : can("brightness") ? "dimmable"
        : can("powerSwitch") ? "plug" : null;
      if (!profile || !d.device || !d.sku) continue;
      found.push({
        id: wrath.deviceId(d.device),
        profile,
        name: d.deviceName || d.device,
        data: { sku: d.sku, device: d.device },
      });
    }
    for (const device of found) {
      if (devices.has(device.id)) continue;
      await ctx.bus.mount(device);
      devices.set(device.id, device);
      await refresh(device);
    }
  }

  async function pollDevice(device) {
    const reply = await ctx.http.fetch({
      method: "POST",
      path: "/router/api/v1/device/state",
      body: body(device),
    });
    if (reply.ok === false) throw new Error("poll failed");
    const facts = decodeState(reply);
    let confirmed = false;
    let offline = false;
    for (const name of Object.keys(facts)) {
      if (name !== "availability" && !spec.profiles[device.profile].includes(name)) continue;
      if (name === "availability" && facts[name].status === "down") offline = true;
      if (await ctx.bus.emit(device.id, name, facts[name])) confirmed = true;
    }
    return { confirmed, offline };
  }

  async function refresh(device) {
    const retry = retries.get(device.id);
    if (retry && retry.after > ctx.clock.now()) return;
    try {
      const result = await pollDevice(device);
      if ((!retry || retry.count >= 3) && !result.offline) {
        await ctx.bus.emit(device.id, "availability", { status: "up" });
      }
      retries.delete(device.id);
    } catch (failure) {
      const count = retry ? retry.count + 1 : 1;
      if (count === 3) {
        await ctx.bus.emit(device.id, "availability", { status: "down" });
      }
      retries.set(device.id, {
        count,
        after: ctx.clock.now() + wrath.backoff(count, POLL_MS, 1800000),
      });
    }
  }

  async function command(cmd) {
    const device = devices.get(cmd.id);
    const capability = device ? encodeCommand(cmd) : null;
    if (!device || !capability) {
      await ctx.bus.refuse();
      return;
    }
    try {
      const reply = await ctx.http.fetch({
        method: "POST",
        path: "/router/api/v1/device/control",
        body: body(device, capability),
      });
      if (!reply.ok) throw new Error("Govee control failed");
      if (!(await ctx.bus.emit(device.id, cmd.trait, cmd.payload))) {
        throw new Error("write not confirmed");
      }
      retries.delete(device.id);
    } catch (failure) {
      await ctx.bus.refuse();
    }
  }

  let ready = false;
  try {
    await discover();
    ready = true;
  } catch (failure) {
    ready = false;
  }
  let next = ctx.clock.now() + POLL_MS;
  while (true) {
    const wait = Math.max(0, next - ctx.clock.now());
    const event = await ctx.bus.nextCommand(wait, true);
    if (event) await command(event);
    if (!event || ctx.clock.now() >= next) {
      if (!ready) {
        try {
          await discover();
          ready = true;
        } catch (failure) {
          ready = false;
        }
      }
      for (const device of devices.values()) await refresh(device);
      next = ctx.clock.now() + POLL_MS;
    }
  }
}
