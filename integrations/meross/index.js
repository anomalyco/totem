// Local Appliance protocol. The host signs each envelope and authenticates the reply.
export const spec = {
  id: "meross", name: "Meross", category: "lights",
  summary: "Plugs, power strips, bulbs and garage door openers on your network.",
  capabilities: { lanHttp: { port: 80, auth: { scheme: "signedmd5", secret: "key" } } },
  discovery: { targetsField: "devices", every_secs: 300 },
  profiles: {
    plug: ["switch", "power"], outlet: ["outlet", "power"],
    bulb: ["switch", "brightness", "color", "color_temp"], garage: ["cover"],
  },
  ranges: { kelvin: [2700, 6500] },
  fields: [
    { key: "devices", label: "Devices", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "family", label: "Type", kind: "select", options: ["plug", "outlet", "bulb", "garage"] },
      { key: "garage_channels", label: "Number of doors", kind: "number" },
    ] },
    { key: "key", label: "Device key", kind: "secret", required: true },
  ],
};

let sequence = 0;
async function request(ctx, host, topic, payload = {}, method = "GET") {
  const namespace = "Appliance." + topic;
  const time = ctx.clock.now();
  const messageId = ctx.crypto.md5(host + ":" + time + ":" + (++sequence));
  const header = { namespace, method, messageId, payloadVersion: 1, timestamp: Math.floor(time / 1000), from: "/appliance/wrath/publish" };
  const reply = await ctx.http.fetch({ host, path: "/config", method: "POST", body: { header, payload } });
  if (reply.status !== 200) throw Error("Device did not answer");
  const body = reply.json();
  if (body.header?.messageId !== messageId || body.header.namespace !== namespace ||
      body.header.method !== method + "ACK" || !body.payload || body.payload.error) {
    throw Error("Device refused request");
  }
  return body.payload;
}

function array(value) {
  return Array.isArray(value) ? value : value ? [value] : [];
}

function channelOf(items, n) {
  return array(items).find(item => (item?.channel ?? 0) === n);
}

async function discover(ctx, target) {
  const config = ctx.settings.devices.find(d => d.host === target.host);
  const info = await request(ctx, target.host, "System.All");
  const all = info.all ?? info.system?.all;
  if (!all?.system || all.system.online?.status === 0) throw Error("Offline");
  const model = String(all.system.hardware?.type || "").toLowerCase();
  const uuid = all.system.hardware?.uuid;
  const digest = all.digest || {};
  const relays = array(digest.togglex ?? digest.toggle);
  const profile = config.family || (
    /^msg|garage/.test(model) || digest.garageDoor ? "garage" :
    /^msl|bulb|light|lamp/.test(model) || digest.light ? "bulb" :
    relays.length > 1 ? "outlet" : "plug"
  );
  const channels = new Set();
  if (profile === "garage") {
    const count = config.garage_channels ?? 1;
    if (!Number.isInteger(count) || count < 1 || count > 16) throw Error("Invalid door count");
    for (let n = 0; n < count; n++) channels.add(n);
  } else if (profile === "outlet") {
    for (const relay of relays) {
      const n = relay?.channel;
      if (Number.isInteger(n) && n >= 0 && n < 16) channels.add(n);
    }
  }
  if (!channels.size) channels.add(0);
  const kind = profile === "garage" ? "cover" : profile === "plug" ? "switch" : profile;
  const found = [];
  for (const channel of channels) {
    const data = { channel };
    if (typeof uuid === "string" && /^[0-9a-fA-F]{8,64}$/.test(uuid)) data.uuid = uuid;
    const name = channels.size > 1 ? target.name + " " + (channel + 1) : target.name;
    found.push({ id: wrath.deviceId(target.name + "-" + kind + channel), name, profile, data });
  }
  return found;
}

async function door(ctx, device) {
  const channel = device.data.channel;
  const reply = await request(ctx, device.host, "GarageDoor.State", { state: { channel } });
  const row = channelOf(reply.state, channel);
  if (row?.doorEnable === 0 || ![0, 1].includes(row?.open)) throw Error("No door reading");
  return { cover: { position: row.open, state: row.open ? "open" : "closed" } };
}

function light(row) {
  const facts = {};
  if ([0, 1, true, false].includes(row?.onoff)) facts.switch = { on: !!row.onoff };
  if (Number.isFinite(row?.luminance) && row.luminance >= 0 && row.luminance <= 100) {
    facts.brightness = { level: row.luminance / 100 };
  }
  if (Number.isFinite(row?.temperature) && row.temperature >= 0 && row.temperature <= 100) {
    facts.color_temp = { kelvin: Math.round(2700 + row.temperature * 38) };
  }
  const rgb = row?.rgb;
  if (Number.isInteger(rgb) && rgb >= 0 && rgb <= 0xffffff) {
    const r = rgb >> 16, g = (rgb >> 8) & 255, b = rgb & 255;
    facts.color = { ...wrath.rgbToHs(r, g, b), r, g, b };
  }
  if (!Object.keys(facts).length) throw Error("No bulb reading");
  return facts;
}

async function poll(device, ctx) {
  if (device.profile === "garage") return door(ctx, device);
  const { host, data } = device;
  if (device.profile === "bulb") {
    const reply = await request(ctx, host, "Control.Light");
    return light(channelOf(reply.light, data.channel));
  }
  const reply = await request(ctx, host, "Control.ToggleX");
  const row = channelOf(reply.togglex ?? reply.toggle, data.channel);
  if (![0, 1, true, false].includes(row?.onoff)) throw Error("No switch reading");
  const facts = device.profile === "outlet" ? { outlet: { on: !!row.onoff } } : { switch: { on: !!row.onoff } };
  if (data.channel === 0) {
    try {
      const meter = await request(ctx, host, "Control.Electricity", { electricity: { channel: 0 } });
      const value = channelOf(meter.electricity, 0);
      if (Number.isFinite(value?.power) && value.power >= 0 && value.power <= 30000000) {
        facts.power = { watts: value.power / 1000 };
        if (Number.isFinite(value.voltage) && value.voltage >= 0 && value.voltage <= 5000) facts.power.volts = value.voltage / 10;
        if (Number.isFinite(value.current) && value.current >= 0 && value.current <= 100000) facts.power.amps = value.current / 1000;
      }
    } catch (failure) {
      // Plugs without a meter refuse the electricity namespace.
    }
  }
  return facts;
}

async function actuate(ctx, device, cmd) {
  const { channel, uuid } = device.data;
  const p = cmd.payload;
  const set = (topic, payload) => request(ctx, device.host, topic, payload, "SET");
  if (cmd.trait === "cover") {
    if (device.profile !== "garage" || (p.action !== undefined && p.position !== undefined)) throw Error("Choose one door action");
    const open = p.action === "open" || p.position === 1 ? 1 : p.action === "close" || p.position === 0 ? 0 : null;
    if (open === null) throw Error("Choose open or close");
    const state = { channel, open, execute: 1 };
    if (uuid) state.uuid = uuid;
    await wrath.confirmAfterWrite(ctx, () => set("GarageDoor.State", { state }),
      () => door(ctx, device), facts => facts.cover.position === open, 12, 500);
    return;
  }
  const value = { channel, onoff: 1 };
  if ((cmd.trait === "switch" || cmd.trait === "outlet") && typeof p.on === "boolean") value.onoff = Number(p.on);
  else if (cmd.trait === "brightness" && Number.isFinite(p.level)) {
    value.luminance = Math.round(p.level * 100);
    value.onoff = Number(value.luminance > 0);
  } else if (cmd.trait === "color_temp" && Number.isFinite(p.kelvin)) value.temperature = Math.round((p.kelvin - 2700) / 38);
  else if (cmd.trait === "color") {
    const { r, g, b } = p.r !== undefined ? p : wrath.hsToRgb(p.hue, p.saturation);
    if (![r, g, b].every(n => Number.isInteger(n) && n >= 0 && n <= 255)) throw Error("Invalid RGB");
    value.rgb = (r << 16) | (g << 8) | b;
  } else throw Error("Invalid command");
  if (device.profile === "bulb") await set("Control.Light", { light: value });
  else await set("Control.ToggleX", { togglex: value });
}

const devices = wrath.definePollingIntegration({ pollEveryMs: 15000, discover, poll, decode: (device, facts) => facts, actuate });

export async function run(ctx) {
  await devices(ctx);
}
