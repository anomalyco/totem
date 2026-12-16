// Roku ECP: https://developer.roku.com/docs/developer-program/dev-tools/external-control-api.md
// BRAVIA REST API: https://pro-bravia.sony.net/develop/integrate/rest-api/spec/
export const spec = (() => {
  const authenticated = true;
  const fields = [{ key: "devices", label: "Televisions", kind: "group", required: true, items: [
    { key: "name", label: "Name", kind: "text", required: true },
    { key: "host", label: "Address", kind: "host", required: true },
    { key: "brand", label: "Brand", kind: "select", required: true, options: ["roku", "bravia"] },
    { key: "port", label: "Port", kind: "number" },
    { key: "id", label: "TV ID", kind: "text", help: "Leave blank to use the name. Keep the ID when renaming a TV used in a routine." },
  ] }, { key: "poll_interval_secs", label: "Update interval in seconds", kind: "number" }];
  if (authenticated) fields.push({ key: "key", label: "Pre-shared key", kind: "secret" });
  return {
    id: "tv", name: "Smart TVs", category: "media", summary: "Control Roku and Sony TVs on your network.",
    capabilities: { lanHttp: { port: 80, cleartext: authenticated, headers: authenticated ? { "X-Auth-PSK": "secret://key" } : {} } },
    profiles: { screen: ["television", "media_player"] }, discovery: { targetsField: "devices" }, fields,
  };
})();

function identifier(native) {
  let hash = 2166136261;
  for (const byte of new TextEncoder().encode(native)) hash = Math.imul(hash ^ byte, 16777619);
  return hash >>> 0;
}

function input(id, name) {
  return { input_id: id, input_name: name, identifier: identifier(id), is_configured: true };
}

const keys = ["Rewind", "FastForward", "Next", "Previous", "Up", "Down", "Left", "Right", "Select", "Back", "Back", "Play", "", "", "", "Info", "Home"];
function rokuKeys(p) {
  if (p.action === "volume_step" && Number.isInteger(p.steps) && Math.abs(p.steps) <= 20 && p.steps)
    return Array(Math.abs(p.steps)).fill("/keypress/" + (p.steps > 0 ? "VolumeUp" : "VolumeDown"));
  if (p.action === "remote_key") {
    const key = Number.isInteger(p.remote_key) ? keys[p.remote_key] : p.remote_key;
    if ([...keys, "VolumeUp", "VolumeDown", "VolumeMute", "Power", "PowerOff", "Options", "InstantReplay", "ChannelUp", "ChannelDown"].includes(key) && key)
      return ["/keypress/" + key];
  }
  if (p.action === "power_off") return ["/keypress/PowerOff"];
  if (p.action === "play" || p.action === "pause") return ["/keypress/" + (p.action === "play" ? "Play" : "Pause")];
  if (p.action === "launch_app" && typeof p.app === "string" && /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,79}$/.test(p.app)) return ["/launch/" + p.app];
  if (p.action === "select_input" && typeof p.input === "string" && /^tvinput\.[A-Za-z0-9_-]+$/.test(p.input)) return ["/launch/" + p.input];
  throw Error("Unsupported Roku action");
}

function sonyCommand(p) {
  const level = p.level ?? p.volume;
  switch (p.action) {
    case "power_on": case "power_off": return ["system", "setPowerStatus", ["active", p.action === "power_on"]];
    case "mute": case "unmute": return ["audio", "setAudioMute", [p.action === "mute"]];
    case "set_volume":
      if (Number.isFinite(level) && level >= 0 && level <= 1)
        return ["audio", "setAudioVolume", [{ volume: String(Math.round(level * 100)), ui: "on" }]];
      break;
    case "select_input":
      if (typeof p.input === "string" && /^extInput:[A-Za-z0-9?&=_-]{1,128}$/.test(p.input))
        return ["avContent", "setPlayContent", [{ uri: p.input }]];
  }
  throw Error("Unsupported TV action");
}

function command(payload, inputs) {
  const p = { ...payload };
  if (p.action) {
    const param = { select_input: "input", launch_app: "app", set_volume: p.volume != null ? "volume" : "level",
      remote_key: "remote_key", volume_step: "steps", select_source: "source" }[p.action];
    if (Object.keys(p).some(k => k !== "action" && k !== param)) throw Error("Choose one action");
  }
  if (p.action === "select_source") return { action: "select_input", input: p.source };
  if (p.action) return p;
  if (Object.keys(p).length !== 1) throw Error("Choose one action");
  if (typeof (p.on ?? p.active) === "boolean") return { action: (p.on ?? p.active) ? "power_on" : "power_off" };
  if (p.active_identifier != null) p.input = inputs.find(i => i.identifier === p.active_identifier)?.input_id;
  for (const [field, action] of Object.entries({ input: "select_input", level: "set_volume", remote_key: "remote_key", app: "launch_app", steps: "volume_step" }))
    if (p[field] != null) return { ...p, action };
  throw Error("Choose a TV action");
}

export async function run(ctx) {
  const device = ctx.settings.devices[0];
  const { host, brand, name } = device;
  const id = "tvs/" + (device.id ?? wrath.deviceId(name));
  await ctx.bus.mount({ id, name, profile: "screen" });
  let inputs = [], sequence = 0;
  async function fetch(path, method = "GET", body) {
    const response = await ctx.http.fetch({ host, path, method, body });
    if (!response.ok) throw Error("TV unavailable");
    return response;
  }
  async function rpc(service, method, params = []) {
    const reply = (await fetch("/sony/" + service, "POST", { method, params, id: ++sequence, version: "1.0" })).json();
    if (!Array.isArray(reply.result) || reply.error) throw Error("TV rejected the call");
    return reply.result[0];
  }
  async function read() {
    const tv = { dialect: brand, observed: true, configured_name: name }, player = { state: "idle" };
    if (brand === "roku") {
      const info = (await fetch("/query/device-info")).text;
      if (!info.includes("<device-info")) throw Error("Invalid TV response");
      const mode = /<power-mode>([^<]+)<\/power-mode>/.exec(info)?.[1];
      if (mode) tv.on = mode === "PowerOn";
      const apps = (await fetch("/query/apps")).text;
      inputs = [];
      for (const match of apps.matchAll(/<app [^>]*id="(tvinput\.[^"]{1,64})"[^>]*>([^<]{1,128})<\/app>/g)) {
        if (inputs.length < 32) inputs.push(input(match[1], match[2]));
      }
      const active = (await fetch("/query/active-app")).text;
      const app = /<app [^>]*id="([^"]+)"[^>]*>([^<]{1,128})<\/app>/.exec(active);
      if (app) {
        player.app = app[2];
        if (app[1].startsWith("tvinput.")) {
          player.source = app[1];
          tv.active_identifier = identifier(app[1]);
        }
      }
      const media = (await fetch("/query/media-player")).text;
      const state = /state="([^"]+)"/.exec(media)?.[1];
      if (state === "play" || state === "pause") player.state = state === "play" ? "playing" : "paused";
    } else if (brand === "bravia") {
      const power = await rpc("system", "getPowerStatus");
      if (!["active", "standby", "off"].includes(power?.status)) throw Error("Missing power status");
      tv.on = power.status === "active";
      if (tv.on) {
        const levels = await rpc("audio", "getVolumeInformation");
        const speaker = levels.find(v => v.target === "speaker") ?? levels[0];
        if (Number.isFinite(speaker?.volume)) player.volume = Math.max(0, Math.min(1, speaker.volume / 100));
        if (typeof speaker?.mute === "boolean") player.muted = speaker.mute;
        try {
          const sources = await rpc("avContent", "getContentList", [{ uri: "extInput:hdmi", stIdx: 0, cnt: 50 }]);
          inputs = sources.filter(s => s.uri?.startsWith("extInput:")).slice(0, 32).map(s => input(s.uri, s.title ?? s.uri));
        } catch { /* Older sets can omit the input list. */ }
      }
    } else throw Error("Unknown TV protocol");
    if (tv.on === false) player.state = "off";
    tv.inputs = inputs;
    if (player.volume != null) tv.level = player.volume;
    tv.paired = false;
    tv.wake_capable = false;
    await ctx.bus.emit(id, "media_player", player);
    await ctx.bus.emit(id, "tv", tv);
    await ctx.bus.emit(id, "availability", { status: "up" });
  }
  let next = 0;
  while (true) {
    if (ctx.clock.now() >= next) {
      try { await read(); } catch { await ctx.bus.emit(id, "availability", { status: "down" }); }
      next = ctx.clock.now() + (ctx.settings.poll_interval_secs ?? 30) * 1000;
    }
    try {
      const cmd = await ctx.bus.nextCommand(Math.max(0, next - ctx.clock.now()));
      if (!cmd) continue;
      const p = command(cmd.payload, inputs);
      if (brand === "bravia") await rpc(...sonyCommand(p));
      else for (const path of rokuKeys(p)) await fetch(path, "POST");
      await read();
      await ctx.bus.refuse();
    } catch { await ctx.bus.refuse(); }
  }
}
