// UPnP AV: https://openconnectivity.org/developer/specifications/upnp-resources/upnp/
export const spec = {
  id: "sonos", name: "Sonos", category: "media", summary: "Play music, group speakers and make announcements.",
  capabilities: { lanHttp: { port: 1400 } }, discovery: { targetsField: "devices" },
  profiles: { speaker: ["media_player", "media_announce", "sonos_control"], group: ["speaker_group"], status: ["sonos_status"] },
  fields: [
    { key: "devices", label: "Speakers", kind: "group", required: true, items: [
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "speaker_id", label: "Speaker ID", kind: "text", required: true, help: "Find the ID starting with RINCON_ in the speaker details." },
      { key: "port", label: "Port", kind: "number" },
    ] },
    { key: "poll_interval_secs", label: "Update interval in seconds", kind: "number" },
    { key: "allowed_uri_hosts", label: "Media servers, separated by commas", kind: "text" },
    { key: "callback_host", label: "Hub address for speaker updates", kind: "host" },
    { key: "subscribe_events", label: "Listen for changes", kind: "toggle" },
  ],
};

const escapeXml = s => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const unescapeXml = s => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
function tag(xml, key) {
  const start = xml.indexOf("<" + key + ">");
  const end = xml.indexOf("</" + key + ">", start);
  return start < 0 || end < 0 ? "" : unescapeXml(xml.slice(start + key.length + 2, end));
}
async function soap(ctx, d, action, args = {}) {
  const topology = action === "GetZoneGroupState";
  const render = /^(Get|Set)(Volume|Mute)$/.test(action);
  const service = topology ? "ZoneGroupTopology" : render ? "RenderingControl" : "AVTransport";
  const urn = "urn:schemas-upnp-org:service:" + service + ":1";
  const fields = topology ? {} : { InstanceID: 0, ...(render ? { Channel: "Master" } : {}), ...args };
  const body = '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:' +
    action + ' xmlns:u="' + urn + '">' + Object.entries(fields).map(([k, v]) => "<" + k + ">" + escapeXml(v) + "</" + k + ">").join("") +
    "</u:" + action + "></s:Body></s:Envelope>";
  const reply = await ctx.http.fetch({ host: d.host, speaker: d.speaker_id, method: "POST", path: (topology ? "/" : "/MediaRenderer/") + service + "/Control",
    headers: { SOAPACTION: '"' + urn + "#" + action + '"', "Content-Type": 'text/xml; charset="utf-8"' }, body });
  if (!reply.ok || /<(?:s:)?Fault[ >]/.test(reply.text)) throw Error("Speaker unavailable");
  return reply.text;
}

async function snapshot(ctx, d) {
  const get = op => soap(ctx, d, op);
  const playback = tag(await get("GetTransportInfo"), "CurrentTransportState");
  const pos = await get("GetPositionInfo");
  const volume = tag(await get("GetVolume"), "CurrentVolume");
  const mute = tag(await get("GetMute"), "CurrentMute");
  if (!playback || !/^\d{1,3}$/.test(volume) || Number(volume) > 100 || !/^[01]$/.test(mute)) throw Error("Incomplete speaker state");
  const state = playback === "PLAYING" ? "playing" : playback === "PAUSED_PLAYBACK" ? "paused" : "idle";
  const player = { state, volume: Number(volume) / 100, muted: mute === "1" };
  const metadata = tag(pos, "TrackMetaData");
  for (const [key, field] of [["title", "dc:title"], ["artist", "dc:creator"]]) {
    const value = tag(metadata, field);
    if (value) player[key] = value.slice(0, 256);
  }
  return { player, metadata, uri: tag(pos, "TrackURI"), position: tag(pos, "RelTime") };
}

function checkUri(uri, allow) {
  const host = typeof uri === "string" && /^https?:\/\/([a-zA-Z0-9.-]+)(?::\d+)?(?:\/[^\s\\]*)?$/.exec(uri)?.[1];
  if (!host || uri.length > 2048) throw Error("Invalid URI");
  const parts = host.split(".");
  const local = parts.length === 4 && parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255) &&
    (parts[0] === "10" || host.startsWith("192.168.") || (parts[0] === "172" && +parts[1] >= 16 && +parts[1] <= 31));
  if (!local && !host.endsWith(".local") && !allow.includes(host)) throw Error("Media server not allowed");
}

async function control(ctx, d, cmd, stats) {
  const p = cmd.payload, action = p.action;
  const send = (name, args) => soap(ctx, d, name, args);
  const play = () => send("Play", { Speed: 1 });
  const uri = (CurrentURI, CurrentURIMetaData = "") => send("SetAVTransportURI", { CurrentURI, CurrentURIMetaData });
  const volume = DesiredVolume => send("SetVolume", { DesiredVolume });
  const mute = DesiredMute => send("SetMute", { DesiredMute });
  const seek = Target => send("Seek", { Unit: "REL_TIME", Target });
  if (cmd.trait === "media_player") {
    if (action === "play") return play();
    if (["pause", "next", "previous", "stop"].includes(action)) return send(action[0].toUpperCase() + action.slice(1));
    if (action === "mute" || action === "unmute") return mute(action === "mute" ? 1 : 0);
    if (action === "set_volume" && Number.isFinite(p.volume) && p.volume >= 0 && p.volume <= 1) return volume(Math.round(p.volume * 100));
    throw Error("Invalid player command");
  }
  if (cmd.trait === "sonos.control") {
    if (action === "seek" && /^\d{1,3}:[0-5]\d:[0-5]\d$/.test(p.position)) await seek(p.position);
    else if (action === "leave_group") await send("BecomeCoordinatorOfStandaloneGroup");
    else if (action === "join_group" && /^[A-Za-z0-9_-]{1,64}$/.test(p.coordinator) && p.coordinator) await uri("x-rincon:" + p.coordinator);
    else if (action === "play_uri") {
      checkUri(p.uri, (ctx.settings.allowed_uri_hosts || "").split(","));
      await uri(p.uri, p.metadata);
      await play();
    } else throw Error("Invalid control");
    await ctx.bus.emit(cmd.id, cmd.trait, { action });
    return;
  }
  if (action !== "announce") throw Error("Expected announcement");
  checkUri(p.uri, (ctx.settings.allowed_uri_hosts || "").split(","));
  const { kind = "tts", duration_ms = 8000, restore = true, volume: level = 45 } = p;
  if (!Number.isInteger(duration_ms) || duration_ms < 500 || duration_ms > 120000 ||
      !Number.isInteger(level) || level < 0 || level > 100 || !["tts", "doorbell", "intercom"].includes(kind)) throw Error("Invalid announcement");
  const old = await snapshot(ctx, d);
  const report = (phase, restored) => ctx.bus.emit(cmd.id, cmd.trait, { phase, kind, volume: level, duration_ms, restored });
  try {
    await volume(level);
    await mute(0);
    await uri(p.uri);
    await play();
    stats.announcements_started++;
    await report("started", false);
    await ctx.clock.sleep(duration_ms);
  } finally {
    await send("Stop");
    if (restore) {
      await volume(Math.round(old.player.volume * 100));
      await mute(old.player.muted ? 1 : 0);
      if (old.uri) await uri(old.uri, old.metadata);
      if (old.uri && /^\d+:\d\d:\d\d$/.test(old.position)) await seek(old.position);
      if (old.player.state === "playing") await play();
    }
  }
  stats.announcements_finished++;
  await report("finished", restore);
}

async function groups(ctx, d) {
  const xml = tag(await soap(ctx, d, "GetZoneGroupState"), "ZoneGroupState");
  let count = 0;
  for (const group of xml.split("<ZoneGroup ").slice(1, 65)) {
    const coordinator = /Coordinator="([\w-]{1,64})"/.exec(group)?.[1];
    if (!coordinator) continue;
    const id = "groups/" + coordinator;
    const members = [...group.matchAll(/<ZoneGroupMember [^>]*UUID="([\w-]{1,64})"/g)].slice(0, 64).map(m => m[1]);
    await ctx.bus.mount({ id, profile: "group", name: coordinator });
    await ctx.bus.emit(id, "speaker.group", { group_id: /\bID="([^"]+)"/.exec(group)?.[1] || coordinator,
      coordinator, members, member_count: members.length, multi_room: members.length > 1 });
    count++;
  }
  return count;
}

export async function run(ctx) {
  const { devices, poll_interval_secs = 30 } = ctx.settings;
  const speakers = new Map(devices.map(d => ["speakers/" + d.speaker_id, d]));
  for (const [id, d] of speakers) await ctx.bus.mount({ id, profile: "speaker", name: d.speaker_id });
  await ctx.bus.mount({ id: "status", profile: "status" });
  const stats = { speakers: speakers.size, groups: 0, subscriptions: 0, announcements_in_flight: 0,
    announcements_started: 0, announcements_finished: 0, consecutive_failures: 0 };
  let events = false;
  if (ctx.settings.subscribe_events) {
    try {
      await ctx.stream.open();
      events = true;
      stats.subscriptions = speakers.size * 3;
    } catch {}
  }
  let next = 0;
  while (true) {
    if (ctx.clock.now() >= next) {
      let ok = true;
      for (const [id, d] of speakers) {
        try {
          await ctx.bus.emit(id, "media_player", (await snapshot(ctx, d)).player);
          await ctx.bus.emit(id, "availability", { status: "up" });
        } catch {
          ok = false;
          await ctx.bus.emit(id, "availability", { status: "down" });
        }
      }
      try { stats.groups = await groups(ctx, devices[0]); } catch {}
      stats.consecutive_failures = ok ? 0 : stats.consecutive_failures + 1;
      await ctx.bus.emit("status", "sonos.status", { ...stats, last_poll_ok: ok, degraded: !ok });
      next = ctx.clock.now() + Math.max(1, poll_interval_secs) * 1000;
    }
    if (events) {
      try {
        const speaker = await ctx.stream.read(250);
        if (speaker && speakers.has("speakers/" + speaker)) next = 0;
      } catch { events = false; stats.subscriptions = 0; }
    }
    const cmd = await ctx.bus.nextCommand(events ? 1 : Math.max(0, next - ctx.clock.now()));
    if (!cmd) continue;
    try {
      await control(ctx, speakers.get(cmd.id), cmd, stats);
      next = 0;
    } catch { await ctx.bus.refuse(); }
  }
}
