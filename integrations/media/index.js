// A JSON bridge exposes a snapshot and returns the changed player after each write.
export const spec = (() => {
  const authenticated = true;
  const tls = true;
  const fields = [
    { key: "host", label: "Server address", kind: "host", required: true },
    { key: "port", label: "Port", kind: "number" },
    { key: "scheme", label: "Connection", kind: "select", options: ["http", "https"] },
    { key: "path", label: "Base path", kind: "text" },
    { key: "initial_players", label: "Player IDs", kind: "text", help: "Separate IDs with commas to list players before the first update." },
    { key: "snapshot_period_secs", label: "Update interval in seconds", kind: "number" },
  ];
  if (authenticated) fields.push({ key: "token", label: "Access token", kind: "secret", help: "Requires HTTPS." });
  return {
    id: "media", name: "Media players", category: "media",
    summary: "Control players through a local media server.",
    capabilities: { lanHttp: { port: 443, tls: tls || undefined,
      auth: authenticated ? { scheme: "bearer", secret: "token" } : undefined } },
    profiles: { player: ["media_player"], status: ["media_status"] }, fields,
  };
})();

function clean(text) {
  if (typeof text !== "string") return undefined;
  return [...text.replace(/[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]/g, "")].slice(0, 256).join("") || undefined;
}

function decode(raw) {
  let { state, volume, muted, title, artist, app, source } = raw;
  switch (raw.dialect) {
    case "tv":
      state = raw.power ?? state;
      muted = raw.mute ?? muted;
      title = raw.programTitle ?? title;
      source = raw.inputSource ?? source;
      break;
    case "speaker":
      state = raw.mode ?? state;
      volume = raw.level;
      muted = muted ?? raw.mute;
      title = raw.track ?? title;
      artist = raw.performer ?? artist;
      source = raw.input ?? source;
      break;
    case "apple_tv":
      state = raw.playbackState ?? state;
      muted = muted ?? raw.mute;
      ({ title, artist, app } = raw.nowPlaying ?? {});
      break;
    case "sonos":
      state = raw.transportState ?? state;
      muted = raw.mute ?? muted;
      ({ title, artist, service: app, source } = raw.currentTrack ?? {});
      break;
    case "cast":
      state = raw.playerState ?? state;
      muted = volume?.muted ?? muted;
      volume = volume?.level;
      ({ title, artist } = raw.mediaMetadata ?? {});
  }
  const word = typeof state === "string" ? state.trim().toLowerCase() : "";
  const out = { state: /^(play|playing|on|buffering|loading|transitioning)$/.test(word) ? "playing"
    : /^(paused?|stop|stopped|paused_playback)$/.test(word) ? "paused"
    : /^(off|powered[ _]off|sleep|sleeping)$/.test(word) ? "off" : "idle" };
  if (Number.isFinite(volume)) {
    const scale = ["tv", "speaker", "sonos"].includes(raw.dialect) ? 100 : 1;
    out.volume = Math.max(0, Math.min(1, volume / scale));
  }
  if (typeof muted === "boolean") out.muted = muted;
  for (const [key, value] of Object.entries({ title, artist, app, source })) {
    const text = clean(value);
    if (text) out[key] = text;
  }
  return out;
}

function encode(p) {
  const action = p.action;
  const keys = Object.keys(p);
  if (action === "set_volume" && keys.length === 2 && Number.isFinite(p.volume) && p.volume >= 0 && p.volume <= 1)
    return { action, volume: p.volume };
  if (action === "select_source" && keys.length === 2 && clean(p.source)?.trim() && [...p.source].length <= 256)
    return { action, source: clean(p.source) };
  if (keys.length === 1 && ["play", "pause", "stop", "next", "previous", "mute", "unmute"].includes(action))
    return { action };
  throw Error("Invalid player command");
}

function validId(id) {
  return typeof id === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(id) && id !== "." && id !== "..";
}

export async function run(ctx) {
  const { host, path = "", snapshot_period_secs = 30 } = ctx.settings;
  const base = path.replace(/\/$/, "") + "/players";
  const known = new Set();
  let active = new Set(), failures = 0, next = 0;
  await ctx.bus.mount({ id: "status", profile: "status" });
  for (const item of (ctx.settings.initial_players ?? "").split(",")) {
    const player = item.trim();
    if (!validId(player) || known.size >= 64) continue;
    const id = "players/" + player;
    known.add(id);
    active.add(id);
    await ctx.bus.mount({ id, profile: "player", data: { dialect: "generic" } });
  }
  while (true) {
    if (ctx.clock.now() >= next) {
      const found = new Set();
      let total = 0;
      try {
        const reply = await ctx.http.fetch({ host, path: base });
        if (!reply.ok) throw Error("Snapshot failed");
        const body = reply.json();
        const rows = Array.isArray(body) ? body : body?.players;
        if (!Array.isArray(rows)) throw Error("Missing players");
        total = rows.length;
        for (const r of rows.slice(0, 64)) {
          if (!validId(r?.id)) continue;
          const id = "players/" + r.id;
          if (found.has(id) || (!known.has(id) && known.size >= 256)) continue;
          known.add(id);
          found.add(id);
          await ctx.bus.mount({ id, profile: "player", data: { dialect: r.dialect ?? "generic" } });
          await ctx.bus.emit(id, "media_player", decode(r));
          await ctx.bus.emit(id, "availability", { status: "up" });
        }
        if (total <= 64) {
          for (const id of active) if (!found.has(id)) await ctx.bus.unmount(id);
          active = found;
        } else for (const id of found) active.add(id);
        failures = 0;
      } catch {
        failures++;
        for (const id of active) await ctx.bus.emit(id, "availability", { status: "down" });
      }
      await ctx.bus.emit("status", "media.status", { snapshot_players: total, published_players: found.size,
        skipped_players: total - found.size, lifetime_players: known.size, lifetime_budget: 256, budget_exhausted: known.size >= 256,
        consecutive_failures: failures, last_snapshot_ok: failures === 0, degraded: failures > 0 || total > found.size });
      next = ctx.clock.now() + snapshot_period_secs * 1000;
    }
    const cmd = await ctx.bus.nextCommand(Math.max(0, next - ctx.clock.now()));
    if (!cmd) continue;
    try {
      const player = cmd.id.slice(8);
      const reply = await ctx.http.fetch({ host, method: "POST", path: base + "/" + player + "/command", body: encode(cmd.payload) });
      if (!reply.ok) throw Error("Write failed");
      const raw = reply.json();
      if (!raw || typeof raw !== "object" || (raw.id && raw.id !== player)) throw Error("Wrong player");
      await ctx.bus.emit(cmd.id, "media_player", decode({ dialect: cmd.data?.dialect ?? cmd.dialect, ...raw }));
      next = 0;
    } catch {
      await ctx.bus.refuse();
    }
  }
}
