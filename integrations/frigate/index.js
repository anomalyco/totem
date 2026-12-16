// Frigate: https://docs.frigate.video/integrations/api/
// Reolink CGI: https://support.reolink.com/
export const spec = {
  id: "frigate", name: "Frigate cameras", category: "security",
  summary: "See snapshots and motion alerts from Frigate and Reolink.",
  capabilities: { lanHttp: { port: 5000, cleartext: true, auth: { scheme: "bearer", secret: "token" } } },
  discovery: { targetsField: "devices" },
  profiles: { camera: ["motion", "detection", "doorbell_ring", "camera_snapshot"], source: ["connection_status"] },
  fields: [
    { key: "devices", label: "Recorders and cameras", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "backend", label: "Type", kind: "select", options: ["frigate", "reolink"], required: true },
      { key: "port", label: "Port", kind: "number" },
      { key: "authenticated", label: "Requires sign-in", kind: "toggle" },
      { key: "channel", label: "Channel", kind: "number" },
      { key: "username", label: "Reolink user name", kind: "text" },
      { key: "camera_allowlist", label: "Camera IDs, separated by commas", kind: "text" },
      { key: "poll_interval_secs", label: "Update interval in seconds", kind: "number" },
      { key: "event_lookback_secs", label: "Event history in seconds", kind: "number" },
      { key: "max_events_per_poll", label: "Events per update", kind: "number" },
    ] },
    { key: "token", label: "Access token", kind: "secret" },
  ],
};

function detection(row, size) {
  const kind = new Map([["person", "person"], ["people", "person"], ["package", "package"], ["dog", "pet"],
    ["cat", "pet"], ["dog_cat", "pet"], ["pet", "pet"], ...["car", "truck", "bus", "motorcycle", "bicycle", "vehicle"].map(k => [k, "vehicle"])]).get(row.label);
  const score = row.score ?? row.top_score ?? 0;
  if (!kind || row.false_positive || !Number.isFinite(score) || score < 0 || score > 1 ||
      !(row.start_time >= 0 && row.start_time < 1e11)) return;
  const out = { kind, confidence: score, observed_at: new Date(Math.round(row.start_time * 1000)).toISOString() };
  if (typeof row.zones?.[0] === "string") out.zone = row.zones[0].slice(0, 64);
  if (Array.isArray(row.box_px) && row.box_px.every(Number.isFinite)) {
    const [x, y, x2, y2] = row.box_px;
    if (x >= 0 && y >= 0 && x2 > x && y2 > y && x2 <= size?.width && y2 <= size?.height)
      out.bbox = { x: x / size.width, y: y / size.height, width: (x2 - x) / size.width, height: (y2 - y) / size.height };
  }
  return out;
}

export async function run(ctx) {
  const d = ctx.settings.devices[0], { host, channel = 0, backend } = d;
  const allow = (d.camera_allowlist || "").split(",").map(x => x.trim()).filter(Boolean);
  const cameras = new Map(), seen = new Set();
  let failures = 0, visitor = false, active = new Set(), configured = false;
  await ctx.bus.mount({ id: "source", profile: "source" });

  async function request(path, body) {
    const response = await ctx.http.fetch({ host, path, method: body ? "POST" : "GET", body });
    if (!response.ok) throw Error("Camera unavailable");
    return response.json();
  }
  async function camera(key, name, size) {
    if (cameras.has(key)) return cameras.get(key);
    if (cameras.size >= 64 || !/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,95}$/.test(key) || key.includes("..")) return;
    const slug = wrath.cameraId(cameras, key, name, "camera");
    if (!slug) return;
    if (allow.length && !allow.includes(key) && !allow.includes(slug)) return;
    const id = "cameras/" + slug;
    await ctx.bus.mount({ id, profile: "camera", name: String(name || key).slice(0, 64) });
    const track = { id, key, slug, size };
    cameras.set(key, track);
    return track;
  }
  async function snapshot(c, detecting, locator) {
    await ctx.bus.emit(c.id, "camera.snapshot", { camera: c.slug, kind: "jpeg", ...locator,
      detecting, requires_auth: !!d.authenticated, observed_at: new Date(ctx.clock.now()).toISOString() });
  }
  async function poll() {
    if (!configured) {
      const config = await request("/api/config");
      if (!config?.cameras) throw Error("No cameras");
      for (const [key, item] of Object.entries(config.cameras).slice(0, 64))
        if (item?.enabled !== false) await camera(key, item.friendly_name, item.detect);
      configured = true;
    }
    const stats = await request("/api/stats");
    for (const c of cameras.values()) {
      const detecting = stats.cameras?.[c.key]?.detection_fps > 0;
      await snapshot(c, detecting, { path: "/api/" + c.key + "/latest.jpg" });
      await ctx.bus.emit(c.id, "motion", { detected: detecting });
    }
    const after = Math.max(0, Math.floor(ctx.clock.now() / 1000) - (d.event_lookback_secs ?? 60));
    const limit = Math.max(1, Math.min(100, d.max_events_per_poll ?? 50));
    const events = await request("/api/events?after=" + after + "&limit=" + limit + "&include_thumbnails=0");
    for (const row of events.slice(0, limit)) {
      const c = cameras.get(row?.camera);
      if (!c || typeof row.id !== "string" || row.id.length > 128) continue;
      const hit = detection(row, c.size);
      const key = JSON.stringify([row.id, row.label, row.zones]);
      if (!hit || seen.has(key) || key.length > 512) continue;
      await ctx.bus.emit(c.id, "detection", hit);
      seen.add(key);
      if (seen.size > 1024) seen.delete(seen.values().next().value);
    }
  }
  async function reolink() {
    const commands = ["GetEvents", "GetMdState", "GetAiState"];
    if (!configured) commands.unshift("GetDevInfo");
    const rows = await request("/cgi-bin/api.cgi?cmd=" + commands[0] + "&channel=" + channel,
      commands.map(cmd => ({ cmd, action: 0, param: { channel } })));
    const values = new Map(rows.filter(r => r.code === 0).map(r => [r.cmd, r.value]));
    if (!values.size) throw Error("No channel data");
    const c = await camera("channel" + channel, values.get("GetDevInfo")?.DevInfo?.name);
    configured = true;
    if (!c) return;
    const events = values.get("GetEvents") || {};
    const motion = values.get("GetMdState")?.state ?? events.md?.alarm_state;
    if (motion != null) await ctx.bus.emit(c.id, "motion", { detected: motion === 1 });
    const now = ctx.clock.now();
    if (events.visitor?.alarm_state === 1 && !visitor) {
      const h = ctx.crypto.sha256(c.key + ":" + now);
      const ring_id = [h.slice(0, 8), h.slice(8, 12), "4" + h.slice(13, 16), "8" + h.slice(17, 20), h.slice(20, 32)].join("-");
      await ctx.bus.emit(c.id, "doorbell.ring", { ring_id, pressed_at: new Date(now).toISOString() });
    }
    visitor = events.visitor?.alarm_state === 1;
    const next = new Set();
    for (const [label, value] of Object.entries({ ...events.ai, ...values.get("GetAiState") })) {
      if ((value?.alarm_state ?? value) !== 1 || label === "channel") continue;
      next.add(label);
      const hit = detection({ label, score: 1, start_time: now / 1000 });
      if (hit && !active.has(label)) await ctx.bus.emit(c.id, "detection", hit);
    }
    active = next;
    await snapshot(c, active.size > 0, { path: "/cgi-bin/api.cgi", query: ["cmd=Snap", "channel=" + channel] });
  }
  while (true) {
    try {
      if (backend === "reolink") await reolink(); else await poll();
      failures = 0;
      await ctx.bus.emit("source", "availability", { status: "up" });
    } catch {
      if (++failures >= 3) await ctx.bus.emit("source", "availability", { status: "down" });
    }
    await ctx.clock.sleep(Math.max(1, d.poll_interval_secs || 10) * 1000);
  }
}
