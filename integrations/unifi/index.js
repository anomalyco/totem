// Network and Protect: https://developer.ui.com/
export const spec = {
  id: "unifi", name: "UniFi", category: "security", summary: "Track phones and see camera events from your console.",
  capabilities: { lanHttp: { port: 443, tls: true, headers: { "X-API-Key": "secret://api_key" } } },
  profiles: { console: ["connection_status"], person: ["presence"], camera: ["motion", "camera_status", "detection", "doorbell_ring"] },
  fields: [
    { key: "host", label: "Console address", kind: "host", required: true },
    { key: "port", label: "HTTPS port", kind: "number" },
    { key: "api_key", label: "API key", kind: "secret", required: true },
    { key: "site", label: "Network site", kind: "text" },
    { key: "network", label: "Track network clients", kind: "toggle" },
    { key: "protect", label: "Read cameras", kind: "toggle" },
    { key: "integration_api", label: "Use the integration API", kind: "toggle" },
    { key: "legacy_network_api", label: "Use a self-hosted Network server", kind: "toggle" },
    { key: "tracked_clients", label: "Phones", kind: "group", items: [
      { key: "person", label: "Person", kind: "text", required: true },
      { key: "mac", label: "Wi-Fi address", kind: "text", required: true },
    ] },
    { key: "join_confirm_ms", label: "Arrival delay in milliseconds", kind: "number" },
    { key: "leave_after_ms", label: "Departure delay in milliseconds", kind: "number" },
    { key: "poll_interval_secs", label: "Update interval in seconds", kind: "number" },
  ],
};

const mac = value => String(value).toLowerCase().replace(/[:-]/g, "");
const instant = ms => new Date(ms).toISOString();
async function clients(get, d) {
  const site = d.site || "default";
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(site)) throw Error("Invalid site");
  if (d.integration_api === false) {
    const result = await get((d.legacy_network_api ? "" : "/proxy/network") + "/api/s/" + site + "/stat/sta");
    if (result.meta?.rc !== "ok" || !Array.isArray(result.data)) throw Error("Network unavailable");
    return result.data.slice(0, 512);
  }
  async function pages(path) {
    const rows = [];
    while (rows.length < 4096) {
      const page = await get("/proxy/network/integration/v1/sites" + path + "?offset=" + rows.length + "&limit=200");
      if (!Array.isArray(page.data) || page.offset !== rows.length || page.limit !== 200 ||
          page.count !== page.data.length || page.count > 200 || !Number.isInteger(page.totalCount) ||
          page.totalCount < rows.length + page.count) throw Error("Invalid network page");
      rows.push(...page.data);
      if (rows.length === page.totalCount) return rows;
      if (!page.count) break;
    }
    throw Error("Incomplete site");
  }
  const selected = (await pages("")).find(s => s.internalReference === site);
  if (!/^[a-f0-9-]{36}$/i.test(selected?.id)) throw Error("Unknown site");
  return pages("/" + selected.id + "/clients");
}

async function presence(ctx, phones, rows) {
  const now = ctx.clock.now(), d = ctx.settings;
  const addresses = new Set(rows.map(r => mac(r.macAddress ?? r.mac)));
  for (const phone of phones) {
    const home = addresses.has(mac(phone.mac));
    if (phone.seen !== home) { phone.seen = home; phone.since = now; }
    if (phone.home === home || now - phone.since < (home ? d.join_confirm_ms ?? 5000 : d.leave_after_ms ?? 60000)) continue;
    phone.home = home;
    const state = home ? "home" : "away";
    await ctx.bus.emit(phone.id, "presence", { state, confidence: 1, updated_at: instant(now), sources: [
      { source_id: "unifi", kind: "wifi", reported_state: state, effective_weight: 1, age_secs: 0 },
    ] });
  }
}

async function update(ctx, cameras, key, patch, event) {
  if (typeof key !== "string" || !/^[a-zA-Z0-9_-]{1,96}$/.test(key)) return;
  const old = cameras.get(key);
  if (!old && (event || cameras.size >= 64)) return;
  const slug = old?.slug ?? wrath.cameraId(cameras, key, patch.name, "device");
  if (!slug) return;
  const id = "cameras/" + slug;
  if (!old) await ctx.bus.mount({ id, name: String(patch.name || key).slice(0, 64), profile: "camera" });
  const c = event ? old : { ...old, ...patch, slug };
  const now = ctx.clock.now(), time = event?.start ?? now;
  if (!event) {
    const status = { online: [1, "CONNECTED", "connected", "ONLINE"].includes(c.state), updated_at: instant(now) };
    if (typeof c.isMotionDetected === "boolean") {
      status.motion_detected = c.isMotionDetected;
      await ctx.bus.emit(id, "motion", { detected: c.isMotionDetected });
    }
    if (typeof c.isSmartDetected === "boolean") status.smart_detected = c.isSmartDetected;
    if (c.lastMotion > 0) status.last_motion_at = instant(c.lastMotion);
    if (c.lastRing > 0) status.last_ring_at = instant(c.lastRing);
    await ctx.bus.emit(id, "camera.status", status);
    cameras.set(key, c);
  }
  const ring = event?.type === "ring" ? time : old && c.lastRing > (old.lastRing || 0) ? c.lastRing : 0;
  if (ring && ring !== c.rang) {
    const h = ctx.crypto.sha256(key + ":" + ring);
    const ring_id = [h.slice(0, 8), h.slice(8, 12), "4" + h.slice(13, 16), "8" + h.slice(17, 20), h.slice(20, 32)].join("-");
    await ctx.bus.emit(id, "doorbell.ring", { ring_id, pressed_at: instant(ring) });
    c.rang = ring;
  }
  if (!event && !(c.isSmartDetected && !old?.isSmartDetected)) return;
  const types = event?.smartDetectTypes ?? (event ? [event.type] : c.smartDetectTypes);
  if (!Array.isArray(types)) return;
  for (const label of new Set(types.slice(0, 16))) {
    const kind = label === "animal" ? "pet" : label;
    if (!["person", "vehicle", "package", "pet"].includes(kind)) continue;
    const score = event?.score ?? 1;
    const hit = { kind, confidence: Math.max(0, Math.min(1, score > 1 ? score / 100 : score)), observed_at: instant(time) };
    if (typeof event?.zone === "string") hit.zone = event.zone.slice(0, 64);
    await ctx.bus.emit(id, "detection", hit);
  }
}

export async function run(ctx) {
  const d = ctx.settings, phones = (d.tracked_clients ?? []).map(p => ({ ...p, id: "presence/" + p.person }));
  const cameras = new Map();
  await ctx.bus.mount({ id: "console", profile: "console" });
  for (const p of phones) await ctx.bus.mount({ id: p.id, profile: "person" });
  async function get(path) {
    const reply = await ctx.http.fetch({ host: d.host, path });
    if (!reply.ok) throw Error("Console unavailable");
    return reply.json();
  }
  let streaming = false, signedIn = d.network === false;
  while (true) {
    let ok = false;
    if (d.network !== false) {
      try {
        await presence(ctx, phones, await clients(get, d));
        signedIn = ok = true;
      } catch {}
    }
    // Network is the primary sign-in when enabled. Do not try a second
    // resource with a refused credential during startup.
    if (d.protect !== false && !streaming && signedIn) {
      try {
        const classic = d.integration_api === false;
        const result = await get("/proxy/protect/" + (classic ? "api/bootstrap" : "integration/v1/cameras"));
        const rows = classic ? result.cameras : result;
        for (const c of rows.slice(0, 64)) await update(ctx, cameras, c.id, c);
        ok = true;
        if (classic && ctx.stream && result.lastUpdateId) {
          await ctx.stream.open({ cursor: result.lastUpdateId });
          streaming = true;
        }
      } catch {}
    }
    await ctx.bus.emit("console", "availability", { status: ok || streaming ? "up" : "down" });
    const until = ctx.clock.now() + Math.max(1, d.poll_interval_secs || 15) * 1000;
    while (streaming && ctx.clock.now() < until) {
      try {
        const packet = await ctx.stream.read(Math.min(5000, until - ctx.clock.now()));
        if (!packet) continue;
        const [a, body] = packet;
        if (a.modelKey === "camera" && ["add", "update"].includes(a.action)) await update(ctx, cameras, a.id, body);
        if (a.modelKey === "event" && a.action === "add") await update(ctx, cameras, body.camera, {}, body);
      } catch { streaming = false; }
    }
    if (!streaming) await ctx.clock.sleep(Math.max(1, until - ctx.clock.now()));
  }
}
