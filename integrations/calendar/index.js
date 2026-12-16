// RFC 5545 content lines: https://www.rfc-editor.org/rfc/rfc5545#section-3.1
export const spec = (() => {
  const authenticated = true;
  const tls = true;
  const fields = [
    { key: "host", label: "Server address", kind: "host", required: true },
    { key: "port", label: "Port", kind: "number" },
    { key: "scheme", label: "Connection", kind: "select", options: ["http", "https"] },
    { key: "feed_path", label: "Calendar path", kind: "text", required: true, help: "For example, /calendar.ics." },
  ];
  if (authenticated) fields.push({ key: "token", label: "Access token", kind: "secret", help: "Requires HTTPS." });
  return {
    id: "calendar", name: "Calendar", category: "other",
    summary: "Read events from a calendar feed on your network.",
    capabilities: { lanHttp: { port: 443, tls: tls || undefined,
      auth: authenticated ? { scheme: "bearer", secret: "token" } : undefined } },
    profiles: { event: ["calendar_event"], feed: ["calendar_feed"] }, fields,
  };
})();

function dateValue(raw) {
  const m = /^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)(Z?))?$/.exec(raw);
  if (!m) return raw;
  const y = Number(m[1]), month = Number(m[2]), day = Number(m[3]);
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  if (!month || month > 12 || !day || day > [0,31,leap ? 29 : 28,31,30,31,30,31,31,30,31,30,31][month]
      || Number(m[4]) > 23 || Number(m[5]) > 59 || Number(m[6]) > 60) return raw;
  const date = m[1] + "-" + m[2] + "-" + m[3];
  return m[4] ? date + "T" + m[4] + ":" + m[5] + ":" + m[6] + m[7] : date;
}

function text(raw) {
  return [...raw.replace(/\\([nN,;\\])/g, (_, c) => c === "n" || c === "N" ? "\n" : c)
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "")].slice(0, 1024).join("");
}

function key(event, dates) {
  const uid = event.uid ?? "";
  const slug = uid.replace(/[^A-Za-z0-9_.-]/g, "").replace(/^\.+/, "").slice(0, 64);
  if (slug && slug === uid) return slug;
  const encoder = new TextEncoder();
  const fingerprint = uid || [event.uid, event.summary, event.location, event.description,
    event.status, dates.start, event.start_tzid, dates.end, event.end_tzid]
    .map(s => s === undefined ? "-|" : encoder.encode(s).length + ":" + s + "|").join("");
  let hash = 14695981039346656037n;
  for (const byte of encoder.encode(fingerprint))
    hash = ((hash ^ BigInt(byte)) * 1099511628211n) & 0xffffffffffffffffn;
  return (slug || "unnamed") + "-" + hash.toString(16).padStart(16, "0");
}

function parse(source) {
  const lines = source.replace(/\r?\n[ \t]/g, "").split(/\r?\n/);
  if (lines.length > 20000) throw Error("Too many calendar lines");
  const events = new Map(), stack = [];
  let event, dates, skipped = 0, complete = false;
  for (const line of lines) {
    if (!line) continue;
    if (line.length > 65536) { skipped++; continue; }
    const parts = [];
    let quote = false, start = 0, value;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === '"') quote = !quote;
      if (quote || (c !== ";" && c !== ":")) continue;
      parts.push(line.slice(start, i));
      start = i + 1;
      if (c === ":") { value = line.slice(start); break; }
      if (parts.length > 32) break;
    }
    if (value === undefined) { skipped++; continue; }
    const name = parts.shift().toUpperCase();
    if (name === "BEGIN") {
      if (stack.length >= 16) throw Error("Calendar nested too deeply");
      stack.push(value.toUpperCase());
      if (stack.length === 2 && stack[0] === "VCALENDAR" && stack[1] === "VEVENT") { event = {}; dates = {}; }
    } else if (name === "END") {
      const kind = stack.pop();
      if (kind !== value.toUpperCase()) throw Error("Unbalanced calendar");
      if (!stack.length && kind === "VCALENDAR") complete = true;
      if (event && stack.length === 1 && kind === "VEVENT") {
        const id = "events/" + key(event, dates);
        if (!events.has(id)) events.set(id, event);
        event = undefined;
      }
    } else if (event && stack.length === 2) {
      const field = name === "DTSTART" ? "start" : name === "DTEND" ? "end" : name.toLowerCase();
      if (!["uid", "summary", "start", "end", "location", "description", "status"].includes(field) || field in event) continue;
      if (value.length > 4096) { skipped++; continue; }
      if (field === "start" || field === "end") {
        dates[field] = text(value);
        event[field] = dateValue(dates[field]);
        if (field === "start") event.all_day = /^\d{4}-\d\d-\d\d$/.test(event.start);
        const zone = parts.find(p => /^TZID=/i.test(p));
        if (zone) event[field + "_tzid"] = text(zone.slice(5).replace(/^"|"$/g, ""));
      } else event[field] = text(value);
    }
  }
  if (!complete || stack.length) throw Error("Incomplete calendar");
  return { events, skipped };
}

export async function run(ctx) {
  const active = new Set(), known = new Set();
  await ctx.bus.mount({ id: "feed", profile: "feed" });
  while (true) {
    try {
      const response = await ctx.http.fetch({ host: ctx.settings.host, path: ctx.settings.feed_path, headers: { Accept: "text/calendar" } });
      if (!response.ok) throw Error("Calendar unavailable");
      const { events, skipped } = parse(response.text);
      const accepted = new Map();
      for (const [id, event] of events) {
        if (accepted.size >= 2000 || (!known.has(id) && known.size >= 16384)) continue;
        known.add(id);
        accepted.set(id, event);
      }
      const omitted = events.size - accepted.size;
      if (!skipped && !omitted) {
        for (const id of active) {
          if (accepted.has(id)) continue;
          await ctx.bus.emit(id, "calendar.event", { status: "removed" });
          await ctx.bus.unmount(id);
          active.delete(id);
        }
      }
      for (const id of accepted.keys()) {
        if (active.size >= 4096 && !active.has(id)) accepted.delete(id);
        else active.add(id);
      }
      const missed = events.size - accepted.size;
      await ctx.bus.emit("feed", "calendar.feed", { status: missed ? "overflow" : skipped ? "truncated" : "ok",
        events: accepted.size, skipped_lines: skipped, skipped_events: missed, tracked_keys: active.size,
        lifetime_keys: known.size, lifetime_budget: 16384, budget_exhausted: known.size >= 16384, read_complete: !skipped && !missed });
      for (const [id, event] of accepted) {
        await ctx.bus.mount({ id, profile: "event" });
        await ctx.bus.emit(id, "calendar.event", event);
      }
      await ctx.bus.emit("feed", "availability", { status: "up" });
    } catch {
      await ctx.bus.emit("feed", "availability", { status: "down" });
    }
    await ctx.clock.sleep(60000);
  }
}
