// https://docs.ntfy.sh/publish/ . The host pins each channel and signs webhook bytes.
export const spec = (() => {
  const auth = "hmacsha256";
  const tls = false;
  const fields = [
    { key: "channels", label: "Channels", kind: "group", required: true, help: "The first channel receives alerts by default.", items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "kind", label: "Service", kind: "select", required: true, options: ["ntfy", "webhook", "mock"] },
      { key: "url", label: "Local URL", kind: "text", help: "Enter a local HTTP or HTTPS address. HTTP is unencrypted." },
      { key: "topic", label: "Topic", kind: "text" },
    ] },
    { key: "allowed_cidrs", label: "Allowed networks", kind: "text", help: "Optional. Separate local ranges with commas." },
  ];
  if (auth) fields.push({ key: "secret", label: "Token or signing key", kind: "secret",
    help: "Required for a webhook. An ntfy token sent over HTTP crosses your network unencrypted." });
  return {
    id: "notify", name: "Notifications", category: "other", summary: "Send alerts through ntfy or a signed webhook.",
    capabilities: { lanHttp: { port: 80, tls: tls || undefined, cleartext: !tls && auth === "bearer",
      auth: auth ? { scheme: auth, secret: "secret" } : undefined } },
    profiles: { channel: ["notification"] }, fields,
  };
})();

const priorities = ["min", "low", "default", "high", "urgent"];
const size = s => new TextEncoder().encode(s).length;
function check(s, max) {
  return typeof s === "string" && !/[\x00-\x1f\x7f]/.test(s) && size(s) <= max;
}
function message(channel, p, sent_at) {
  const { body, title, priority = "default", tags = [], click_url, dedup_key } = p;
  const ntfy = channel.kind === "ntfy";
  if (Object.keys(p).some(k => !["channel", "title", "body", "priority", "tags", "click_url", "dedup_key"].includes(k))
      || (p.channel != null && p.channel !== channel.name) || !priorities.includes(priority)
      || typeof body !== "string" || !body.trim() || size(body) > (ntfy ? 4096 : 8192)
      || (title != null && !check(title, ntfy ? 250 : 256))
      || (click_url != null && (!check(click_url, 2048) || !/^https?:\/\/[^/\s]+/i.test(click_url)))
      || (dedup_key != null && (!check(dedup_key, 128) || !dedup_key))
      || !Array.isArray(tags) || tags.length > 16 || tags.some(tag => !check(tag, 64) || !/^[\x20-\x2b\x2d-\x7e]+$/.test(tag)))
    throw Error("Invalid notification");
  if (!ntfy) return { schema: "notify.send.request@1", channel: channel.name, body, title: title ?? null,
    priority, tags, click_url: click_url ?? null, dedup_key: dedup_key ?? null, sent_at };
  const wire = { topic: channel.topic, message: body, priority: priorities.indexOf(priority) + 1 };
  if (title) wire.title = title;
  if (click_url) wire.click = click_url;
  if (tags.length) wire.tags = tags;
  return wire;
}

function channelId(name) {
  if (/^[A-Za-z0-9._-]{1,64}$/.test(name) && name !== "." && name !== "..") return name;
  const stem = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 47).replace(/^-|-$/g, "");
  return (stem || "channel") + "-" + ctx.crypto.sha256(name).slice(0, 16);
}

export async function run(ctx) {
  const buckets = new Map(), delivered = new Map();
  let serial = 0;
  for (const channel of ctx.settings.channels) {
    try {
      const record = { name: channel.name, profile: "channel", data: channel };
      await ctx.bus.mount({ ...record, id: "channels/" + channelId(channel.name) });
      if (channel.name === (ctx.settings.default_channel ?? ctx.settings.channels[0].name))
        await ctx.bus.mount({ ...record, id: "send" });
    } catch {
      // A rejected channel must not prevent delivery to the remaining ones.
      continue;
    }
  }
  while (true) {
    try {
      const cmd = await ctx.bus.nextCommand();
      const channel = cmd.data, p = cmd.payload;
      const now = ctx.clock.now(), sent_at = new Date(now).toISOString();
      const body = message(channel, p, sent_at);
      const priority = p.priority ?? "default";
      const user = JSON.stringify([cmd.principal, channel.name]);
      const dedup = JSON.stringify([user, p.dedup_key]);
      const result = { channel: channel.name, sink: channel.kind, delivered: false, priority, deduplicated: false, sent_at };
      if (p.dedup_key && delivered.get(dedup) > now) {
        result.delivered = result.deduplicated = true;
      } else {
        const key = user + (priority === "urgent" ? ":urgent" : "");
        const capacity = priority === "urgent" ? 5 : 30;
        const bucket = buckets.get(key) ?? { time: now, tokens: capacity };
        bucket.tokens = Math.min(capacity, bucket.tokens + Math.max(0, now - bucket.time) / 1000);
        bucket.time = now;
        if (bucket.tokens < 1 || (!buckets.has(key) && buckets.size >= 256)) throw Error("Too many alerts");
        buckets.set(key, bucket);
        try {
          if (channel.kind === "mock") {
            result.delivered = true;
            result.message_id = "mock-" + (++serial);
          } else {
            const match = /^https?:\/\/([0-9.]+)(?::\d+)?(\/.*)?$/.exec(channel.url);
            const headers = channel.kind === "webhook" ? { "X-Wrath-Priority": priority, "X-Wrath-Channel": channel.name } : {};
            const reply = await ctx.http.fetch({ host: match[1], path: match[2] || "/", method: "POST", headers, body });
            result.status_code = reply.status;
            result.delivered = reply.ok;
            if (reply.ok && channel.kind === "ntfy") {
              try {
                const id = reply.json().id;
                if (check(id, 128)) result.message_id = id;
              } catch { /* A successful response need not include an id. */ }
            }
          }
        } catch { result.delivered = false; }
        if (result.delivered) {
          bucket.tokens--;
          if (p.dedup_key) {
            if (delivered.size >= 1024) delivered.delete(delivered.keys().next().value);
            delivered.set(dedup, now + 60000);
          }
        } else result.error = "Delivery failed";
      }
      await ctx.bus.emit(cmd.id, "notify.delivery", result);
    } catch { await ctx.bus.refuse(); }
  }
}
