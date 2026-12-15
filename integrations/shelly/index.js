// Shelly Plus and Pro (Gen2 and Gen3) relays and shutters over local HTTP RPC.
// The host answers the RFC 7616 digest challenge from the vault; this file never sees the password.

export const spec = {
  id: "shelly",
  name: "Shelly",
  category: "energy",
  summary: "Shelly Plus and Pro relays and shutters, with power metering, on your own network.",
  capabilities: {
    lanHttp: {
      port: 80,
      auth: { scheme: "digest", user: "admin", secret: "password" },
    },
  },
  discovery: {
    probe: "/rpc/Shelly.GetStatus",
    targetsField: "devices",
    every_secs: 600,
  },
  profiles: {
    metered: ["switch", "power", "energy"],
    relay: ["switch"],
    shutter: ["cover", "power", "energy"],
  },
  fields: [
    {
      key: "password",
      label: "Password",
      kind: "secret",
      help: "Only if you turned on authentication in the Shelly app.",
    },
  ],
};

const STATUS_PATH = "/rpc/Shelly.GetStatus";
const statusCache = new Map();

async function readStatus(ctx, host) {
  const now = ctx.clock.now();
  const hit = statusCache.get(host);
  if (hit && now - hit.at >= 0 && now - hit.at < 900) return hit.reply;
  const reply = await ctx.http.fetch({ host, path: STATUS_PATH });
  if (!reply.ok) throw new Error("Shelly.GetStatus failed");
  statusCache.set(host, { at: ctx.clock.now(), reply });
  return reply;
}

function identify(reply, baseName) {
  const v = reply.json();
  const mac = v.sys && v.sys.mac;
  if (!mac) throw new Error("Shelly.GetStatus has no sys.mac");
  const found = [];
  for (const [key, status] of Object.entries(v)) {
    if (!status) continue;
    const [kind, n] = key.split(":");
    if (n === undefined || String(Number.parseInt(n, 10)) !== n) continue;
    const profile = kind === "cover" ? "shutter"
      : kind === "switch" ? (status.apower !== undefined ? "metered" : "relay") : null;
    if (!profile) continue;
    const id = wrath.deviceId(mac + "-" + kind + n);
    const name = found.length === 0 ? baseName : baseName + " " + (found.length + 1);
    found.push({ id, profile, name, data: { component: kind, id: Number(n) } });
  }
  return found;
}

function decodeState(device, reply) {
  const v = reply.json();
  const data = device.data || {};
  const s = v[data.component + ":" + data.id];
  if (!s) return {};
  const facts = {};
  if (s.output !== undefined) facts.switch = { on: s.output };
  if (s.apower !== undefined) facts.power = { watts: s.apower };
  if (s.aenergy && s.aenergy.total !== undefined) facts.energy = { kwh: s.aenergy.total / 1000 };
  if (s.state !== undefined) {
    facts.cover = s.current_pos === undefined
      ? { state: s.state }
      : { state: s.state, position: s.current_pos / 100 };
  }
  return facts;
}

export const run = wrath.definePollingIntegration({
  pollEveryMs: 10000,
  discover: async (ctx, target) => {
    const reply = await readStatus(ctx, target.host);
    const baseName = target.name || target.host;
    return identify(reply, baseName);
  },
  poll: async (device, ctx) => await readStatus(ctx, device.host),
  decode: (device, reply) => decodeState(device, reply),
  actuate: async (ctx, device, cmd) => {
    const p = cmd.payload || {};
    const data = device.data || {};
    let request;
    if (cmd.trait === "switch") {
      request = {
        host: device.host,
        path: "/rpc/Switch.Set",
        query: { id: String(data.id), on: p.on ? "true" : "false" },
      };
    } else if (cmd.trait === "cover") {
      if (p.position !== undefined) {
        request = {
          host: device.host,
          path: "/rpc/Cover.GoToPosition",
          query: { id: String(data.id), pos: String(Math.round(p.position * 100)) },
        };
      } else {
        const method = { open: "Cover.Open", close: "Cover.Close", stop: "Cover.Stop" }[p.action];
        if (!method) throw new Error("unsupported cover action");
        request = { host: device.host, path: "/rpc/" + method, query: { id: String(data.id) } };
      }
    } else {
      throw new Error("unsupported command");
    }
    statusCache.delete(device.host);
    const reply = await ctx.http.fetch(request);
    if (!reply.ok) throw new Error("Shelly RPC failed");
    statusCache.delete(device.host);
  },
});
