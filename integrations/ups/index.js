// Network UPS Tools protocol: https://networkupstools.org/docs/developer-guide.chunked/netprotocol.html
export const spec = {
  id: "ups", name: "Battery backup (UPS)", category: "energy",
  summary: "Battery charge, runtime and power from Network UPS Tools servers.",
  capabilities: { tcp: { port: 3493, framing: "newline" } },
  discovery: { targetsField: "devices", every_secs: 300 },
  profiles: { unit: ["battery", "power"] },
  fields: [{
    key: "devices", label: "UPS servers", kind: "group", required: true,
    items: [{ key: "host", label: "Address", kind: "host", required: true },
            { key: "name", label: "Name", kind: "text" }],
  }],
};

function tokens(line) {
  const out = [];
  let word = "", quoted = false, started = false;
  function finish() {
    if (started) out.push(word);
    word = "";
    started = false;
  }
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "\\") {
      if (++i === line.length) throw Error("Incomplete escape");
      word += line[i];
      started = true;
    } else if (c === '"' && (quoted || !started)) {
      quoted = !quoted;
      started = true;
    } else if (!quoted && c === "#") break;
    else if (!quoted && (c === "=" || /\s/.test(c))) {
      finish();
      if (c === "=") out.push(c);
    } else {
      word += c;
      started = true;
    }
  }
  finish();
  if (quoted || out.length > 16) throw Error("Invalid UPS line");
  return out;
}

async function list(ctx, host, unit) {
  const command = unit ? "LIST VAR " + unit : "LIST UPS";
  await ctx.tcp.connect({ host });
  try {
    await ctx.tcp.send({ bytes: command, lf: true });
    const rows = [];
    for (let i = 0; i < 1024; i++) {
      const bytes = await ctx.tcp.recv();
      if (!bytes || bytes.length > 2048) throw Error("Invalid UPS response");
      const line = new TextDecoder().decode(bytes);
      if (!i && line === "BEGIN " + command) continue;
      if (!i || line.startsWith("ERR ")) throw Error("UPS list refused");
      if (line === "END " + command) return rows;
      const row = tokens(line);
      if (unit ? row[0] !== "VAR" || row[1] !== unit || row.length !== 4 : row[0] !== "UPS" || row.length !== 3) {
        throw Error("Unexpected UPS row");
      }
      rows.push(row);
    }
    throw Error("UPS list too long");
  } finally {
    await ctx.tcp.close();
  }
}

function decode(device, rows) {
  const vars = new Map(rows.map(row => [row[2], row[3]]));
  function reading(key, max) {
    const text = vars.get(key)?.replace(",", ".");
    if (!text || !/^\d+(\.\d+)?$/.test(text)) return undefined;
    const n = Number(text);
    return n <= max ? n : undefined;
  }
  const flags = (vars.get("ups.status") || "").toUpperCase().split(/\s+/).slice(0, 32);
  const level = reading("battery.charge", 100);
  const watts = reading("ups.realpower", 1000000);
  const facts = {};
  if (level !== undefined) {
    facts.battery = {
      level, low: flags.includes("LB"), replace: flags.includes("RB"),
      charging: flags.includes("CHRG") || vars.get("battery.charger.status")?.toLowerCase() === "charging",
    };
    const seconds = reading("battery.runtime", 31536000);
    if (seconds !== undefined) facts.battery.runtime_secs = Math.floor(seconds);
  }
  if (watts !== undefined) {
    facts.power = { watts };
    const voltage = reading("input.voltage", 1000);
    const load = reading("ups.load", 100);
    if (voltage !== undefined) facts.power.voltage = voltage;
    if (load !== undefined) facts.power.load_pct = load;
  }
  return facts;
}

const poll = wrath.definePollingIntegration({
  pollEveryMs: 15000,
  discover: async (ctx, target) => {
    const rows = await list(ctx, target.host);
    const found = [];
    for (const [, unit, description] of rows) {
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(unit)) continue;
      const prefix = ctx.targets.length > 1 ? (target.name || target.host) + "-" : "";
      found.push({ id: wrath.deviceId(prefix + unit), name: description || unit, profile: "unit", data: { unit } });
    }
    return found;
  },
  poll: (device, ctx) => list(ctx, device.host, device.data.unit),
  decode,
});

export async function run(ctx) {
  await poll(ctx);
}
