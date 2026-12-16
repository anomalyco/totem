// OpenSprinkler API: https://openthings.freshdesk.com/support/solutions/folders/5000096111
export const spec = (() => {
  const authenticated = true;
  return {
    id: "irrigation", name: "Irrigation", category: "other",
    summary: "Water garden zones with an OpenSprinkler controller.",
    capabilities: { lanHttp: { port: 80, cleartext: true, query: authenticated ? { pw: "secret://password" } : {} } },
    discovery: { targetsField: "devices", every_secs: 120 },
    profiles: { zone: ["valve"], controller: ["valve"] },
    fields: [
      { key: "devices", label: "Controllers", kind: "group", required: true, items: [
        { key: "name", label: "Name", kind: "text", required: true },
        { key: "host", label: "Address", kind: "host", required: true },
        { key: "port", label: "Port", kind: "number" },
        { key: "max_run_secs", label: "Longest run in seconds", kind: "number", help: "Defaults to 3600. At most 7200." },
        { key: "default_run_secs", label: "Usual run in seconds", kind: "number", help: "Defaults to 600." },
        { key: "max_rain_delay_hours", label: "Longest rain delay in hours", kind: "number" },
      ] },
      ...(authenticated ? [{ key: "password", label: "Password", kind: "secret", help: "Leave empty only if the controller ignores passwords." }] : []),
    ],
  };
})();

async function request(ctx, host, path, write = false) {
  const reply = await ctx.http.fetch({ host, path });
  if (!reply.ok) throw Error("Controller unavailable");
  const doc = reply.json();
  if (!doc || typeof doc !== "object" || (write || doc.result !== undefined) && doc.result !== 1) {
    throw Error("Controller refused request");
  }
  return doc;
}

const controllers = new Map();
const text = s => typeof s === "string" ? s.replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 64) : undefined;
async function read(ctx, host, force) {
  const old = controllers.get(host);
  if (!force && old && ctx.clock.now() < old.until) return old;
  const { sn } = await request(ctx, host, "/js");
  const c = await request(ctx, host, "/jc");
  if (!Array.isArray(sn) || !sn.length || sn.length > 48 || sn.some(n => n !== 0 && n !== 1)) throw Error("Invalid zones");
  const refresh = !old || old.count % 12 === 0 || old.sn.length !== sn.length;
  const names = refresh ? await request(ctx, host, "/jn") : old.names;
  const options = refresh ? await request(ctx, host, "/jo") : old.options;
  if (!Array.isArray(names.snames) || !Array.isArray(names.stn_dis) || !Number.isInteger(options.mas)) {
    throw Error("Missing station settings");
  }
  const data = { c, sn, names, options, durations: old?.durations ?? [], count: (old?.count ?? 0) + 1, until: ctx.clock.now() + 1000 };
  controllers.set(host, data);
  return data;
}

function zone(data, n) {
  const { sn, c, names, options, durations } = data;
  if (sn[n] === undefined) throw Error("Unknown zone");
  const [pid, remaining, start] = c.ps?.[n] ?? [];
  const open = sn[n] === 1, active = open || pid > 0;
  const left = active && Number.isInteger(remaining) ? Math.max(0, Math.min(64800, remaining)) : 0;
  const value = {
    active, on: active, in_use: open, valve_type: "irrigation", kind: "irrigation",
    remaining_duration_secs: left, remaining_duration: left, program_mode: active ? "active" : "none",
    system_active: active, system_in_use: open, system_remaining_duration: left,
  };
  if (text(names.snames[n])) value.zone_name = text(names.snames[n]);
  if (pid > 0 && Number.isInteger(pid)) value.program_id = pid;
  if (names.stn_dis[n >> 3] & (1 << (n % 8))) value.disabled = true;
  if ([options.mas, options.mas2].includes(n + 1)) value.master = true;
  const duration = c.devt - start + left;
  if (open && !durations[n] && start > 0 && start <= c.devt && Number.isInteger(duration) && duration > 0 && duration <= 64800) {
    durations[n] = duration;
  }
  if (durations[n]) value.set_duration = value.set_duration_secs = durations[n];
  return value;
}

function status(data) {
  const { sn, c, options } = data;
  const running = sn.filter(n => n === 1).length;
  const queued = sn.filter((n, i) => !n && c.ps?.[i]?.[0] > 0).length;
  const active = running + queued > 0;
  const value = { active, on: active, in_use: running > 0, valve_type: "irrigation",
                  zones_running: running, zones_queued: queued };
  for (const [field, key] of [["enabled", "en"], ["rain_delay", "rd"], ["sensor_active", "sn1"], ["paused", "pq"]]) {
    if (c[key] !== undefined) value[field] = !!c[key];
  }
  if (Number.isFinite(c.rdst - c.devt)) value.rain_delay_remaining_secs = c.rd ? Math.max(0, c.rdst - c.devt) : 0;
  if (options.sn1t === 1) value.rain_sensor = !!c.sn1;
  if (options.wl >= 0 && options.wl <= 250) value.water_level_pct = options.wl;
  if (Number.isInteger(c.nq)) value.queue_len = c.nq;
  if (Number.isInteger(c.nbrd)) value.board_count = c.nbrd;
  if (text(c.dname)) value.device_name = text(c.dname);
  return value;
}

async function actuate(ctx, device, cmd) {
  const p = cmd.payload, host = device.host, n = device.data.n;
  const config = ctx.settings.devices.find(d => d.host === host);
  if (p.active !== undefined && p.on !== undefined && p.active !== p.on) throw Error("Conflicting switch states");
  if (n === -2) {
    const active = p.active ?? p.on;
    const hours = p.hours ?? 1;
    if (typeof active !== "boolean" || !Number.isInteger(hours) || hours < 1) throw Error("Invalid delay");
    const limit = Math.min(config.max_rain_delay_hours ?? 720, 32767);
    if (active && !limit) throw Error("Rain delay disabled");
    return request(ctx, host, "/cv?rd=" + (active ? Math.min(hours, limit) : 0), true);
  }
  if (n === -1) {
    if ((p.active ?? p.on) !== false || p.action && p.action !== "stop_all") throw Error("Switch off to stop all zones");
    return request(ctx, host, "/cv?rsn=1", true);
  }
  if (p.action !== undefined) throw Error("Unknown zone command");
  const data = controllers.get(host);
  const value = zone(data, n);
  const active = p.active ?? p.on;
  const duration = p.set_duration_secs ?? p.set_duration ?? p.duration;
  const max = Math.min(7200, config.max_run_secs ?? 3600);
  const seconds = Math.min(duration ?? data.durations[n] ?? config.default_run_secs ?? 600, max);
  if (!Number.isInteger(seconds) || seconds < 1 || (duration !== undefined && !Number.isInteger(duration))) throw Error("Invalid duration");
  if (typeof active !== "boolean" || (active && (value.disabled || value.master))) throw Error("Zone unavailable");
  await request(ctx, host, "/cm?sid=" + n + (active ? "&en=1&t=" + seconds : "&en=0"), true);
  if (active) data.durations[n] = seconds;
}

const watering = wrath.definePollingIntegration({
  pollEveryMs: 10000, authoritative: true, actuate,
  discover: async (ctx, t) => {
    const data = await read(ctx, t.host);
    const devices = [{ id: wrath.deviceId(t.name + "-controller"), name: t.name, profile: "controller", data: { n: -1 } }];
    if (data.c.rd !== undefined) {
      devices.push({ id: wrath.deviceId(t.name + "-rain-delay"), name: t.name + " rain delay", profile: "controller", data: { n: -2 } });
    }
    for (let n = 0; n < data.sn.length; n++) {
      devices.push({ id: wrath.deviceId(t.name + "-zone" + n), name: text(data.names.snames[n]) || t.name + " " + (n + 1), profile: "zone", data: { n } });
    }
    return devices;
  },
  poll: (d, ctx, confirm) => read(ctx, d.host, confirm),
  decode: (d, data) => {
    if (d.data.n === -2) {
      const current = status(data);
      if (current.rain_delay === undefined) throw Error("Rain delay unavailable");
      return { valve: { active: current.rain_delay, on: current.rain_delay, in_use: current.rain_delay,
                        valve_type: "irrigation", remaining_duration_secs: current.rain_delay_remaining_secs ?? 0 } };
    }
    return { valve: d.data.n === -1 ? status(data) : zone(data, d.data.n) };
  },
});

export async function run(ctx) {
  await watering(ctx);
}
