// LAN MQTT: https://wiki.bambulab.com/en/knowledge-sharing/enable-lan-mode
export const spec = {
  id: "bambu", name: "Bambu Lab printers", category: "other",
  summary: "Follow print jobs and control printers in LAN mode.",
  capabilities: { tcp: { port: 8883, raw: true, secret: "access_code" } },
  discovery: { targetsField: "devices" },
  profiles: { printer: ["printer3d"], sensor: ["temperature"], light: ["switch"] },
  fields: [
    { key: "devices", label: "Printers", help: "Turn on LAN mode. The hub saves the certificate each printer shows when you add it.", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number" },
      { key: "serial", label: "Serial number", kind: "text", required: true },
    ] },
    { key: "access_code", label: "LAN access code", kind: "secret", required: true },
  ],
};

const speeds = ["silent", "standard", "sport", "ludicrous"];
const states = new Map([["IDLE", "idle"], ["PREPARE", "preparing"], ["RUNNING", "printing"],
  ["PAUSE", "paused"], ["FINISH", "finished"], ["FAILED", "failed"]]);
const temperature = v => Number.isFinite(v) && v >= -50 && v <= 500;

function update(old, report) {
  const next = { ...old };
  const state = states.get(report.gcode_state);
  if (state) next.state = state;
  for (const [key, name] of [["mc_percent", "progress_percent"], ["mc_remaining_time", "remaining_minutes"],
    ["layer_num", "layer"], ["total_layer_num", "total_layers"]]) {
    const n = report[key];
    if (Number.isInteger(n) && n >= 0 && n <= (key === "mc_percent" ? 100 : 1e7)) next[name] = n;
  }
  for (const key of ["nozzle", "bed"]) {
    const v = report[key + "_target_temper"];
    if (temperature(v)) next[key + "_target_celsius"] = v;
  }
  if (speeds[report.spd_lvl - 1]) next.speed = speeds[report.spd_lvl - 1];
  if (Array.isArray(report.hms)) next.hms_errors = report.hms.slice(0, 32)
    .filter(h => [h?.attr, h?.code].every(n => Number.isInteger(n) && n >= 0)).map(({ attr, code }) => ({ attr, code }));
  if (Array.isArray(report.ams?.ams)) {
    next.ams = [];
    for (const [unit, a] of report.ams.ams.slice(0, 4).entries()) {
      if (!Array.isArray(a?.tray)) continue;
      for (const [slot, t] of a.tray.slice(0, 4).entries()) {
        if (!t?.tray_type) continue;
        const tray = { unit, slot, filament: String(t.tray_type).slice(0, 24) };
        if (/^[a-f0-9]{8}$/i.test(t.tray_color)) tray.color = t.tray_color;
        if (Number.isInteger(t.remain) && t.remain >= 0 && t.remain <= 100) {
          tray.remaining_percent = t.remain;
          tray.low = t.remain <= 10;
        }
        next.ams.push(tray);
      }
    }
  }
  return next;
}

function encode(p, state, sequence) {
  const action = p.action ?? p.command;
  const sequence_id = String(sequence);
  if (action === "pushall") return { pushing: { command: action, sequence_id } };
  if ((action === "pause" && state === "printing") || (action === "resume" && state === "paused") ||
      (action === "stop" && ["preparing", "printing", "paused"].includes(state)))
    return { print: { command: action, sequence_id } };
  if (action === "set_speed") {
    const level = p.level ?? speeds.indexOf(p.speed) + 1;
    if (Number.isInteger(level) && level >= 1 && level <= 4)
      return { print: { command: "print_speed", param: String(level), sequence_id } };
  }
  if (action === "set_chamber_light" && typeof p.on === "boolean")
    return { system: { command: "ledctrl", sequence_id, led_node: "chamber_light", led_mode: p.on ? "on" : "off",
      led_on_time: 500, led_off_time: 500, loop_times: 1, interval_time: 1000 } };
  throw Error("Invalid printer command");
}

export async function run(ctx) {
  const { serial, name } = ctx.settings.devices[0];
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(serial)) throw Error("Invalid serial");
  const base = (serial.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 48).replace(/^-|-$/g, "") || "printer") + "/";
  const job = base + "printer", light = base + "chamber-light";
  await ctx.bus.mount({ id: job, name, profile: "printer" });
  await ctx.bus.mount({ id: light, profile: "light" });
  for (const key of ["nozzle", "bed", "chamber"]) await ctx.bus.mount({ id: base + key + "-temperature", profile: "sensor" });
  let sequence = 0, failures = 0;
  while (true) {
    let current = {};
    try {
      await ctx.stream.open();
      await ctx.stream.write(encode({ action: "pushall" }, null, ++sequence));
      while (true) {
        const raw = await ctx.stream.read(250);
        if (raw) {
          const report = raw.print ?? raw;
          current = update(current, report);
          if (current.state) {
            await ctx.bus.emit(job, "printer3d", current);
            await ctx.bus.emit(job, "availability", { status: "up" });
            await ctx.bus.emit(light, "availability", { status: "up" });
            failures = 0;
          }
          for (const key of ["nozzle", "bed", "chamber"]) {
            const celsius = report[key + "_temper"];
            if (temperature(celsius)) await ctx.bus.emit(base + key + "-temperature", "temperature", { celsius, unit: "C" });
          }
          const mode = report.lights_report?.find(l => l.node === "chamber_light")?.mode;
          if (mode === "on" || mode === "off") await ctx.bus.emit(light, "switch", { on: mode === "on" });
        }
        const cmd = await ctx.bus.nextCommand(1);
        if (!cmd) continue;
        try {
          if (!current.state) throw Error("No report");
          const p = cmd.id === light ? { action: "set_chamber_light", on: cmd.payload.on } : cmd.payload;
          await ctx.stream.write(encode(p, current.state, ++sequence));
          await ctx.bus.ack();
        } catch { await ctx.bus.refuse(); }
      }
    } catch {
      await ctx.bus.emit(job, "availability", { status: "down" });
      await ctx.bus.emit(light, "availability", { status: "down" });
      const retry = ctx.clock.now() + wrath.backoff(failures++);
      while (ctx.clock.now() < retry) {
        const cmd = await ctx.bus.nextCommand(Math.max(1, retry - ctx.clock.now()));
        if (cmd) await ctx.bus.refuse();
      }
    }
  }
}
