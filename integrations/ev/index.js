// OpenEVSE: https://openevse.github.io/ESP32_WiFi_V4/
// OCPP 1.6 JSON: https://openchargealliance.org/protocols/open-charge-point-protocol/
export const spec = {
  id: "ev", name: "EV chargers", category: "energy", summary: "Control charging and track energy use.",
  capabilities: { lanHttp: { port: 80, cleartext: true, auth: { scheme: "basic", user: "admin", secret: "password" } } },
  discovery: { targetsField: "devices" },
  profiles: { charger: ["ev_charger", "switch"], power: ["power"], energy: ["energy"] },
  fields: [
    { key: "devices", label: "Chargers", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Charger address", kind: "host" },
      { key: "bind", label: "Hub address to listen on", kind: "host" },
      { key: "charge_point_id", label: "Charge point ID", kind: "text" },
      { key: "port", label: "Port", kind: "number" },
      { key: "transport", label: "Protocol", kind: "select", options: ["openevse", "ocpp"] },
      { key: "id_tag", label: "Charging tag", kind: "text" },
      { key: "heartbeat_interval_secs", label: "Heartbeat interval in seconds", kind: "number" },
      { key: "stack_level", label: "Charging profile priority", kind: "number" },
      { key: "username", label: "User name", kind: "text" },
      { key: "min_amps", label: "Minimum current in amps", kind: "number" },
      { key: "max_amps", label: "Maximum current in amps", kind: "number" },
      { key: "phases", label: "Phases", kind: "number" },
      { key: "nominal_voltage", label: "Nominal voltage", kind: "number" },
      { key: "auto_release", label: "Release override when unplugged", kind: "toggle" },
      { key: "poll_interval_secs", label: "Update interval in seconds", kind: "number" },
    ] },
    { key: "password", label: "Password", kind: "secret" },
  ],
};

const valid = v => Number.isFinite(v) && v >= 0;
function decode(r) {
  if (!Number.isInteger(r?.state)) throw Error("Missing charger state");
  const state = ["available", "available", "preparing", "charging"][r.state] ??
    ([254, 255].includes(r.state) ? "suspended" : "faulted");
  const codes = ["starting", "not_connected", "connected", "charging", "vent_required", "diode_check_failed",
    "gfci_fault", "no_ground", "stuck_relay", "gfci_self_test_failed", "over_temperature", "over_current"];
  const raw_status = codes[r.state] ?? ({14:"relay_closure_fault",254:"sleeping",255:"disabled"})[r.state] ?? "unrecognized_state";
  for (const [field, max] of Object.entries({state:65535,amp:200000, voltage:1000,power:1e6,
    session_energy:1e9, total_energy:1e9, wattsec:3.6e12, wh:1e9, watthour:1e9, max_current:200})) {
    if (r[field] != null && (!valid(r[field]) || r[field] > max)) throw Error("Invalid telemetry");
  }
  const fact = { state, raw_status };
  if (valid(r.amp)) fact.current_amps = r.amp / 1000;
  if (Number.isInteger(r.max_current) && r.max_current > 0) fact.max_amps = r.max_current;
  const wh = r.session_energy ?? (valid(r.wattsec) ? r.wattsec / 3600 : r.wh);
  if (valid(wh)) fact.session_kwh = wh / 1000;
  const vehicle = r.vehicle ?? r.ev_connected;
  if ([true, false, 0, 1].includes(vehicle)) fact.vehicle_connected = !!vehicle;
  return { fact, on: state !== "suspended", watts: r.power ?? fact.current_amps * r.voltage,
    volts: r.voltage, kwh: r.total_energy ?? r.watthour / 1000 };
}

function command(cmd, d, fact) {
  const p = cmd.payload;
  if (Object.keys(p).length !== 1) throw Error("Choose one operation");
  if (cmd.trait === "switch" && typeof p.on === "boolean") return { on: p.on };
  const watts = p.limit_watts;
  const scale = (d.phases ?? 3) * (d.nominal_voltage ?? 230);
  const amps = watts === undefined ? (p.max_amps ?? p.current_amps) : watts / scale;
  if (cmd.trait !== "ev_charger" || !Number.isFinite(amps) ||
      (watts === undefined ? !Number.isInteger(amps) : !valid(watts)) ||
      amps < Math.max(6, d.min_amps ?? 6) || amps > Math.min(80, d.max_amps ?? 80, fact?.max_amps ?? 80))
    throw Error("Outside current limits");
  return { amps: Math.round(amps), watts };
}

async function publish(ctx, n, reading) {
  const id = "charger/" + n;
  await ctx.bus.mount({ id, profile: "charger" });
  if (reading.fact.state) await ctx.bus.emit(id, "ev_charger", reading.fact);
  if (typeof reading.on === "boolean") await ctx.bus.emit(id, "switch", { on: reading.on });
  for (const [profile, value] of [["power", reading.watts], ["energy", reading.kwh]]) {
    if (!valid(value)) continue;
    const path = id + "/" + profile;
    await ctx.bus.mount({ id: path, profile });
    const payload = profile === "power" ? { watts: value } : { kwh: value, cumulative: true };
    if (profile === "power" && valid(reading.volts)) payload.volts = reading.volts;
    await ctx.bus.emit(path, profile, { role: "ev_charger", ...payload });
  }
  await ctx.bus.emit(id, "availability", { status: "up" });
}

async function override(ctx, d, change) {
  const host = d.host;
  let rapi = "%24SC%20" + change.amps;
  if (change.on !== undefined) {
    const reply = await ctx.http.fetch({ host, path: "/override", method: "POST",
      body: { state: change.on ? "active" : "disabled", auto_release: d.auto_release ?? true } });
    if (reply.ok) return;
    if (reply.status !== 404) throw Error("Override refused");
    rapi = change.on ? "%24FE" : "%24FD";
  }
  const reply = await ctx.http.fetch({ host, path: "/rapi?rapi=" + rapi + "&json=1", headers: { "X-Requested-With": "OpenEVSE" } });
  if (!reply.ok) throw Error("RAPI failed");
  const result = reply.json();
  if (result.error || !/^\$OK(?:\s|$)/.test(result.ret)) throw Error("RAPI refused");
}

function meters(r, values) {
  for (const row of values.slice(0, 64)) for (const sample of row.sampledValue.slice(0, 64)) {
    const value = Number(sample.value);
    if (!valid(value)) continue;
    const kwh = sample.unit === "kWh" ? value : value / 1000;
    switch (sample.measurand ?? "Energy.Active.Import.Register") {
      case "Energy.Active.Import.Register": r.kwh = kwh; break;
      case "Energy.Active.Import.Interval": r.fact.session_kwh = kwh; break;
      case "Current.Import": r.fact.current_amps = value; break;
      case "Voltage": r.volts = value; break;
      case "Power.Active.Import": r.watts = sample.unit === "kW" ? value * 1000 : value; break;
    }
  }
}

function remote(n, r, change, d) {
  const profile = limit => ({
    chargingProfileId: n, stackLevel: d.stack_level ?? 0, chargingProfileKind: "Relative",
    chargingProfilePurpose: r.tx || change.on ? "TxProfile" : "TxDefaultProfile",
    ...(r.tx ? { transactionId: r.tx } : {}),
    chargingSchedule: { chargingRateUnit: limit.watts === undefined ? "A" : "W",
      chargingSchedulePeriod: [{ startPeriod: 0, limit: limit.watts ?? limit.amps, numberPhases: d.phases ?? 3 }] },
  });
  if (change.on) return ["RemoteStartTransaction", { connectorId: n, idTag: d.id_tag ?? "wrath",
    ...(r.limit ? { chargingProfile: profile(r.limit) } : {}) }];
  if (change.on === false) {
    if (!r.tx) throw Error("No transaction");
    return ["RemoteStopTransaction", { transactionId: r.tx }];
  }
  return ["SetChargingProfile", { connectorId: n, csChargingProfiles: profile(change) }];
}

async function ocpp(ctx, d) {
  let transaction = 0, sequence = 0, failures = 0;
  while (true) {
    const ports = new Map();
    let pending;
    try {
      await ctx.stream.open();
      while (true) {
        const msg = await ctx.stream.read(250);
        if (msg?.[0] === 2) {
          const [, id, op, p] = msg;
          const time = new Date(ctx.clock.now()).toISOString();
          let n = p.connectorId ?? 1, result = {}, failure;
          if (op === "BootNotification") result = { status: "Accepted", currentTime: time, interval: d.heartbeat_interval_secs ?? 300 };
          else if (op === "Heartbeat") result = { currentTime: time };
          else if (["StartTransaction", "StopTransaction", "StatusNotification", "MeterValues"].includes(op)) {
            if (op === "StopTransaction") n = [...ports].find(([, r]) => r.tx && r.tx === p.transactionId)?.[0];
            if (Number.isInteger(n) && n >= 1 && n <= 8) {
              const r = ports.get(n) ?? { fact: {} };
              if (op === "StatusNotification") {
                r.fact.state = new Map([["Available", "available"], ["Charging", "charging"], ["Preparing", "preparing"],
                  ["SuspendedEV", "suspended"], ["SuspendedEVSE", "suspended"], ["Finishing", "finishing"], ["Reserved", "preparing"]]).get(p.status) ?? "faulted";
                r.fact.raw_status = p.status;
                r.on = r.fact.state === "charging";
              } else if (op === "MeterValues") meters(r, p.meterValue);
              else {
                const start = op === "StartTransaction";
                r.tx = start ? ++transaction : null;
                r.on = r.fact.transaction_active = start;
                r.fact.state = start ? "charging" : "finishing";
                result = { idTagInfo: { status: "Accepted" } };
                if (start) result.transactionId = r.tx;
              }
              ports.set(n, r);
              await publish(ctx, n, r);
            } else if (n !== 0) failure = "PropertyConstraintViolation";
          } else failure = ["Authorize", "DataTransfer", "DiagnosticsStatusNotification", "FirmwareStatusNotification"].includes(op) ? "NotSupported" : "NotImplemented";
          await ctx.stream.write(failure ? [4, id, failure, "", {}] : [3, id, result]);
          if (!failure) failures = 0;
        } else if (pending && msg?.[1] === pending.id) {
          if (msg[0] === 3 && msg[2]?.status === "Accepted") {
            const { change, port, connector } = pending;
            if (change.amps) {
              port.limit = change;
              delete port.fact.limit_amps;
              delete port.fact.limit_watts;
              if (change.watts === undefined) port.fact.limit_amps = change.amps;
              else port.fact.limit_watts = change.watts;
            } else port.on = change.on;
            await ctx.bus.ack();
            pending = null;
            await publish(ctx, connector, port);
          } else await ctx.bus.refuse();
          pending = null;
        }
        if (pending && ctx.clock.now() > pending.until) { await ctx.bus.refuse(); pending = null; }
        if (pending) continue;
        const cmd = await ctx.bus.nextCommand(1);
        if (!cmd) continue;
        try {
          const n = Number(cmd.id.split("/")[1]), port = ports.get(n);
          const change = command(cmd, d, port.fact);
          pending = { id: String(++sequence), change, port, connector: n, until: ctx.clock.now() + 10000 };
          await ctx.stream.write([2, pending.id, ...remote(n, port, change, d)]);
        } catch { pending = null; await ctx.bus.refuse(); }
      }
    } catch {
      if (pending) await ctx.bus.refuse();
      for (const n of ports.keys()) await ctx.bus.emit("charger/" + n, "availability", { status: "down" });
      await ctx.clock.sleep(wrath.backoff(failures++, 1000, 30000));
    }
  }
}

export async function run(ctx) {
  const d = ctx.settings.devices[0];
  if (d.transport === "ocpp") return ocpp(ctx, d);
  await ctx.bus.mount({ id: "charger/1", profile: "charger" });
  let reading, failures = 0, limit;
  while (true) {
    try {
      const response = await ctx.http.fetch({ host: d.host, path: "/status" });
      if (!response.ok) throw Error("No status");
      reading = decode(response.json());
      if (limit) reading.fact.limit_amps = limit;
      await publish(ctx, 1, reading);
      failures = 0;
    } catch {
      failures++;
      await ctx.bus.emit("charger/1", "availability", { status: "down" });
    }
    const wait = Math.min(300, Math.max(2, d.poll_interval_secs || 15) * 2 ** Math.min(4, failures));
    const cmd = await ctx.bus.nextCommand(wait * 1000);
    if (!cmd) continue;
    try {
      const change = command(cmd, d, reading?.fact);
      await override(ctx, d, change);
      if (change.amps) limit = change.amps;
      await ctx.bus.ack();
    } catch { await ctx.bus.refuse(); }
  }
}
