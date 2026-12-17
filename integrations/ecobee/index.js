// Ecobee temperatures are tenths of a degree Fahrenheit.
const c = (f) => Math.round((f - 320) * 5 / 9) / 10;
const f = (celsius) => Math.round(celsius * 18 + 320);
const modes = ["heat", "cool", "auto", "off"];
const modeOf = (m) => m === "auxHeatOnly" ? "heat" : modes.includes(m) ? m : "off";

const spec = {
    id: "ecobee",
    name: "Ecobee",
    category: "climate",
    summary: "Ecobee thermostats and SmartSensors for homes with an existing developer key.",
    capabilities: {
        cloudHttp: {
            baseUrl: "https://api.ecobee.com",
            auth: {
                scheme: "oauth2",
                tokenUrl: "https://api.ecobee.com/token",
                tokenAuth: "body",
                clientId: "field://api_key",
                secret: "secret://refresh_token",
            },
        },
    },
    discovery: {
        probe: '/1/thermostat?format=json&body={"selection":{"selectionType":"registered","selectionMatch":"","includeRuntime":true,"includeSettings":true,"includeSensors":true}}',
        every_secs: 1800,
    },
    profiles: {
        thermostat: ["thermostat", "temperature", "humidity"],
        sensor: ["temperature", "occupancy"],
    },
    fields: [
        { key: "api_key", label: "Ecobee API key", kind: "text", required: true },
        {
            key: "refresh_token",
            label: "Refresh token",
            kind: "secret",
            required: true,
            help: "Use the refresh token from authorizing your Ecobee application.",
        },
    ],
};

function identify(reply) {
    const found = [];
    for (const t of reply.json().thermostatList || []) {
        if (!t.identifier) continue;
        const id = String(t.identifier), r = t.runtime || {}, s = t.settings || {};
        const data = {
            identifier: id,
            mode: modeOf(s.hvacMode),
            gap: s.heatCoolMinDelta || 50,
            heat: r.desiredHeat,
            cool: r.desiredCool,
        };
        found.push({ id: wrath.deviceId(id), profile: "thermostat", name: t.name || id, data });
        for (const sensor of t.remoteSensors || []) {
            if (sensor.type !== "ecobee3_remote_sensor") continue;
            const sensorId = id + "-" + sensor.id;
            found.push({
                id: wrath.deviceId(sensorId),
                profile: "sensor",
                name: sensor.name || String(sensor.id),
                data: { parent: id, sensor: sensor.id },
            });
        }
    }
    return found;
}

function pollRequest(dev) {
    const selection = {
        selectionType: "thermostats",
        selectionMatch: dev.data.parent || dev.data.identifier || dev.id,
        includeRuntime: true,
        includeSettings: true,
        includeSensors: true,
    };
    return { path: "/1/thermostat", query: { format: "json", body: JSON.stringify({ selection }) } };
}

function decodeState(dev, reply) {
    const raw = dev.data.parent || dev.data.identifier || dev.id;
    const t = (reply.json().thermostatList || []).find((x) => String(x.identifier) === raw);
    if (!t || t.runtime?.connected === false) throw new Error("thermostat offline");
    if (dev.profile === "sensor") {
        const sensor = (t.remoteSensors || []).find((s) => s.id === dev.data.sensor);
        if (!sensor?.capability) throw new Error("sensor offline");
        const value = (type) => sensor.capability.find((v) => v.type === type)?.value;
        const temp = value("temperature"), occupied = value("occupancy"), facts = {};
        if (temp != null && temp !== "" && Number.isFinite(Number(temp))) {
            facts.temperature = { celsius: c(Number(temp)) };
        }
        if (occupied === "true" || occupied === "false") {
            facts.occupancy = { occupied: occupied === "true" };
        }
        if (!facts.temperature && !facts.occupancy) throw new Error("sensor offline");
        return facts;
    }
    const r = t.runtime || {}, mode = modeOf((t.settings || {}).hvacMode);
    if (![r.actualTemperature, r.actualHumidity, r.desiredHeat, r.desiredCool].every(Number.isFinite)) {
        throw new Error("incomplete thermostat reading");
    }
    const current_celsius = c(r.actualTemperature);
    const heat_setpoint_celsius = c(r.desiredHeat);
    const cool_setpoint_celsius = c(r.desiredCool);
    const target_celsius = mode === "auto"
        ? c((r.desiredHeat + r.desiredCool) / 2)
        : mode === "cool" ? cool_setpoint_celsius : heat_setpoint_celsius;
    return {
        thermostat: { mode, current_celsius, target_celsius, heat_setpoint_celsius, cool_setpoint_celsius },
        temperature: { celsius: current_celsius },
        humidity: { percent: r.actualHumidity },
    };
}

function encodeCommand(dev, cmd) {
    if (cmd.trait !== "thermostat" || dev.profile !== "thermostat") return null;
    const p = cmd.payload || {}, last = cmd.current || {}, d = dev.data || {};
    const raw = d.identifier !== undefined ? d.identifier : dev.id;
    const body = { selection: { selectionType: "thermostats", selectionMatch: raw } };
    if (p.mode !== undefined) {
        if (!modes.includes(p.mode)) return null;
        body.thermostat = { settings: { hvacMode: p.mode } };
    }
    if (p.target_celsius !== undefined || p.heat_setpoint_celsius !== undefined || p.cool_setpoint_celsius !== undefined) {
        const mode = p.mode || last.mode || d.mode, gap = d.gap;
        let heat = last.heat_setpoint_celsius === undefined ? d.heat : f(last.heat_setpoint_celsius);
        let cool = last.cool_setpoint_celsius === undefined ? d.cool : f(last.cool_setpoint_celsius);
        if (p.target_celsius !== undefined) {
            const target = f(p.target_celsius);
            if (mode === "auto") {
                heat = target - Math.floor(gap / 2);
                cool = heat + gap;
            } else if (mode === "cool") cool = target;
            else heat = target;
        }
        if (p.heat_setpoint_celsius !== undefined) heat = f(p.heat_setpoint_celsius);
        if (p.cool_setpoint_celsius !== undefined) cool = f(p.cool_setpoint_celsius);
        if (cool - heat < gap) {
            if (p.heat_setpoint_celsius !== undefined && p.cool_setpoint_celsius !== undefined) return null;
            if (p.cool_setpoint_celsius !== undefined || (mode === "cool" && p.heat_setpoint_celsius === undefined)) heat = cool - gap;
            else cool = heat + gap;
        }
        if (!Number.isFinite(heat) || !Number.isFinite(cool)) return null;
        body.functions = [{ type: "setHold", params: { holdType: "nextTransition", heatHoldTemp: heat, coolHoldTemp: cool } }];
    }
    return body.thermostat || body.functions
        ? { method: "POST", path: "/1/thermostat", query: { format: "json" }, body }
        : null;
}

const run = wrath.definePollingIntegration({
    pollEveryMs: 180000,
    discover: async (ctx) => {
        const reply = await ctx.http.fetch({
            method: "GET",
            path: "/1/thermostat",
            query: {
                format: "json",
                body: JSON.stringify({
                    selection: {
                        selectionType: "registered",
                        selectionMatch: "",
                        includeRuntime: true,
                        includeSettings: true,
                        includeSensors: true,
                    },
                }),
            },
        });
        if (!reply.ok) throw new Error("ecobee discovery failed");
        return identify(reply);
    },
    poll: (dev) => pollRequest(dev),
    decode: (dev, reply) => decodeState(dev, reply),
    actuate: async (ctx, dev, cmd) => {
        const request = encodeCommand(dev, cmd);
        if (!request) throw new Error("unsupported command");
        const reply = await ctx.http.fetch(request);
        if (!reply.ok) throw new Error("ecobee command failed");
    },
});
