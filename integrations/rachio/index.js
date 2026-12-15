// Rachio public API: https://rachio.readme.io/reference/publicdeviceidcurrent_schedule
const spec = {
    id: "rachio",
    name: "Rachio",
    category: "other",
    summary: "Water a sprinkler zone for up to 30 minutes or stop all watering on its controller.",
    capabilities: {
        cloudHttp: {
            baseUrl: "https://api.rach.io/1/public",
            auth: { scheme: "bearer", secret: "secret://api_key" },
        },
    },
    discovery: { probe: "/person/info", every_secs: 900 },
    profiles: { zone: ["valve"] },
    fields: [
        {
            key: "api_key",
            label: "Rachio API key",
            kind: "secret",
            required: true,
            help: "In the Rachio app, open Profile and copy your API key.",
        },
    ],
};

const validId = (id) => typeof id === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(id);

async function discover(ctx) {
    const info = await ctx.http.fetch({ path: "/person/info" });
    if (!info.ok) throw new Error("discovery failed");
    const person = info.json();
    if (!validId(person?.id)) return [];
    const reply = await ctx.http.fetch({ path: "/person/" + person.id });
    if (!reply.ok) throw new Error("discovery failed");
    const full = reply.json();
    if (full?.id !== person.id || !Array.isArray(full?.devices)) return [];
    const found = [];
    for (const device of full.devices.slice(0, 32)) {
        if (!validId(device?.id) || !Array.isArray(device.zones)) continue;
        for (const zone of device.zones.slice(0, 64)) {
            if (!validId(zone?.id)) continue;
            const enabled = device.on === true && zone.enabled === true;
            const name = typeof zone.name === "string" ? zone.name.slice(0, 128) : undefined;
            found.push({ id: wrath.deviceId(zone.id), name, profile: "zone", data: { zone: zone.id, controller: device.id, enabled } });
            if (found.length === 256) return found;
        }
    }
    return found;
}

// All zones on one controller share one schedule. An empty object means no schedule.
function poll(dev) {
    const id = dev.data?.controller;
    return validId(id) ? { path: "/device/" + id + "/current_schedule" } : null;
}

function decodeState(dev, reply) {
    const run = reply.json();
    if (!run || typeof run !== "object" || Array.isArray(run)) return null;
    if (run.deviceId !== undefined && run.deviceId !== dev.data.controller) return null;
    if (Object.keys(run).length && !validId(run.zoneId)) return null;
    const active = run.zoneId === dev.data.zone;
    return {
        valve: {
            active,
            in_use: active,
            on: active,
            valve_type: "irrigation",
            disabled: dev.data.enabled !== true,
        },
    };
}

function encodeCommand(dev, cmd) {
    const controller = dev.data?.controller, p = cmd.payload;
    if (cmd.trait !== "valve" || !validId(controller) || !validId(dev.data.zone) || !p) return null;
    // Valve commands can use either spelling, but both must agree when supplied.
    const { on, active = on } = p;
    if (typeof active !== "boolean" || (on !== undefined && on !== active)) return null;
    // Rachio stops the entire controller, even when a different zone is running.
    if (!active) return { method: "PUT", path: "/device/stop_water", body: { id: controller } };
    if (dev.data.enabled !== true) return null;
    const times = [p.set_duration_secs, p.set_duration, p.duration].filter((n) => n !== undefined);
    const seconds = times.length ? times[0] : 600;
    if (!Number.isSafeInteger(seconds) || seconds < 1 || times.some((n) => n !== seconds)) return null;
    return {
        method: "PUT",
        path: "/zone/start",
        body: { id: dev.data.zone, duration: Math.min(seconds, 1800) },
    };
}

async function actuate(ctx, dev, cmd) {
    const request = encodeCommand(dev, cmd);
    if (!request) throw new Error("unsupported command");
    const reply = await ctx.http.fetch(request);
    if (!reply.ok) throw new Error("command failed");
}

const run = wrath.definePollingIntegration({
    pollEveryMs: 90000,
    discover,
    poll,
    decode: decodeState,
    actuate,
});
