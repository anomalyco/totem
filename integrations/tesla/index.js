// https://developer.tesla.com/docs/fleet-api/endpoints/vehicle-endpoints
// Use the string ID for the hub path. Fleet IDs can exceed JS integer precision.
// Keep the VIN in device data for requests to Fleet.
const spec = {
    id: "tesla",
    name: "Tesla",
    category: "energy",
    summary: "Read charge and cabin temperature, control charging and lock or unlock the vehicle.",
    capabilities: {
        egressHosts: [
            "fleet-api.prd.na.vn.cloud.tesla.com",
            "fleet-api.prd.eu.vn.cloud.tesla.com",
            "fleet-api.prd.ap.vn.cloud.tesla.com",
        ],
        cloudHttp: {
            baseUrl: "https://fleet-api.prd.na.vn.cloud.tesla.com",
            auth: {
                scheme: "oauth2",
                tokenUrl: "https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/token",
                tokenAuth: "body",
                clientId: "field://client_id",
                secret: "secret://refresh_token",
            },
        },
    },
    discovery: { probe: "/api/1/vehicles", every_secs: 1800 },
    profiles: { vehicle: ["lock", "switch", "battery", "temperature"] },
    fields: [
        {
            key: "client_id",
            label: "Fleet API client ID",
            kind: "text",
            required: true,
        },
        {
            key: "refresh_token",
            label: "Fleet API refresh token",
            kind: "secret",
            required: true,
            help: "Authorize your Fleet API app with offline access. The vault keeps the rotated refresh token.",
        },
        {
            key: "region",
            label: "Fleet API region",
            kind: "select",
            options: ["na", "eu", "apac"],
            help: "Choose the Fleet API region for your account.",
        },
    ],
};

const validVin = (vin) => typeof vin === "string" && /^[A-HJ-NPR-Z0-9]{17}$/.test(vin);

const asleep = new Set();

function fleetHost(settings) {
    const region = String(settings?.region ?? "na").trim().toLowerCase();
    if (region === "eu" || region === "europe") return "fleet-api.prd.eu.vn.cloud.tesla.com";
    if (region === "apac" || region === "ap" || region === "asia") {
        return "fleet-api.prd.ap.vn.cloud.tesla.com";
    }
    return "fleet-api.prd.na.vn.cloud.tesla.com";
}

async function discover(ctx) {
    const reply = await ctx.http.fetch({ host: fleetHost(ctx.settings), path: "/api/1/vehicles" });
    if (!reply.ok) throw new Error("discovery failed");
    const vehicles = reply.json()?.response, found = [];
    if (!Array.isArray(vehicles)) return [];
    for (const car of vehicles.slice(0, 256)) {
        if (!validVin(car?.vin)) continue;
        if (car.state === "asleep") asleep.add(car.vin);
        const id = car.id_s ?? (Number.isSafeInteger(car.id) ? String(car.id) : "");
        if (typeof id !== "string" || !/^[0-9]{1,20}$/.test(id)) continue;
        const name = typeof car.display_name === "string" ? car.display_name.slice(0, 128) : "Vehicle";
        found.push({ id: wrath.deviceId(id), name, profile: "vehicle", data: { vin: car.vin } });
    }
    return found;
}

function unavailable(reply) {
    return reply.status === 408 || (reply.status === 500 &&
        reply.json()?.error === "vehicle unavailable: vehicle is offline or asleep");
}

async function poll(dev, ctx) {
    const vin = dev.data?.vin;
    if (!validVin(vin)) return null;
    const reply = await ctx.http.fetch({
        host: fleetHost(ctx.settings),
        path: "/api/1/vehicles/" + vin + "/vehicle_data",
        query: { endpoints: "vehicle_state;charge_state;climate_state" },
    });
    if (unavailable(reply)) return { response: { state: "asleep" } };
    if (!reply.ok) throw new Error("poll failed");
    return { response: reply.json()?.response };
}

function decodeState(dev, reply) {
    const car = reply?.response, facts = {};
    if (!car || (car.vin !== undefined && car.vin !== dev.data.vin)) return null;
    const vin = dev.data.vin;
    if (car.state === "asleep") {
        asleep.add(vin);
        return { availability: { status: "down" } };
    }
    if (car.state === "offline") return { availability: { status: "down" } };
    asleep.delete(vin);
    const locked = car.vehicle_state?.locked, charging = car.charge_state?.charging_state;
    if (typeof locked === "boolean") facts.lock = { locked, state: locked ? "locked" : "unlocked" };
    if (["Charging", "Starting", "Stopped", "Complete", "Disconnected", "NoPower"].includes(charging)) {
        facts.switch = { on: charging === "Charging" || charging === "Starting" };
    }
    const level = car.charge_state?.battery_level, celsius = car.climate_state?.inside_temp;
    if (Number.isFinite(level) && level >= 0 && level <= 100) facts.battery = { level };
    if (Number.isFinite(celsius) && celsius >= -80 && celsius <= 100) facts.temperature = { celsius };
    return facts;
}

function encodeCommand(dev, cmd) {
    const vin = dev.data?.vin, p = cmd.payload;
    if (!validVin(vin)) return null;
    let action;
    if (cmd.trait === "lock" && typeof p?.locked === "boolean") {
        action = p.locked ? "door_lock" : "door_unlock";
    } else if (cmd.trait === "switch" && typeof p?.on === "boolean") {
        action = p.on ? "charge_start" : "charge_stop";
    } else return null;
    return { method: "POST", path: "/api/1/vehicles/" + vin + "/command/" + action, body: {} };
}

async function actuate(ctx, dev, cmd) {
    const request = encodeCommand(dev, cmd);
    if (!request) throw new Error("unsupported command");
    const vin = dev.data?.vin;
    const host = fleetHost(ctx.settings);
    if (!asleep.has(vin)) {
        const reply = await ctx.http.fetch({ ...request, host });
        if (reply.ok) return;
        if (!unavailable(reply)) throw new Error("command failed");
        asleep.add(vin);
    }
    const wake = await ctx.http.fetch({
        host,
        method: "POST",
        path: "/api/1/vehicles/" + vin + "/wake_up",
        body: {},
    });
    if (!wake.ok) throw new Error("wake failed");
    await ctx.clock.sleep(2000);
    const reply = await ctx.http.fetch({ ...request, host });
    if (!reply.ok) throw new Error("command failed");
    asleep.delete(vin);
}

const run = wrath.definePollingIntegration({
    pollEveryMs: 300000,
    discover,
    poll,
    decode: decodeState,
    actuate,
});
