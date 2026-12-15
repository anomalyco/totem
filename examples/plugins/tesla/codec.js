// https://developer.tesla.com/docs/fleet-api/endpoints/vehicle-endpoints
// Use the string ID for the hub path. Fleet IDs can exceed JS integer precision.
// Keep the VIN in device data for requests to Fleet.
const validVin = (vin) => typeof vin === "string" && /^[A-HJ-NPR-Z0-9]{17}$/.test(vin);

function identify(reply) {
  const vehicles = reply.json()?.response, found = [];
  if (!Array.isArray(vehicles)) return [];
  for (const car of vehicles.slice(0, 256)) {
    if (!validVin(car?.vin)) continue;
    const id = car.id_s ?? (Number.isSafeInteger(car.id) ? String(car.id) : "");
    if (typeof id !== "string" || !/^[0-9]{1,20}$/.test(id)) continue;
    const name = typeof car.display_name === "string" ? car.display_name.slice(0, 128) : "Vehicle";
    found.push({ id, name, profile: "vehicle", data: { vin: car.vin } });
  }
  return found;
}

function poll(dev) {
  const vin = dev.data?.vin;
  if (!validVin(vin)) return null;
  return { path: "/api/1/vehicles/" + vin + "/vehicle_data",
    query: { endpoints: "vehicle_state;charge_state;climate_state" } };
}

function decodeState(dev, reply) {
  const car = reply.json()?.response, facts = {};
  if (!car || (car.vin !== undefined && car.vin !== dev.data.vin)) return null;
  if (car.state === "asleep" || car.state === "offline") return { availability: { status: "down" } };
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
  if (cmd.trait === "lock" && typeof p?.locked === "boolean") action = p.locked ? "door_lock" : "door_unlock";
  else if (cmd.trait === "switch" && typeof p?.on === "boolean") action = p.on ? "charge_start" : "charge_stop";
  else return null;
  return { method: "POST", path: "/api/1/vehicles/" + vin + "/command/" + action, body: {} };
}
