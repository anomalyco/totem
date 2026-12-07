// Somfy TaHoma and Connectivity Kit blinds and shutters over the local REST API (port 8443).
// GET /setup/devices lists every paired device, so the hub sends it once a tick for the whole
// hub and injects the Bearer token header from the vault; this file never sees the token.

const BLIND_RE = /(shutter|blind|curtain|screen|awning|shade)/i;

function slugOf(url) {
  return url.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function identify(reply) {
  const list = reply.json();
  if (!Array.isArray(list)) return [];
  return list
    .filter((d) => d && d.deviceURL && d.controllableName && BLIND_RE.test(d.controllableName))
    .map((d) => ({
      id: slugOf(d.deviceURL),
      profile: "blind",
      ...(d.label ? { name: d.label } : {}),
      data: { deviceURL: d.deviceURL },
    }));
}

function poll(dev) {
  return "/enduser-mobile-web/1/enduserAPI/setup/devices";
}

// Somfy closure runs 0 (fully open) to 100 (fully closed); Totem position runs 0.0 to 1.0 open.
function decodeState(dev, reply) {
  const list = reply.json();
  if (!Array.isArray(list)) return null;
  const item = list.find((d) => d && d.deviceURL === dev.data.deviceURL);
  if (!item || !Array.isArray(item.states)) return null;
  const value = (name) => item.states.find((s) => s.name === name)?.value;
  const closure = value("core:ClosureState");
  const openClosed = value("core:OpenClosedState");
  if (closure !== undefined) {
    const pct = Math.min(100, Math.max(0, Number(closure)));
    const position = Math.round(100 - pct) / 100;
    const state = position === 1 ? "open" : position === 0 ? "closed" : "stopped";
    return { blind: { state, position } };
  }
  if (openClosed === "open" || openClosed === "closed") return { blind: { state: openClosed } };
  return null;
}

// POST /exec/apply runs open, close, stop, or setClosure (inverting 0..1 open to 100..0 closed).
function encodeCommand(dev, cmd) {
  if (cmd.trait !== "blind") return null;
  const p = cmd.payload;
  const pos = p.position !== undefined ? p.position : p.target_position;
  let command = null;
  if (pos !== undefined) {
    const clamped = Math.min(1, Math.max(0, Number(pos)));
    command = { name: "setClosure", parameters: [Math.round((1 - clamped) * 100)] };
  } else if (p.action === "open" || p.action === "close" || p.action === "stop") {
    command = { name: p.action, parameters: [] };
  }
  if (!command) return null;
  return {
    method: "POST",
    path: "/enduser-mobile-web/1/enduserAPI/exec/apply",
    body: { label: "Totem", actions: [{ deviceURL: dev.data.deviceURL, commands: [command] }] },
  };
}
