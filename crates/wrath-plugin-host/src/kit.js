// wrath:kit. The host owns the sockets, timers, device identities and credentials.
// This library owns the polling schedule and the integration's device records.
if (ctx.http) {
    const request = ctx.http.fetch;
    ctx.http.fetch = async function (options) {
        const reply = await request(options);
        reply.ok = reply.status >= 200 && reply.status < 300;
        reply.json = () => JSON.parse(reply.text);
        return reply;
    };
}

const wrath = (() => {
    // Keep the same path as the manifest engine for existing installations.
    // Two different external ids may have the same normalized or truncated form.
    const paths = new Map();
    const used = new Set(["connection"]);
    function deviceId(raw) {
        const id = String(raw);
        if (paths.has(id)) return paths.get(id);
        if (paths.size >= 256) throw new Error("device limit");
        let stem = id.toLowerCase().replace(/[^a-z0-9]+/g, "-")
            .replace(/^-/, "").slice(0, 48).replace(/-$/, "");
        if (!/^[a-z]/.test(stem)) stem = ("d-" + stem).replace(/-$/, "").slice(0, 48);
        let path = stem;
        for (let n = 2; used.has(path); n++) {
            const suffix = "-" + n;
            path = stem.slice(0, 48 - suffix.length).replace(/-$/, "") + suffix;
        }
        paths.set(id, path);
        used.add(path);
        return path;
    }

    // Camera names can repeat. Preserve each recorder's camera id as the
    // tie-breaker so two lenses never publish to the same Thing.
    function cameraId(cameras, key, name, fallback) {
        const base = String(name || key).replace(/[^A-Za-z0-9]+/g, "-").toLowerCase()
            .replace(/^-/, "").slice(0, 48).replace(/-$/, "") || fallback;
        const short = key.replace(/[^A-Za-z0-9]/g, "").toLowerCase().slice(0, 6) || "id";
        const taken = new Set([...cameras.values()].map(c => c.slug));
        for (let n = 0; n < 8; n++) {
            const slug = n ? base + "-" + short + "-" + n : base;
            if (!taken.has(slug)) return slug;
        }
    }

    function backoff(attempt, initial = 1000, limit = 60000) {
        return Math.min(limit, initial * 2 ** Math.min(30, Math.max(0, attempt)));
    }

    function rgbToHs(r, g, b) {
        if (typeof r === "object") {
            b = r.b;
            g = r.g;
            r = r.r;
        }
        const high = Math.max(r, g, b);
        const low = Math.min(r, g, b);
        const span = high - low;
        if (span === 0) return { hue: 0, saturation: 0 };
        let section;
        if (high === r) section = (g - b) / span;
        else if (high === g) section = (b - r) / span + 2;
        else section = (r - g) / span + 4;
        return {
            hue: (section * 60 + 360) % 360,
            saturation: span / high,
        };
    }

    // Treat each reading independently. Zero kelvin means RGB mode.
    function lightReadings(percent, kelvin, rgb) {
        const facts = {};
        if (Number.isFinite(percent)) facts.brightness = { level: Math.max(0, Math.min(100, percent)) / 100 };
        if (Number.isFinite(kelvin) && kelvin > 0) {
            facts.color_temp = { kelvin: Math.max(1000, Math.min(20000, Math.round(kelvin))) };
        }
        if (rgb && [rgb.r, rgb.g, rgb.b].every(Number.isFinite)) {
            const byte = n => Math.max(0, Math.min(255, n));
            facts.color = rgbToHs(byte(rgb.r), byte(rgb.g), byte(rgb.b));
        }
        return facts;
    }

    function hsToRgb(hue, saturation) {
        if (typeof hue === "object") {
            saturation = hue.saturation;
            hue = hue.hue;
        }
        const h = ((hue % 360) + 360) % 360 / 60;
        const s = Math.min(1, Math.max(0, saturation));
        function channel(offset) {
            const k = (h + offset) % 6;
            const fraction = Math.max(0, Math.min(1, k, 4 - k));
            return Math.round(255 * (1 - s * fraction));
        }
        return { r: channel(5), g: channel(3), b: channel(1) };
    }

    function kelvinToMireds(kelvin) {
        if (!(kelvin > 0)) throw new RangeError("expected positive kelvin");
        return Math.round(1000000 / kelvin);
    }

    // A read-back may still describe the previous state. Write exactly once.
    async function confirmAfterWrite(ctx, write, read, matches, attempts = 2, gapMs = 100) {
        await write();
        for (let i = 0; i < attempts; i++) {
            if (i > 0) await ctx.clock.sleep(gapMs);
            const state = await read();
            if (matches(state)) return state;
        }
        throw new Error("write not confirmed");
    }

    // Match the sender as well as the protocol response. An acknowledgement or
    // a late discovery datagram may be ahead of the requested state.
    async function udpRequest(ctx, host, bytes, decode) {
        await ctx.udp.send({ host, bytes });
        for (let i = 0; i < 16; i++) {
            const reply = await ctx.udp.recv();
            if (reply.host !== host) continue;
            const result = decode(reply);
            if (result != null) return result;
        }
        throw new Error("no matching datagram");
    }

    async function discoverUdp(ctx, bytes, identify) {
        const names = new Map(ctx.targets.map(t => [t.host, t.name]));
        const pending = new Set();
        for (const host of names.keys()) {
            try {
                await ctx.udp.send({ host, bytes });
                pending.add(host);
            } catch (failure) {
                // Other configured devices may still be reachable.
            }
        }
        if (ctx.udp.broadcast) {
            try {
                await ctx.udp.broadcast({ bytes });
            } catch (failure) {
                if (!pending.size) throw failure;
            }
        }
        const found = new Map();
        for (let i = 0; i < 256 && (ctx.udp.broadcast || pending.size); i++) {
            let reply;
            try {
                reply = await ctx.udp.recv();
            } catch (failure) {
                break;
            }
            const host = reply.host;
            if (!ctx.udp.broadcast && !pending.has(host)) continue;
            try {
                for (const record of identify(reply)) {
                    const id = deviceId(record.id);
                    const name = record.name || names.get(host) || String(record.id);
                    found.set(id, { ...record, id, name, host });
                    pending.delete(host);
                }
            } catch (failure) {
                // Ignore unrelated or malformed replies.
            }
        }
        return [...found.values()];
    }

    function definePollingIntegration(options) {
        const { discover, discoverAll, poll, decode, actuate } = options;
        const discoveryMs = (spec.discovery?.every_secs ?? 300) * 1000;
        const interval = options.pollEveryMs ?? 30000;
        if (!Number.isInteger(interval) || interval < 100 || interval > 86400000) {
            throw new RangeError("invalid polling interval");
        }

        return async function run(ctx) {
            const devices = new Map();
            const sources = new Map();
            const retries = new Map();

            async function read(device, confirming = false) {
                const request = await poll(device, ctx, confirming);
                // HTTP polls may return a request descriptor. A custom poll can
                // also do its own exchange and return the reply to decode.
                const reply = ctx.http && request?.path
                    ? await ctx.http.fetch(request)
                    : request;
                if (reply?.ok === false) throw new Error("poll failed");
                const facts = await decode(device, reply);
                let confirmed = false;
                for (const name of Object.keys(facts)) {
                    const accepted = await ctx.bus.emit(device.id, name, facts[name]);
                    if (accepted) confirmed = true;
                }
                if (!facts.availability) await ctx.bus.emit(device.id, "availability", { status: "up" });
                return confirmed;
            }

            async function refresh(device) {
                const retry = retries.get(device.id);
                if (retry && retry.after > ctx.clock.now()) return;
                try {
                    await read(device);
                    retries.delete(device.id);
                } catch (failure) {
                    const count = retry ? retry.count + 1 : 1;
                    if (count === (options.downAfter ?? 3)) {
                        await ctx.bus.emit(device.id, "availability", { status: "down" });
                    }
                    retries.set(device.id, {
                        count,
                        after: ctx.clock.now() + backoff(count, interval, 1800000),
                    });
                }
            }

            async function add(target, fingerprint) {
                let found;
                if (discoverAll && target.host) {
                    // Scope a passive probe to the advertised endpoint. A delayed
                    // reply from another host must not inherit this fingerprint.
                    const configured = ctx.targets.find(t => t.host === target.host);
                    const probe = { ...ctx, targets: [configured ?? { host: target.host }] };
                    if (ctx.udp) probe.udp = { ...ctx.udp, broadcast: undefined };
                    found = (await discoverAll(probe, target)).filter(d => d.host === target.host);
                } else {
                    found = discoverAll ? await discoverAll(ctx) : await discover(ctx, target);
                }
                if (options.authoritative) {
                    const live = new Set(found.map(record => record.id));
                    for (const [id, old] of devices) {
                        if (old.host === target.host && !live.has(id)) {
                            await ctx.bus.unmount(id);
                            devices.delete(id);
                            sources.delete(id);
                            retries.delete(id);
                        }
                    }
                }
                for (const record of found) {
                    const device = { host: target.host, ...record };
                    await ctx.bus.mount(device);
                    devices.set(device.id, device);
                    if (fingerprint) sources.set(device.id, fingerprint);
                    await refresh(device);
                }
            }

            async function sighting(event) {
                const payload = event.payload;
                if (event.schema === "discovery.lost@1") {
                    for (const [id, fingerprint] of sources) {
                        if (fingerprint === payload.fingerprint) {
                            await ctx.bus.unmount(id);
                            sources.delete(id);
                            devices.delete(id);
                            retries.delete(id);
                        }
                    }
                    return;
                }
                const address = payload.addresses?.find(ip => !ip.includes(":"));
                const host = address ?? payload.host;
                if (!host) return;
                try {
                    await add({ ...payload, host }, payload.fingerprint);
                } catch {
                    // A stale or unreachable sighting must not stop polling other devices.
                }
            }

            async function command(cmd) {
                const device = devices.get(cmd.id);
                if (!device || !actuate) {
                    await ctx.bus.refuse();
                    return;
                }
                try {
                    await confirmAfterWrite(
                        ctx,
                        () => actuate(ctx, device, cmd),
                        () => read(device, true),
                        confirmed => confirmed,
                        2, options.confirmGapMs,
                    );
                    retries.delete(device.id);
                } catch (failure) {
                    await ctx.bus.refuse();
                }
            }

            // A missing target must not prevent another target from starting.
            // Retry only the instances that failed, after the next poll.
            const targets = ctx.cloud || discoverAll ? [{}] : ctx.targets;
            let pending = targets;
            let rediscover = ctx.clock.now() + discoveryMs;
            async function startTargets() {
                const failed = [];
                for (const target of pending) {
                    try {
                        await add(target);
                    } catch (failure) {
                        failed.push(target);
                    }
                }
                pending = failed;
            }
            await startTargets();
            let next = ctx.clock.now() + interval;
            while (true) {
                const wait = Math.max(0, next - ctx.clock.now());
                let event;
                try {
                    event = await ctx.bus.nextCommand(wait, true);
                } catch (failure) {
                    // Per-device vault contexts share a subscription.
                    if (failure.message === "unknown device") continue;
                    throw failure;
                }
                if (event?.schema) await sighting(event);
                else if (event) await command(event);
                if (!event || ctx.clock.now() >= next) {
                    if (ctx.clock.now() >= rediscover) {
                        pending = targets;
                        rediscover = ctx.clock.now() + discoveryMs;
                    } else {
                        for (const device of devices.values()) await refresh(device);
                    }
                    if (pending.length) await startTargets();
                    next = ctx.clock.now() + interval;
                }
            }
        };
    }

    return Object.freeze({
        definePollingIntegration,
        discoverUdp,
        udpRequest,
        confirmAfterWrite,
        backoff,
        deviceId,
        cameraId,
        rgbToHs,
        lightReadings,
        hsToRgb,
        kelvinToMireds,
    });
})();
// The VM has no ambient global object. Expose only the kit here.
const globalThis = Object.freeze({ wrath });
