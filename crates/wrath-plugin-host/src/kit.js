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

    function definePollingIntegration(options) {
        const { discover, poll, decode, actuate } = options;
        const interval = options.pollEveryMs ?? 30000;
        if (!Number.isInteger(interval) || interval < 100 || interval > 86400000) {
            throw new RangeError("invalid polling interval");
        }

        return async function run(ctx) {
            const devices = new Map();
            const sources = new Map();
            const retries = new Map();

            async function read(device) {
                const request = await poll(device, ctx);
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
                return confirmed;
            }

            async function refresh(device) {
                const retry = retries.get(device.id);
                if (retry && retry.after > ctx.clock.now()) return;
                try {
                    await read(device);
                    if (!retry || retry.count >= 3) {
                        await ctx.bus.emit(device.id, "availability", { status: "up" });
                    }
                    retries.delete(device.id);
                } catch (failure) {
                    const count = retry ? retry.count + 1 : 1;
                    if (count === 3) {
                        await ctx.bus.emit(device.id, "availability", { status: "down" });
                    }
                    retries.set(device.id, {
                        count,
                        after: ctx.clock.now() + backoff(count, interval, 1800000),
                    });
                }
            }

            async function add(target, fingerprint) {
                const found = await discover(ctx, target);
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
                await add({ ...payload, host: address ?? payload.host }, payload.fingerprint);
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
                        () => read(device),
                        confirmed => confirmed,
                    );
                    retries.delete(device.id);
                } catch (failure) {
                    await ctx.bus.refuse();
                }
            }

            // A missing target must not prevent another target from starting.
            // Retry only the instances that failed, after the next poll.
            let pending = ctx.cloud ? [{}] : ctx.targets;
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
                const event = await ctx.bus.nextCommand(wait, true);
                if (event?.schema) await sighting(event);
                else if (event) await command(event);
                if (!event || ctx.clock.now() >= next) {
                    for (const device of devices.values()) await refresh(device);
                    if (pending.length) await startTargets();
                    next = ctx.clock.now() + interval;
                }
            }
        };
    }

    return Object.freeze({
        definePollingIntegration,
        confirmAfterWrite,
        backoff,
        rgbToHs,
        hsToRgb,
        kelvinToMireds,
    });
})();
// The VM has no ambient global object. Expose only the kit here.
const globalThis = Object.freeze({ wrath });