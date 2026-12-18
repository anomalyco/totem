// Sunrun publishes no public homeowner API. This reads the same gateway.sunrun.com
// endpoints used by the mySunrun portal and mobile app, normalizing daily totals into
// Wrath's unified `energy_daily@1` schema (replaces by local date, never adds).

const POLL_MS = 3600000;
const LOOKBACK_DAYS = 3;
const PROSPECT_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export const spec = {
    id: "sunrun",
    name: "Sunrun",
    category: "energy",
    summary: "Read daily solar production, energy flow and Brightbox battery state from Sunrun.",
    capabilities: {
        egressHosts: ["gateway.sunrun.com"],
        cloudHttp: {
            baseUrl: "https://gateway.sunrun.com",
            headers: {
                Accept: "application/json",
                "Cache-Control": "no-cache",
            },
            auth: {
                scheme: "oauth2",
                tokenUrl: "https://gateway.sunrun.com/portal-auth/get-user",
                tokenAuth: "raw_get",
                rawHeader: true,
                secret: "secret://refresh_token",
                accessSecret: "secret://access_token",
            },
        },
    },
    discovery: { probe: "/portal-auth/get-user", every_secs: 21600 },
    profiles: {
        site: ["energy_daily"],
        storage: ["battery"],
    },
    fields: [
        {
            key: "access_token",
            label: "Access token",
            kind: "secret",
            required: true,
            help: "Initial mySunrun access token (run `wrath sunrun login` to sign in by SMS or email and seal both tokens automatically).",
        },
        {
            key: "refresh_token",
            label: "Refresh token",
            kind: "secret",
            required: true,
            help: "mySunrun refresh token. The hub rotates the 24-hour access token automatically inside the encrypted vault.",
        },
        {
            key: "prospect_id",
            label: "Site ID",
            kind: "text",
            required: false,
            help: "Optional Sunrun prospect ID for accounts with more than one home. Leave blank to pick the first site.",
        },
    ],
};

function num(v) {
    if (v === null || v === undefined || v === "") return undefined;
    const n = typeof v === "number" ? v : Number(v);
    return Number.isFinite(n) ? n : undefined;
}

function round3(n) {
    return Math.round(n * 1000) / 1000;
}

function pad2(n) {
    return n < 10 ? "0" + n : String(n);
}

function formatUtcDate(ms) {
    const d = new Date(ms);
    return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}

function addDays(dateStr, delta) {
    const parts = dateStr.split("-").map(Number);
    const ms = Date.UTC(parts[0], parts[1] - 1, parts[2] + delta);
    return formatUtcDate(ms);
}

function localDateInZone(ms, tz) {
    if (tz && tz !== "UTC" && typeof Intl !== "undefined" && Intl.DateTimeFormat) {
        try {
            const parts = new Intl.DateTimeFormat("en-CA", {
                timeZone: tz,
                year: "numeric",
                month: "2-digit",
                day: "2-digit",
            }).formatToParts(new Date(ms));
            const get = (t) => parts.find((p) => p.type === t)?.value;
            const y = get("year"), m = get("month"), d = get("day");
            if (y && m && d) return `${y}-${m}-${d}`;
        } catch (_) {}
    }
    return formatUtcDate(ms);
}

function dayMidnightIso(dateStr, tz) {
    const parts = dateStr.split("-").map(Number);
    const utcGuess = Date.UTC(parts[0], parts[1] - 1, parts[2], 0, 0, 0);
    if (tz && tz !== "UTC" && typeof Intl !== "undefined" && Intl.DateTimeFormat) {
        try {
            const p = new Intl.DateTimeFormat("en-US", {
                timeZone: tz,
                year: "numeric",
                month: "2-digit",
                day: "2-digit",
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit",
                hour12: false,
            }).formatToParts(new Date(utcGuess));
            const get = (t) => Number(p.find((x) => x.type === t)?.value);
            const h = get("hour") === 24 ? 0 : get("hour");
            const asUtc = Date.UTC(get("year"), get("month") - 1, get("day"), h, get("minute"), get("second"));
            const offsetMs = asUtc - utcGuess;
            return new Date(utcGuess - offsetMs).toISOString();
        } catch (_) {}
    }
    return `${dateStr}T00:00:00.000Z`;
}

function findAggregateBattery(groups) {
    if (!Array.isArray(groups)) return null;
    return (
        groups.find((g) => g && (g.isAggregated === true || g.serialNumber === "average")) ||
        groups.find((g) => g && (!g.name || String(g.name).trim() === "")) ||
        groups[0] ||
        null
    );
}

function normalizeDailyRow(row, batteryByDate, meta, todayStr, nowIso) {
    if (!row || typeof row.timestamp !== "string") return null;
    const date = row.timestamp.slice(0, 10);
    if (!DATE_RE.test(date)) return null;
    const tz = meta.timezone || "UTC";
    const out = {
        date,
        timezone: tz,
        starts_at: dayMidnightIso(date, tz),
        ends_at: dayMidnightIso(addDays(date, 1), tz),
        source: "sunrun",
        cadence: "daily",
        // In UTC fallback mode keep yesterday provisional too so US evenings never freeze early.
        complete: tz === "UTC" ? date < addDays(todayStr, -1) : date < todayStr,
        updated_at: nowIso,
    };

    // On Brightbox/storage sites Sunrun reports total solar under batterySolar (not battery charge).
    const solar = meta.hasStorage
        ? (num(row.batterySolar) ?? num(row.pvSolar) ?? num(row.solar))
        : (num(row.pvSolar) ?? num(row.solar));
    if (solar !== undefined && solar >= 0) out.solar_kwh = round3(solar);

    const consumption = num(row.consumption);
    if (consumption !== undefined && consumption >= 0) out.consumption_kwh = round3(consumption);

    const imp = num(row.importReading);
    if (imp !== undefined && imp >= 0) out.grid_import_kwh = round3(imp);

    // Sunrun sends daily exportReading as a negative value.
    const exp = num(row.exportReading);
    if (exp !== undefined) out.grid_export_kwh = round3(Math.abs(exp));

    const selfC = num(row.selfConsumption);
    if (selfC !== undefined && selfC >= 0) out.self_consumed_kwh = round3(selfC);

    const bat = batteryByDate.get(date);
    if (bat) {
        const ch = num(bat.batteryCharge);
        if (ch !== undefined) out.battery_charge_kwh = round3(Math.abs(ch));
        const dis = num(bat.batteryDischarge);
        if (dis !== undefined) out.battery_discharge_kwh = round3(Math.abs(dis));
    }

    const hasAny =
        out.solar_kwh !== undefined ||
        out.consumption_kwh !== undefined ||
        out.grid_import_kwh !== undefined ||
        out.grid_export_kwh !== undefined ||
        out.self_consumed_kwh !== undefined ||
        out.battery_charge_kwh !== undefined ||
        out.battery_discharge_kwh !== undefined;
    return hasAny ? out : null;
}

async function getJson(ctx, path, query) {
    const reply = await ctx.http.fetch(query ? { path, query } : { path });
    if (!reply.ok) {
        throw new Error(`Sunrun request failed (${reply.status}) for ${path}`);
    }
    return reply.json();
}

let cachedMeta = new Map();

export const run = wrath.definePollingIntegration({
    pollEveryMs: POLL_MS,
    downAfter: 3,

    discover: async (ctx) => {
        const user = await getJson(ctx, "/portal-auth/get-user");
        const opps = Array.isArray(user?.opportunitiesWithContracts)
            ? user.opportunitiesWithContracts
            : [];
        const wanted = typeof ctx.settings.prospect_id === "string"
            ? ctx.settings.prospect_id.trim()
            : "";
        let opp = wanted
            ? opps.find((o) => String(o?.prospect_id ?? "") === wanted)
            : opps[0];
        const prospectId = String(opp?.prospect_id ?? wanted).trim();
        if (!PROSPECT_RE.test(prospectId)) {
            throw new Error("No valid Sunrun site (prospect_id) found for this account");
        }

        let timezone = typeof opp?.timeZone === "string" ? opp.timeZone.trim() : "";
        let hasStorage = opp?.contract?.brightBox === true;

        try {
            const overviewReply = await ctx.http.fetch({
                method: "POST",
                path: "/portal-user/system-overview",
                body: { prospectId },
            });
            if (overviewReply.ok) {
                const list = overviewReply.json();
                const entry = Array.isArray(list)
                    ? list.find((e) => String(e?.prospectId ?? "") === prospectId) || list[0]
                    : list;
                const tz = entry?.data?.site?.tzName;
                if (typeof tz === "string" && tz.trim()) timezone = tz.trim();
            }
        } catch (_) {}

        try {
            const off = await getJson(ctx, `/performance-api/v1/product-offerings/${prospectId}`);
            if (off && (off.hasStorage === true || off.brightBox === true)) {
                hasStorage = true;
            }
        } catch (_) {}

        // If Intl is unavailable in the script runtime, fall back to UTC midnight timestamps.
        if (!timezone || typeof Intl === "undefined" || !Intl.DateTimeFormat) {
            timezone = "UTC";
        }
        cachedMeta.set(prospectId, { prospectId, timezone, hasStorage });

        const suffix = opps.length > 1 ? ` ${prospectId}` : "";
        const devices = [
            {
                id: wrath.deviceId(`site-${prospectId}`),
                name: `Sunrun Solar${suffix}`,
                profile: "site",
                data: { kind: "site", prospectId, timezone, hasStorage },
            },
        ];
        if (hasStorage) {
            devices.push({
                id: wrath.deviceId(`battery-${prospectId}`),
                name: `Sunrun Battery${suffix}`,
                profile: "storage",
                data: { kind: "storage", prospectId, timezone, hasStorage: true },
            });
        }
        return devices;
    },

    poll: async (device, ctx) => {
        const prospectId = device.data.prospectId;
        const meta = cachedMeta.get(prospectId) || {
            prospectId,
            timezone: typeof device.data.timezone === "string" && device.data.timezone ? device.data.timezone : "UTC",
            hasStorage: device.data.hasStorage === true || device.data.kind === "storage",
        };
        const nowMs = ctx.clock.now();
        const nowIso = new Date(nowMs).toISOString();
        const today = localDateInZone(nowMs, meta.timezone);

        if (device.data.kind === "storage") {
            const start = addDays(today, -1);
            let groups = null;
            try {
                groups = await getJson(ctx, `/performance-api/v1/battery-minute-aggregated/${prospectId}`, {
                    startDate: start,
                    endDate: today,
                });
            } catch (_) {
                groups = await getJson(ctx, `/performance-api/v1/battery-minute/${prospectId}`, {
                    startDate: start,
                    endDate: today,
                });
            }
            const agg = findAggregateBattery(groups);
            const perf = Array.isArray(agg?.performanceData) ? agg.performanceData : [];
            let soc;
            for (let i = perf.length - 1; i >= 0; i--) {
                const candidate = num(perf[i]?.averageBatteryPercentageState ?? perf[i]?.stateOfCharge ?? perf[i]?.soc);
                if (candidate !== undefined && candidate >= 0 && candidate <= 100) {
                    soc = round3(candidate);
                    break;
                }
            }
            return { kind: "storage", soc };
        }

        const startDate = addDays(today, -(LOOKBACK_DAYS - 1));
        const dailyRows = await getJson(ctx, `/performance-api/v1/site-production-daily/${prospectId}`, {
            startDate,
            endDate: today,
        });
        const batteryByDate = new Map();
        if (meta.hasStorage) {
            try {
                const batGroups = await getJson(ctx, `/performance-api/v1/battery-daily-aggregated/${prospectId}`, {
                    startDate,
                    endDate: today,
                });
                const agg = findAggregateBattery(batGroups);
                const perf = Array.isArray(agg?.performanceData) ? agg.performanceData : [];
                for (const b of perf) {
                    if (b && typeof b.timestamp === "string") {
                        batteryByDate.set(b.timestamp.slice(0, 10), b);
                    }
                }
            } catch (_) {}
        }

        const normalized = [];
        if (Array.isArray(dailyRows)) {
            for (const row of dailyRows.slice(-14)) {
                const item = normalizeDailyRow(row, batteryByDate, meta, today, nowIso);
                if (item) normalized.push(item);
            }
        }
        normalized.sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
        // Emit older backfill days first so the retained fact stays on the newest day.
        for (let i = 0; i + 1 < normalized.length; i++) {
            await ctx.bus.emit(device.id, "energy_daily", normalized[i]);
        }
        return { kind: "site", latest: normalized[normalized.length - 1] || null };
    },

    decode: (_device, payload) => {
        if (payload.kind === "storage") {
            if (payload.soc === undefined) return {};
            return { battery: { level: payload.soc, percent: payload.soc } };
        }
        if (!payload.latest) return {};
        return { energy_daily: payload.latest };
    },
});
