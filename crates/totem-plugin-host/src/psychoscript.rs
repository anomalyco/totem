//! A plugin's `codec.js`, run in PsychoScript: plain JavaScript, compiled once, called per reply.
//!
//! The codec is the four functions the engine needs, written as ordinary JavaScript:
//!
//! ```js
//! function identify(reply) { ... }          // a discovery reply: [{ id, profile, name?, data? }]
//! function poll(dev) { ... }                // optional: the request that reads dev's state
//! function decodeState(dev, reply) { ... }  // a poll reply: { switch: { on: true }, ... }
//! function encodeCommand(dev, cmd) { ... }  // { trait, payload }: the request that does it
//! function probe() { ... }                  // optional: a binary discovery datagram
//! ```
//!
//! A `reply` has `reply.text`, `reply.bytes` (a `Uint8Array`) and `reply.json()`. A
//! `[udp]` codec answers with a string, a `Uint8Array` or an object (sent as JSON); an
//! `[http]` codec with a path or `{ method, path, query, body }`. `null` from
//! `encodeCommand` means the device cannot do that, and `refuse("why")` says the device said no.
//!
//! What the codec cannot do is the point: it has no network, no files, no environment, no
//! `require` and no `crypto`. `Date` reads the host's time for this call, with local time in
//! UTC whatever the host's zone, and `Math.random()` is seeded by the host, so the same inputs
//! give the same bytes on every host. Every call runs under [`codec_limits`]: 50 ms of CPU at a
//! stretch, 100 ms in all, 4 MiB of heap (typed arrays included), values 32 deep and 128 KiB of
//! answer.

use parking_lot::Mutex;
use psychoscript::{
    Clock, Compiled, Data, DiagnosticKind, FixedClock, Limits, ProgramOptions, Runtime, TestClock,
};
use serde_json::{json, Map, Value};

use crate::codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found, HttpCall,
    HttpMethod,
};
use crate::manifest::{Derived, Transport};

/// The most source a `codec.js` may have.
pub const MAX_CODEC_BYTES: usize = 256 * 1024;

/// The longest a codec may compute at a stretch, in milliseconds of CPU.
pub const SLICE_MS: u64 = 50;
/// The longest one call may take in all.
pub const TIMEOUT_MS: u64 = 100;
/// The most heap one call may hold.
pub const MAX_HEAP_BYTES: u64 = 4 * 1024 * 1024;
/// The deepest a value may nest where it crosses between the codec and the host.
pub const MAX_VALUE_DEPTH: usize = 32;
/// The largest answer one call may give.
pub const MAX_OUTPUT_BYTES: usize = 128 * 1024;

/// The budget every codec call runs under.
pub fn codec_limits() -> Limits {
    Limits {
        slice_ms: Some(SLICE_MS),
        timeout_ms: Some(TIMEOUT_MS),
        clock: Clock::ThreadCpu,
        max_heap_bytes: Some(MAX_HEAP_BYTES),
        max_value_depth: Some(MAX_VALUE_DEPTH),
        max_output_bytes: Some(MAX_OUTPUT_BYTES),
        max_source_bytes: Some(MAX_CODEC_BYTES + PRELUDE.len() + DISPATCH.len() + 64),
    }
}

/// Why a `codec.js` cannot be used: one plain sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CodecProblem(pub String);

/// The functions a codec defines.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Exports {
    pub probe: bool,
    pub identify: bool,
    pub poll: bool,
    pub decode_state: bool,
    pub encode_command: bool,
}

// What a codec must never reach is shadowed for the whole program, typed-array backing stores are
// metered against MAX_HEAP_BYTES before allocation, local Date operations are pinned to UTC, and
// the codec runs inside a function that starts on its own first line (no newlines here), so an
// error's line number is the codec's own.
const PRELUDE: &str = concat!(
    r#"const crypto = undefined, require = undefined, __HEAP = {}, __s = (() => { "#,
    r#"let __used = 0; "#,
    r#"const __charge = (n) => { if (typeof n === "number" && n > 0) { if (__used + n > 4194304) { const e = new RangeError("heap"); e.__totemHeap = __HEAP; throw e; } __used += n; } }; "#,
    r#"const __AB = ArrayBuffer; "#,
    r#"class __WrapAB { constructor(n) { __charge(Number(n)); return new __AB(n); } } "#,
    r#"__WrapAB.isView = __AB.isView; "#,
    r#"const __abSlice = __AB.prototype.slice; "#,
    r#"if (typeof __abSlice === "function") __AB.prototype.slice = function (a, b) { const r = __abSlice.call(this, a, b); __charge(r.byteLength); return r; }; "#,
    r#"const __TE = typeof TextEncoder === "function" ? TextEncoder.prototype : null; if (__TE && typeof __TE.encode === "function") { const __teEnc = __TE.encode; __TE.encode = function (s) { const r = __teEnc.call(this, s); __charge(r.byteLength); return r; }; } "#,
    r#"const __wrapTA = (C) => { "#,
    r#"if (typeof C !== "function") return C; "#,
    r#"const bpe = C.BYTES_PER_ELEMENT || 1; "#,
    r#"class T { constructor(...a) { "#,
    r#"if (a.length > 0 && a[0] instanceof __AB) return new C(...a); "#,
    r#"if (a.length > 0 && typeof a[0] === "number") __charge(a[0] * bpe); "#,
    r#"else if (a.length > 0 && a[0] != null && typeof a[0].length === "number") __charge(a[0].length * bpe); "#,
    r#"const r = new C(...a); "#,
    r#"if (!(a.length > 0 && (typeof a[0] === "number" || (a[0] != null && typeof a[0].length === "number")))) __charge(r.byteLength); "#,
    r#"return r; "#,
    r#"} } "#,
    r#"T.BYTES_PER_ELEMENT = bpe; "#,
    r#"if (typeof C.from === "function") T.from = function (...a) { if (a[0] != null && typeof a[0].length === "number") __charge(a[0].length * bpe); const r = C.from(...a); if (!(a[0] != null && typeof a[0].length === "number")) __charge(r.byteLength); return r; }; "#,
    r#"if (typeof C.of === "function") T.of = function (...a) { __charge(a.length * bpe); return C.of(...a); }; "#,
    r#"for (const k of ["fromBase64", "fromHex"]) if (typeof C[k] === "function") T[k] = function (...a) { const r = C[k](...a); __charge(r.byteLength); return r; }; "#,
    r#"const sl = C.prototype && C.prototype.slice; "#,
    r#"if (typeof sl === "function" && !sl.__totem) { const ws = function (...a) { const r = sl.apply(this, a); __charge(r.byteLength); return r; }; ws.__totem = true; C.prototype.slice = ws; } "#,
    r#"return T; "#,
    r#"}; "#,
    r#"const __Buf = typeof Buffer === "undefined" ? undefined : (() => { "#,
    r#"const B = Buffer, W = Object.create(B); "#,
    r#"for (const k of ["alloc", "allocUnsafe", "allocUnsafeSlow"]) if (typeof B[k] === "function") W[k] = function (n, ...r) { __charge(Number(n)); return B[k](n, ...r); }; "#,
    r#"if (typeof B.from === "function") W.from = function (...a) { if (a[0] instanceof __AB) return B.from(...a); const r = B.from(...a); __charge(r.byteLength); return r; }; "#,
    r#"if (typeof B.concat === "function") W.concat = function (list, total) { if (typeof total === "number") __charge(total); else if (Array.isArray(list)) { let s = 0; for (const x of list) s += x ? x.byteLength || x.length || 0 : 0; __charge(s); } return B.concat(list, total); }; "#,
    r#"return W; "#,
    r#"})(); "#,
    r#"const __D = Date, __P = __D.prototype; "#,
    r#"const __days = ["Sun","Mon","Tue","Wed","Thu","Fri","Sat"], __months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], __p2 = (n) => (n < 10 ? "0" : "") + n; "#,
    r#"__P.getTimezoneOffset = function () { return 0; }; "#,
    r#"for (const k of ["FullYear","Month","Date","Day","Hours","Minutes","Seconds","Milliseconds"]) { __P["get" + k] = __P["getUTC" + k]; if (k !== "Day") __P["set" + k] = __P["setUTC" + k]; } "#,
    r#"__P.toDateString = function () { const t = this.getTime(); if (!Number.isFinite(t)) return "Invalid Date"; const y = this.getUTCFullYear(); return __days[this.getUTCDay()] + " " + __months[this.getUTCMonth()] + " " + __p2(this.getUTCDate()) + " " + (y < 0 ? "-" + String(-y).padStart(4, "0") : String(y).padStart(4, "0")); }; "#,
    r#"__P.toTimeString = function () { const t = this.getTime(); if (!Number.isFinite(t)) return "Invalid Date"; return __p2(this.getUTCHours()) + ":" + __p2(this.getUTCMinutes()) + ":" + __p2(this.getUTCSeconds()) + " GMT+0000 (Coordinated Universal Time)"; }; "#,
    r#"for (const k of ["toLocaleString","toLocaleDateString","toLocaleTimeString"]) { const orig = __P[k]; if (typeof orig === "function") __P[k] = function (loc, opts) { if (opts && opts.timeZone !== undefined) return orig.call(this, loc, opts); return orig.call(this, loc, Object.assign({ timeZone: "UTC" }, opts)); }; } "#,
    r#"const __parseDate = (s) => { const t = String(s).trim(); if (/^[+-]?\d{4,6}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(t)) return __D.parse(t + "Z"); if (!/([Zz]|[+-]\d{2}:?\d{2}|\b(GMT|UTC|UT|[ECMP][SD]T)\b)\s*$/i.test(t) && !/^[+-]?\d{4,6}(-\d{2}(-\d{2})?)?$/.test(t)) { const g = __D.parse(t + " GMT"); if (Number.isFinite(g)) return g; } return __D.parse(t); }; "#,
    r#"class __UtcDate { constructor(...a) { if (a.length === 0) return new __D(); if (a.length === 1) { let v = a[0]; if (v instanceof __D) return new __D(v.getTime()); if (v !== null && typeof v === "object") { const p = typeof v.valueOf === "function" ? v.valueOf() : v; v = (p !== null && typeof p === "object") ? String(v) : p; } return typeof v === "string" ? new __D(__parseDate(v)) : new __D(v); } return new __D(__D.UTC(...a)); } } "#,
    r#"__UtcDate.now = __D.now; __UtcDate.UTC = __D.UTC; __UtcDate.parse = __parseDate; "#,
    r#"return { Date: __UtcDate, ArrayBuffer: __WrapAB, Uint8Array: __wrapTA(Uint8Array), Int8Array: __wrapTA(Int8Array), Uint8ClampedArray: __wrapTA(Uint8ClampedArray), Uint16Array: __wrapTA(Uint16Array), Int16Array: __wrapTA(Int16Array), Uint32Array: __wrapTA(Uint32Array), Int32Array: __wrapTA(Int32Array), Float16Array: __wrapTA(typeof Float16Array === "function" ? Float16Array : undefined), Float32Array: __wrapTA(Float32Array), Float64Array: __wrapTA(Float64Array), BigInt64Array: __wrapTA(typeof BigInt64Array === "function" ? BigInt64Array : undefined), BigUint64Array: __wrapTA(typeof BigUint64Array === "function" ? BigUint64Array : undefined), Buffer: __Buf }; "#,
    r#"})(), __codec = (function (refuse, { Date, ArrayBuffer, Uint8Array, Int8Array, Uint8ClampedArray, Uint16Array, Int16Array, Uint32Array, Int32Array, Float16Array, Float32Array, Float64Array, BigInt64Array, BigUint64Array, Buffer }) {"#
);

const DISPATCH: &str = r#"
;return {
  probe: typeof probe === "function" ? probe : null,
  identify: typeof identify === "function" ? identify : null,
  poll: typeof poll === "function" ? poll : null,
  decodeState: typeof decodeState === "function" ? decodeState : null,
  encodeCommand: typeof encodeCommand === "function" ? encodeCommand : null,
};
})((why) => { const e = new Error(String(why)); e.refused = true; throw e; }, __s);
const __hex = (u) => { let s = ""; for (const b of u) s += (b < 16 ? "0" : "") + b.toString(16); return s; };
const __unhex = (h) => { const u = new Uint8Array(h.length >> 1); for (let i = 0; i < u.length; i++) u[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16); return u; };
const __reply = (r) => ({
  get text() { return r.text !== undefined ? r.text : new TextDecoder().decode(__unhex(r.hex)); },
  get bytes() { return r.hex !== undefined ? __unhex(r.hex) : new TextEncoder().encode(r.text); },
  json() { return JSON.parse(this.text); },
  toString() { return this.text; },
});
const __wire = (x) => {
  if (x === undefined || x === null) return null;
  if (__call.udp) {
    if (x instanceof Uint8Array) return { hex: __hex(x) };
    return { text: typeof x === "string" ? x : JSON.stringify(x) };
  }
  const c = typeof x === "string" ? { path: x } : x;
  const body = c.body === undefined || c.body === null ? null : typeof c.body === "string" ? c.body : JSON.stringify(c.body);
  const query = Object.entries(c.query || {}).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)]);
  return { http: { method: c.method || (body === null ? "GET" : "POST"), path: c.path, query, body } };
};
try {
  switch (__call.op) {
    case "exports": return { ok: Object.keys(__codec).filter((k) => __codec[k] !== null) };
    case "probe": return { ok: __wire(__codec.probe()) };
    case "identify": { const r = __codec.identify(__reply(__call.reply)); return { ok: r == null ? [] : Array.isArray(r) ? r : [r] }; }
    case "poll": return { ok: __wire(__codec.poll(__call.dev)) };
    case "decodeState": return { ok: __codec.decodeState(__call.dev, __reply(__call.reply)) ?? null };
    case "encodeCommand": return { ok: __wire(__codec.encodeCommand(__call.dev, __call.cmd)) };
  }
  return { error: "malformed", message: "unknown call" };
} catch (e) {
  if (e && e.__totemHeap === __HEAP) return { error: "heap", message: "" };
  return { error: e && e.refused ? "refused" : "malformed", message: String(e && e.message !== undefined ? e.message : e) };
}
"#;

/// A `codec.js` compiled once, ready for the engine.
pub struct PsychoScriptCodec {
    runtime: Runtime,
    compiled: Compiled,
    exports: Exports,
    udp: bool,
    test_clock: Mutex<Option<TestClock>>,
}

impl std::fmt::Debug for PsychoScriptCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PsychoScriptCodec")
            .field("exports", &self.exports)
            .field("udp", &self.udp)
            .finish()
    }
}

fn message_for(kind: &DiagnosticKind, message: String) -> String {
    match kind {
        DiagnosticKind::TimeoutExceeded | DiagnosticKind::SliceExceeded => {
            format!("the codec took longer than {TIMEOUT_MS} ms")
        }
        DiagnosticKind::MemoryLimitExceeded => "the codec used more than 4 MiB".to_string(),
        DiagnosticKind::Truncated => "the codec's answer is larger than 128 KiB".to_string(),
        _ => {
            let first = message.lines().next().unwrap_or_default().trim();
            first.strip_prefix("Error: ").unwrap_or(first).to_string()
        }
    }
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// How a reply crosses into the codec: text when it is UTF-8, hex when it is not.
fn reply_value(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => json!({ "text": text }),
        Err(_) => json!({ "hex": hex_of(bytes) }),
    }
}

fn malformed(message: impl Into<String>) -> CodecError {
    CodecError::Malformed(message.into())
}

impl PsychoScriptCodec {
    /// Compiles `source` for the plugin `derived` and checks it defines what the manifest needs.
    pub fn compile(source: &str, derived: &Derived) -> Result<Self, CodecProblem> {
        if source.len() > MAX_CODEC_BYTES {
            return Err(CodecProblem(format!(
                "codec.js is larger than {} KiB",
                MAX_CODEC_BYTES / 1024
            )));
        }
        let runtime = Runtime::make().limits(codec_limits()).offload(false);
        let program = format!("{PRELUDE}{source}{DISPATCH}");
        let lines = source.lines().count().max(1) as u32;
        let compiled = runtime.compile(&program).map_err(|diagnostic| {
            let at = diagnostic
                .location
                .map(|(line, column)| {
                    if line > lines {
                        return " at its end (a bracket or brace is not closed)".to_string();
                    }
                    let column = if line == 1 {
                        column.saturating_sub(PRELUDE.len() as u32)
                    } else {
                        column
                    };
                    format!(" at line {line}, column {column}")
                })
                .unwrap_or_default();
            CodecProblem(format!(
                "codec.js does not compile{at}: {}",
                message_for(&diagnostic.kind, diagnostic.message_lossy())
            ))
        })?;
        let mut codec = Self {
            runtime,
            compiled,
            exports: Exports::default(),
            udp: matches!(derived.transport, Transport::Udp { .. }),
            test_clock: Mutex::new(None),
        };
        let ctx = CodecContext {
            now_ms: 0,
            random_seed: 0,
        };
        let names = codec
            .call("exports", Map::new(), &ctx)
            .map_err(|e| CodecProblem(format!("codec.js fails as it loads: {e}")))?;
        let has = |name: &str| {
            names
                .as_array()
                .is_some_and(|list| list.iter().any(|n| n.as_str() == Some(name)))
        };
        codec.exports = Exports {
            probe: has("probe"),
            identify: has("identify"),
            poll: has("poll"),
            decode_state: has("decodeState"),
            encode_command: has("encodeCommand"),
        };
        codec.check_exports(derived)?;
        Ok(codec)
    }

    fn check_exports(&self, derived: &Derived) -> Result<(), CodecProblem> {
        let need = |present: bool, sentence: &str| {
            if present {
                Ok(())
            } else {
                Err(CodecProblem(sentence.to_string()))
            }
        };
        need(
            self.exports.identify,
            "codec.js needs function identify(reply): it says which devices a discovery reply describes",
        )?;
        need(
            self.exports.decode_state,
            "codec.js needs function decodeState(dev, reply): it turns a reply into facts",
        )?;
        if derived.controls_devices {
            need(
                self.exports.encode_command,
                "codec.js needs function encodeCommand(dev, cmd): a profile in plugin.toml takes requests",
            )?;
        }
        if self.udp {
            need(
                self.exports.probe || derived.discovery.probe.is_some(),
                "give [discovery] probe in plugin.toml, or function probe() in codec.js",
            )?;
            need(
                self.exports.poll || derived.poll.request.is_some(),
                "give [poll] request in plugin.toml, or function poll(dev) in codec.js",
            )?;
        } else {
            need(
                self.exports.poll,
                "codec.js needs function poll(dev): an [http] plugin builds its own poll request",
            )?;
        }
        Ok(())
    }

    /// The functions the codec defines.
    pub fn exports(&self) -> Exports {
        self.exports
    }

    /// Reads the time from `clock` instead of [`CodecContext::now_ms`], for a replay or a test
    /// that moves time by hand; `None` goes back to the context's time.
    pub fn set_test_clock(&self, clock: Option<TestClock>) {
        *self.test_clock.lock() = clock;
    }

    fn call(
        &self,
        op: &str,
        mut args: Map<String, Value>,
        ctx: &CodecContext,
    ) -> Result<Value, CodecError> {
        args.insert("op".to_string(), Value::String(op.to_string()));
        args.insert("udp".to_string(), Value::Bool(self.udp));
        let options = ProgramOptions::new()
            .bindings([("__call", Data::from_json(&Value::Object(args)))])
            .random_seed(ctx.random_seed);
        let options = match self.test_clock.lock().clone() {
            Some(clock) => options.clock(clock),
            None => options.clock(FixedClock(ctx.now_ms)),
        };
        let outcome = self
            .runtime
            .program(&self.compiled, &options)
            .run()
            .map_err(|_| malformed("the codec was stopped"))?;
        if outcome.truncated {
            return Err(malformed(message_for(
                &DiagnosticKind::Truncated,
                String::new(),
            )));
        }
        let value = match outcome.result {
            Ok(data) => data.to_json(),
            Err(diagnostic) => {
                return Err(malformed(message_for(
                    &diagnostic.kind,
                    diagnostic.message_lossy(),
                )))
            }
        };
        if let Some(kind) = value.get("error").and_then(Value::as_str) {
            if kind == "heap" {
                return Err(CodecError::Malformed(
                    "the codec used more than 4 MiB".to_string(),
                ));
            }
            let message = value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("the codec failed")
                .chars()
                .take(200)
                .collect::<String>();
            return Err(match kind {
                "refused" => CodecError::Refused(message),
                _ => CodecError::Malformed(message),
            });
        }
        Ok(value.get("ok").cloned().unwrap_or(Value::Null))
    }

    fn request(&self, value: Value) -> Result<Option<CodecRequest>, CodecError> {
        if value.is_null() {
            return Ok(None);
        }
        if let Some(hex) = value.get("hex").and_then(Value::as_str) {
            return unhex(hex)
                .map(|bytes| Some(CodecRequest::Datagram(bytes)))
                .ok_or_else(|| malformed("the codec's datagram is not bytes"));
        }
        if let Some(text) = value.get("text").and_then(Value::as_str) {
            return Ok(Some(CodecRequest::Datagram(text.as_bytes().to_vec())));
        }
        let http = value
            .get("http")
            .ok_or_else(|| malformed("the codec's request is not a request"))?;
        let method = match http.get("method").and_then(Value::as_str) {
            Some("GET") => HttpMethod::Get,
            Some("POST") => HttpMethod::Post,
            Some("PUT") => HttpMethod::Put,
            other => {
                return Err(malformed(format!(
                    "{} is not GET, POST or PUT",
                    other.unwrap_or("no method")
                )))
            }
        };
        let path = http
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("the codec's request has no path"))?
            .to_string();
        let query = http
            .get("query")
            .and_then(Value::as_array)
            .map(|pairs| {
                pairs
                    .iter()
                    .filter_map(|pair| {
                        Some((
                            pair.get(0)?.as_str()?.to_string(),
                            pair.get(1)?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let body = http
            .get("body")
            .and_then(Value::as_str)
            .map(|text| text.as_bytes().to_vec());
        Ok(Some(CodecRequest::Http(HttpCall {
            method,
            path,
            query,
            body,
        })))
    }

    fn device(dev: &Device) -> Value {
        serde_json::to_value(dev).unwrap_or(Value::Null)
    }
}

fn found(item: &Value) -> Result<Found, CodecError> {
    let id = match item.get("id") {
        Some(Value::String(id)) => id.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return Err(malformed("identify gave a device without an id")),
    };
    let profile = item
        .get("profile")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed(format!("identify gave {id} no profile")))?
        .to_string();
    Ok(Found {
        id,
        profile,
        name: item.get("name").and_then(Value::as_str).map(str::to_string),
        data: item.get("data").cloned().unwrap_or(Value::Null),
    })
}

impl CodecRunner for PsychoScriptCodec {
    fn probe(&self, ctx: &CodecContext) -> Option<Vec<u8>> {
        if !self.exports.probe {
            return None;
        }
        match self
            .call("probe", Map::new(), ctx)
            .and_then(|v| self.request(v))
        {
            Ok(Some(CodecRequest::Datagram(bytes))) => Some(bytes),
            Ok(_) => None,
            Err(err) => {
                tracing::warn!(error = %err, "the codec's probe failed");
                None
            }
        }
    }

    fn identify(&self, reply: &[u8], ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        let mut args = Map::new();
        args.insert("reply".to_string(), reply_value(reply));
        let value = self.call("identify", args, ctx)?;
        value
            .as_array()
            .ok_or_else(|| malformed("identify must give a list"))?
            .iter()
            .map(found)
            .collect()
    }

    fn poll_request(&self, dev: &Device, ctx: &CodecContext) -> Option<CodecRequest> {
        if !self.exports.poll {
            return None;
        }
        let mut args = Map::new();
        args.insert("dev".to_string(), Self::device(dev));
        match self.call("poll", args, ctx).and_then(|v| self.request(v)) {
            Ok(request) => request,
            Err(err) => {
                tracing::warn!(device = %dev.slug, error = %err, "the codec's poll failed");
                None
            }
        }
    }

    fn decode_state(
        &self,
        dev: &Device,
        reply: &[u8],
        ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        let mut args = Map::new();
        args.insert("dev".to_string(), Self::device(dev));
        args.insert("reply".to_string(), reply_value(reply));
        match self.call("decodeState", args, ctx)? {
            Value::Null => Ok(FactMap::new()),
            Value::Object(map) => Ok(map.into_iter().filter(|(_, v)| !v.is_null()).collect()),
            _ => Err(malformed("decodeState must give an object of facts")),
        }
    }

    fn encode_command(
        &self,
        dev: &Device,
        cmd: &Command,
        ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError> {
        if !self.exports.encode_command {
            return Err(CodecError::Unsupported);
        }
        let mut args = Map::new();
        args.insert("dev".to_string(), Self::device(dev));
        args.insert(
            "cmd".to_string(),
            json!({ "trait": cmd.trait_name, "payload": cmd.payload }),
        );
        let value = self.call("encodeCommand", args, ctx)?;
        self.request(value)?.ok_or(CodecError::Unsupported)
    }
}
