//! A plugin's `codec.js`, run in PsychoScript: plain JavaScript, compiled once, called per reply.
//!
//! The codec is the four functions the engine needs, written as ordinary JavaScript:
//!
//! ```js
//! function identify(reply, asked) { ... }   // a discovery reply: [{ id, profile, name?, data? }]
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
//! When a discovery reply does not say enough (a cloud lists a gate, and only the gate's own
//! command list says how to run it), `identify` gives `{ id, name?, data?, ask }` with `ask` a
//! request instead of a profile. The host makes that request and calls `identify` again with
//! its reply and the record as `asked`. Nothing is added until that call gives a device, and
//! an empty list leaves it out.
//!
//! A momentary fact, a `button` press, is published every time `decodeState` returns it. A
//! codec that reads a history, where one press stays in every reply for a while, adds
//! `event: "<the press's own id>"`: the hub then publishes that press once and drops the key
//! (see [`crate::engine::EVENT_KEY`]). Two presses can fall between two reads, so such a codec
//! gives every press that is still recent, as a list with the oldest first: `button: [{ ...,
//! event: "41" }, { ..., event: "42" }]`. Each one not yet published is published, in order.
//!
//! What the codec cannot do is the point: it has no network, no files, no environment, no
//! `require` and no `crypto`. `Date` reads the host's time for this call, with local time in
//! UTC whatever the host's zone, and `Math.random()` is seeded by the host, so the same inputs
//! give the same bytes on every host. Every call runs under [`codec_limits`]: 50 ms of CPU at a
//! stretch, 100 ms in all, 4 MiB of heap (typed arrays included), values 32 deep and 128 KiB of
//! answer.

use oxc_allocator::Allocator;
use oxc_ast::ast::NewExpression;
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use parking_lot::Mutex;
use psychoscript::{
    Clock, Compiled, Data, Diagnostic, DiagnosticKind, FixedClock, Limits, ProgramOptions, Runtime,
    TestClock,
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
        max_source_bytes: Some(
            MAX_CODEC_BYTES * 4
                + PRELUDE_SETUP.len()
                + DISPATCH_HEAD.len()
                + DISPATCH_TAIL.len()
                + 256,
        ),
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
    pub decode_event: bool,
    pub encode_command: bool,
}

// What a codec must never reach is shadowed inside a lexical block for the whole codec and
// dispatch, typed-array and cloned backing stores are metered against MAX_HEAP_BYTES before
// allocation, local Date operations are pinned to UTC, and every wrapper shares the native
// prototype (with `constructor` locked to the wrapper) so `instanceof`, `.constructor`, and
// `Date()` without `new` all match standard JavaScript. All of PRELUDE_SETUP has no newlines so
// line numbers in codec.js are preserved.
const PRELUDE_SETUP: &str = concat!(
    r#"const __HEAP = {}, __s = (() => { "#,
    r#"let __used = 0; "#,
    r#"const __MAX = __wrathMax; "#,
    r#"const __charge = (n) => { if (typeof n === "number" && n > 0) { if (!Number.isFinite(n) || __used + n > __MAX) { const e = new RangeError("MemoryLimitExceeded"); e.__wrathHeap = __HEAP; throw e; } if (__wrathAccumulate) __used += n; } }; "#,
    r#"const __toInt = (v, d) => { if (v === undefined) return d; const n = +v; return n !== n ? 0 : Math.trunc(n); }; "#,
    r#"const __clamp = (i, len) => i < 0 ? Math.max(len + i, 0) : Math.min(i, len); "#,
    r#"const __defProp = Object.defineProperty, __getDesc = Object.getOwnPropertyDescriptor, __objKeys = Object.keys, __isArr = Array.isArray; "#,
    r#"const __callFn = Function.prototype.call, __applyFn = Function.prototype.apply, __bindFn = Function.prototype.bind; "#,
    r#"const __call = __bindFn.call(__callFn, __callFn), __apply = __bindFn.call(__callFn, __applyFn); "#,
    r#"const __Set = Set, __setHas = __Set.prototype.has, __setAdd = __Set.prototype.add, __setEach = __Set.prototype.forEach; "#,
    r#"const __Map = Map, __mapEach = __Map.prototype.forEach, __Err = Error; "#,
    r#"const __ctors = [], __views = []; "#,
    r#"const __reg = (W, fn) => { __ctors.push([W, fn]); return W; }; "#,
    r#"const __new = (C, a) => { for (let i = 0; i < __ctors.length; i++) if (__ctors[i][0] === C) return __ctors[i][1](a); return new C(...a); }; "#,
    r#"const __lockProto = (W, P) => { __defProp(W, "prototype", { value: P, writable: false, configurable: false, enumerable: false }); __defProp(P, "constructor", { value: W, writable: false, configurable: false, enumerable: false }); }; "#,
    r#"const __AB = ArrayBuffer, __DV = DataView; "#,
    r#"const __abBL = __getDesc(__AB.prototype, "byteLength").get, __dvBuf = __getDesc(__DV.prototype, "buffer").get; "#,
    r#"const __viewBytes = (v) => { for (let i = 0; i < __views.length; i++) if (v instanceof __views[i][0]) return __call(__views[i][1], v); return 0; }; "#,
    r#"const __viewLen = (v) => { for (let i = 0; i < __views.length; i++) if (v instanceof __views[i][0]) return __call(__views[i][2], v); return 0; }; "#,
    r#"function __WrapAB() { throw new TypeError("Constructor ArrayBuffer requires 'new'."); } "#,
    r#"__lockProto(__WrapAB, __AB.prototype); "#,
    r#"__WrapAB.isView = __AB.isView; "#,
    r#"__reg(__WrapAB, (a) => { const m = a.length === 0 || a[0] === undefined ? 0 : +a[0]; if (m > 0) __charge(Math.trunc(m)); return new __AB(m); }); "#,
    r#"const __abSlice = __AB.prototype.slice; "#,
    r#"if (typeof __abSlice === "function") __AB.prototype.slice = function (a, b) { if (!(this instanceof __AB)) return __call(__abSlice, this, a, b); const len = __call(__abBL, this), s = __clamp(__toInt(a, 0), len), e = __clamp(__toInt(b, len), len); __charge(Math.max(e - s, 0)); return __call(__abSlice, this, s, e); }; "#,
    r#"const __TE = typeof TextEncoder === "function" ? TextEncoder.prototype : null; "#,
    r#"if (__TE && typeof __TE.encode === "function") { const __teEnc = __TE.encode; __TE.encode = function (s) { const t = s === undefined ? "" : String(s); if (t.length > 0) __charge(t.length); const r = __call(__teEnc, this, t); const bl = __viewBytes(r); if (bl > t.length) __charge(bl - t.length); return r; }; } "#,
    r#"const __wrapTA = (C, name) => { "#,
    r#"if (typeof C !== "function") return C; "#,
    r#"const bpe = C.BYTES_PER_ELEMENT || 1, P = C.prototype; "#,
    r#"const getBL = __getDesc(P, "byteLength").get, getL = __getDesc(P, "length").get; "#,
    r#"__views.push([C, getBL, getL]); "#,
    r#"function T() { throw new TypeError("Constructor " + name + " requires 'new'."); } "#,
    r#"__lockProto(T, P); "#,
    r#"T.BYTES_PER_ELEMENT = bpe; "#,
    r#"__reg(T, (a) => { "#,
    r#"if (a.length === 0) return new C(); "#,
    r#"const x = a[0]; "#,
    r#"if (x instanceof __AB) return new C(...a); "#,
    r#"if (x !== null && typeof x === "object") { "#,
    r#"let pre = 0; "#,
    r#"if (__AB.isView(x)) pre = __viewLen(x) * bpe; "#,
    r#"else if (__isArr(x)) pre = x.length * bpe; "#,
    r#"else if (typeof x.length === "number" && x.length > 0) pre = Math.trunc(x.length) * bpe; "#,
    r#"if (pre > 0) __charge(pre); "#,
    r#"const r = new C(...a), bl = __call(getBL, r); "#,
    r#"if (bl > pre) __charge(bl - pre); "#,
    r#"return r; "#,
    r#"} "#,
    r#"const n = x === undefined ? 0 : +x; "#,
    r#"if (n > 0) __charge(Math.trunc(n) * bpe); "#,
    r#"return new C(n); "#,
    r#"}); "#,
    r#"if (typeof C.from === "function") T.from = function (...a) { let pre = 0; const x = a[0]; if (__AB.isView(x)) { pre = __viewLen(x) * bpe; __charge(pre); } else if (x != null && typeof x.length === "number" && x.length > 0) { pre = Math.trunc(x.length) * bpe; __charge(pre); } const r = C.from(...a), bl = __call(getBL, r); if (bl > pre) __charge(bl - pre); return r; }; "#,
    r#"if (typeof C.of === "function") T.of = function (...a) { __charge(a.length * bpe); return C.of(...a); }; "#,
    r#"for (const k of ["fromBase64", "fromHex"]) if (typeof C[k] === "function") T[k] = function (...a) { let pre = 0; if (typeof a[0] === "string") { pre = k === "fromHex" ? Math.floor(a[0].length / 2) : Math.floor(a[0].length * 3 / 4); if (pre > 0) __charge(pre); } const r = C[k](...a), bl = __call(getBL, r); if (bl > pre) __charge(bl - pre); return r; }; "#,
    r#"if (P) { "#,
    r#"const sl = P.slice; "#,
    r#"if (typeof sl === "function" && !sl.__wrath) { const ws = function (a, b) { if (!__AB.isView(this)) return __call(sl, this, a, b); const len = __call(getL, this), s = __clamp(__toInt(a, 0), len), e = __clamp(__toInt(b, len), len); __charge(Math.max(e - s, 0) * bpe); return __call(sl, this, s, e); }; ws.__wrath = true; P.slice = ws; } "#,
    r#"for (const k of ["toSorted", "toReversed", "with", "map"]) { const m = P[k]; if (typeof m === "function" && !m.__wrath) { const wm = function (...a) { if (__AB.isView(this)) __charge(__call(getBL, this)); return __apply(m, this, a); }; wm.__wrath = true; P[k] = wm; } } "#,
    r#"const fl = P.filter; "#,
    r#"if (typeof fl === "function" && !fl.__wrath) { const wf = function (...a) { const r = __apply(fl, this, a); if (r) __charge(__call(getBL, r)); return r; }; wf.__wrath = true; P.filter = wf; } "#,
    r#"} "#,
    r#"return T; "#,
    r#"}; "#,
    r#"const __U8 = __wrapTA(Uint8Array, "Uint8Array"); "#,
    r#"const __Buf = typeof Buffer === "undefined" ? undefined : (() => { "#,
    r#"const B = Buffer; "#,
    r#"const __bufFrom = (a) => { if (a.length > 0 && a[0] instanceof __AB) return B.from(...a); let pre = 0; const x = a[0]; if (typeof x === "string") { try { pre = B.byteLength(x, a[1]); } catch (_) {} } else if (x != null && typeof x === "object") { if (__AB.isView(x)) pre = __viewLen(x); else if (__isArr(x)) pre = x.length; else if (x.type === "Buffer" && __isArr(x.data)) pre = x.data.length; else if (typeof x.length === "number" && x.length > 0) pre = Math.trunc(x.length); } if (pre > 0) __charge(pre); const r = B.from(...a), bl = __viewBytes(r); if (bl > pre) __charge(bl - pre); return r; }; "#,
    r#"function W(...a) { return __bufFrom(a); } "#,
    r#"__lockProto(W, B.prototype); "#,
    r#"__reg(W, __bufFrom); "#,
    r#"for (const k of ["alloc", "allocUnsafe", "allocUnsafeSlow"]) if (typeof B[k] === "function") W[k] = function (n, ...r) { const m = typeof n === "object" && n !== null ? +n : n; if (typeof m === "number" && m > 0) __charge(Math.trunc(m)); return B[k](m, ...r); }; "#,
    r#"W.from = function (...a) { return __bufFrom(a); }; "#,
    r#"if (typeof B.of === "function") W.of = function (...a) { __charge(a.length); return B.of(...a); }; "#,
    r#"if (typeof B.copyBytesFrom === "function") W.copyBytesFrom = function (view, off, len) { let pre = __AB.isView(view) ? __viewBytes(view) : 0; const o = off === undefined ? undefined : (typeof off === "object" && off !== null ? +off : off); const l = len === undefined ? undefined : (typeof len === "object" && len !== null ? +len : len); if (__AB.isView(view) && typeof l === "number" && l >= 0) { const vl = __viewLen(view); if (vl > 0) pre = Math.min(pre, Math.trunc(l) * (pre / vl)); } if (pre > 0) __charge(pre); const r = B.copyBytesFrom(view, o, l), bl = __viewBytes(r); if (bl > pre) __charge(bl - pre); return r; }; "#,
    r#"if (typeof B.concat === "function") W.concat = function (list, total) { const t = typeof total === "object" && total !== null ? +total : total; let pre = 0; if (typeof t === "number" && t > 0) pre = Math.trunc(t); else if (__isArr(list)) { for (const x of list) pre += x ? (__AB.isView(x) ? __viewBytes(x) : x.length || 0) : 0; } if (pre > 0) __charge(pre); const r = total === undefined ? B.concat(list) : B.concat(list, t), bl = __viewBytes(r); if (bl > pre) __charge(bl - pre); return r; }; "#,
    r#"for (const k of ["fromBase64", "fromHex"]) if (typeof B[k] === "function") W[k] = function (...a) { let pre = 0; if (typeof a[0] === "string") { pre = k === "fromHex" ? Math.floor(a[0].length / 2) : Math.floor(a[0].length * 3 / 4); if (pre > 0) __charge(pre); } const r = B[k](...a), bl = __viewBytes(r); if (bl > pre) __charge(bl - pre); return r; }; "#,
    r#"for (const k of ["isBuffer", "isEncoding", "byteLength", "compare", "poolSize", "BYTES_PER_ELEMENT"]) if (k in B) W[k] = B[k]; "#,
    r#"return W; "#,
    r#"})(); "#,
    r#"const __sc = typeof structuredClone === "function" ? structuredClone : undefined; "#,
    r#"const __countClone = (root) => { const seen = new __Set(); const stack = [root]; let total = 0; while (stack.length > 0) { const v = stack.pop(); if (v === null || typeof v !== "object" || __call(__setHas, seen, v)) continue; __call(__setAdd, seen, v); if (v instanceof __AB) { total += __call(__abBL, v); continue; } if (v instanceof __DV) { stack.push(__call(__dvBuf, v)); continue; } if (__AB.isView(v)) { total += __viewBytes(v); continue; } if (__isArr(v)) { for (let i = 0; i < v.length; i++) stack.push(v[i]); continue; } if (v instanceof __Map) { __call(__mapEach, v, (val, key) => { stack.push(key, val); }); continue; } if (v instanceof __Set) { __call(__setEach, v, (val) => { stack.push(val); }); continue; } if (v instanceof __Err && "cause" in v) stack.push(v.cause); const ks = __objKeys(v); for (let i = 0; i < ks.length; i++) stack.push(v[ks[i]]); } return total; }; "#,
    r#"const __SC = __sc === undefined ? undefined : function structuredClone(...a) { if (a.length === 0) return __sc(); const pre = __countClone(a[0]); if (pre > 0) __charge(pre); const out = __sc(a[0]); const actual = __countClone(out); if (actual > pre) __charge(actual - pre); return out; }; "#,
    r#"const __D = Date, __P = __D.prototype; "#,
    r#"const __days = ["Sun","Mon","Tue","Wed","Thu","Fri","Sat"], __months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], __p2 = (n) => (n < 10 ? "0" : "") + n; "#,
    r#"__P.getTimezoneOffset = function () { return 0; }; "#,
    r#"for (const k of ["FullYear","Month","Date","Day","Hours","Minutes","Seconds","Milliseconds"]) { __P["get" + k] = __P["getUTC" + k]; if (k !== "Day") __P["set" + k] = __P["setUTC" + k]; } "#,
    r#"__P.toDateString = function () { const t = this.getTime(); if (!Number.isFinite(t)) return "Invalid Date"; const y = this.getUTCFullYear(); return __days[this.getUTCDay()] + " " + __months[this.getUTCMonth()] + " " + __p2(this.getUTCDate()) + " " + (y < 0 ? "-" + String(-y).padStart(4, "0") : String(y).padStart(4, "0")); }; "#,
    r#"__P.toTimeString = function () { const t = this.getTime(); if (!Number.isFinite(t)) return "Invalid Date"; return __p2(this.getUTCHours()) + ":" + __p2(this.getUTCMinutes()) + ":" + __p2(this.getUTCSeconds()) + " GMT+0000 (Coordinated Universal Time)"; }; "#,
    r#"for (const k of ["toLocaleString","toLocaleDateString","toLocaleTimeString"]) { const orig = __P[k]; if (typeof orig === "function") __P[k] = function (loc, opts) { if (opts && opts.timeZone !== undefined) return orig.call(this, loc, opts); return orig.call(this, loc, Object.assign({ timeZone: "UTC" }, opts)); }; } "#,
    r#"const __parseDate = (s) => { const t = String(s).trim(); if (/^[+-]?\d{4,6}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(t)) return __D.parse(t + "Z"); if (!/([Zz]|[+-]\d{2}:?\d{2}|\b(GMT|UTC|UT|[ECMP][SD]T)\b)\s*$/i.test(t) && !/^[+-]?\d{4,6}(-\d{2}(-\d{2})?)?$/.test(t)) { const g = __D.parse(t + " GMT"); if (Number.isFinite(g)) return g; } return __D.parse(t); }; "#,
    r#"function __UtcDate() { return __D(); } "#,
    r#"__lockProto(__UtcDate, __P); "#,
    r#"__UtcDate.now = __D.now; __UtcDate.UTC = __D.UTC; __UtcDate.parse = __parseDate; "#,
    r#"__reg(__UtcDate, (a) => { if (a.length === 0) return new __D(); if (a.length === 1) { let v = a[0]; if (v instanceof __D) return new __D(v.getTime()); if (v !== null && typeof v === "object") { const p = typeof v.valueOf === "function" ? v.valueOf() : v; v = (p !== null && typeof p === "object") ? String(v) : p; } return typeof v === "string" ? new __D(__parseDate(v)) : new __D(v); } return new __D(__D.UTC(...a)); }); "#,
    r#"return { Date: __UtcDate, ArrayBuffer: __WrapAB, Uint8Array: __U8, Int8Array: __wrapTA(Int8Array, "Int8Array"), Uint8ClampedArray: __wrapTA(Uint8ClampedArray, "Uint8ClampedArray"), Uint16Array: __wrapTA(Uint16Array, "Uint16Array"), Int16Array: __wrapTA(Int16Array, "Int16Array"), Uint32Array: __wrapTA(Uint32Array, "Uint32Array"), Int32Array: __wrapTA(Int32Array, "Int32Array"), Float16Array: __wrapTA(typeof Float16Array === "function" ? Float16Array : undefined, "Float16Array"), Float32Array: __wrapTA(Float32Array, "Float32Array"), Float64Array: __wrapTA(Float64Array, "Float64Array"), BigInt64Array: __wrapTA(typeof BigInt64Array === "function" ? BigInt64Array : undefined, "BigInt64Array"), BigUint64Array: __wrapTA(typeof BigUint64Array === "function" ? BigUint64Array : undefined, "BigUint64Array"), Buffer: __Buf, structuredClone: __SC, __new }; "#,
    r#"})(); { const crypto = undefined, require = undefined, Date = __s.Date, ArrayBuffer = __s.ArrayBuffer, Uint8Array = __s.Uint8Array, Int8Array = __s.Int8Array, Uint8ClampedArray = __s.Uint8ClampedArray, Uint16Array = __s.Uint16Array, Int16Array = __s.Int16Array, Uint32Array = __s.Uint32Array, Int32Array = __s.Int32Array, Float16Array = __s.Float16Array, Float32Array = __s.Float32Array, Float64Array = __s.Float64Array, BigInt64Array = __s.BigInt64Array, BigUint64Array = __s.BigUint64Array, Buffer = __s.Buffer, structuredClone = __s.structuredClone, "#
);

const DISPATCH_HEAD: &str = r#"
;return {
  probe: typeof probe === "function" ? probe : null,
  identify: typeof identify === "function" ? identify : null,
  poll: typeof poll === "function" ? poll : null,
  decodeState: typeof decodeState === "function" ? decodeState : null,
  decodeEvent: typeof decodeEvent === "function" ? decodeEvent : null,
  encodeCommand: typeof encodeCommand === "function" ? encodeCommand : null,
};
})((why) => { const e = new Error(String(why)); e.refused = true; throw e; });
const __hex = (u) => { let s = ""; for (const b of u) s += (b < 16 ? "0" : "") + b.toString(16); return s; };
const __unhex = (h) => { const u = "#;

const DISPATCH_TAIL: &str = r#"(Uint8Array, [h.length >> 1]); for (let i = 0; i < u.length; i++) u[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16); return u; };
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
    case "identify": { const r = __codec.identify(__reply(__call.reply), __call.asked); return { ok: (r == null ? [] : Array.isArray(r) ? r : [r]).map((f) => f && f.ask != null ? Object.assign({}, f, { ask: __wire(f.ask) }) : f) }; }
    case "poll": return { ok: __wire(__codec.poll(__call.dev)) };
    case "decodeState": return { ok: __codec.decodeState(__call.dev, __reply(__call.reply)) ?? null };
    case "decodeEvent": return { ok: __codec.decodeEvent(__call.dev, __reply(__call.reply)) ?? null };
    case "encodeCommand": return { ok: __wire(__codec.encodeCommand(__call.dev, __call.cmd)) };
  }
  return { error: "malformed", message: "unknown call" };
} catch (e) {
  if (e && e.__wrathHeap === __HEAP) return { error: "heap", message: "" };
  return { error: e && e.refused ? "refused" : "malformed", message: String(e && e.message !== undefined ? e.message : e) };
}
}
"#;

fn prelude_for(helper: &str) -> String {
    format!(
        "const __wrathMax = {MAX_HEAP_BYTES}, __wrathAccumulate = true; {PRELUDE_SETUP}{helper} = __s.__new; const __codec = (function (refuse, __s, __HEAP) {{"
    )
}

// The VM meters reachable storage at safe points. Also reject a single oversized
// allocation before it is made, even if the expression discards it immediately.
// A long-lived script must be able to reuse memory collected between wakeups.
pub(crate) fn guard_script(source: &str, heap: u64, inspection: bool) -> Result<String, String> {
    let helper = pick_new_helper(source);
    let rewritten = rewrite_codec(source, &helper)?;
    let prelude = format!(
        "const __wrathMax = {heap}, __wrathAccumulate = false; {PRELUDE_SETUP}{helper} = __s.__new;"
    );
    let body = if inspection {
        format!("return {rewritten};")
    } else {
        format!("{rewritten}\n;await run(ctx); return null;")
    };
    Ok(format!(
        "{prelude} {{ const __s = undefined, __HEAP = undefined; {body} }} }}"
    ))
}

fn dispatch_for(helper: &str) -> String {
    format!("{DISPATCH_HEAD}{helper}{DISPATCH_TAIL}")
}

fn pick_new_helper(source: &str) -> String {
    let mut name = "__wrath_new".to_string();
    while source.contains(&name) {
        name.push('_');
    }
    name
}

struct NewCall {
    span: (usize, usize),
    callee: (usize, usize),
    args: Vec<(usize, usize)>,
}

struct NewCollector {
    calls: Vec<NewCall>,
}

impl<'a> Visit<'a> for NewCollector {
    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        let span = (expr.span.start as usize, expr.span.end as usize);
        let callee_span = expr.callee.span();
        let callee = (callee_span.start as usize, callee_span.end as usize);
        let args = expr
            .arguments
            .iter()
            .map(|a| {
                let s = a.span();
                (s.start as usize, s.end as usize)
            })
            .collect();
        self.calls.push(NewCall { span, callee, args });
        walk::walk_new_expression(self, expr);
    }
}

fn push_newlines(slice: &str, out: &mut String) {
    for b in slice.bytes() {
        if b == b'\n' {
            out.push('\n');
        }
    }
}

fn emit_range(
    source: &str,
    start: usize,
    end: usize,
    calls: &[NewCall],
    idx: &mut usize,
    helper: &str,
    out: &mut String,
) {
    let mut cursor = start;
    while *idx < calls.len() && calls[*idx].span.0 < end {
        let call = &calls[*idx];
        *idx += 1;
        out.push_str(&source[cursor..call.span.0]);
        out.push_str(helper);
        out.push('(');
        push_newlines(source.get(call.span.0..call.callee.0).unwrap_or(""), out);
        emit_range(
            source,
            call.callee.0,
            call.callee.1,
            calls,
            idx,
            helper,
            out,
        );
        out.push_str(",[");
        let mut prev = call.callee.1;
        for (i, &(a0, a1)) in call.args.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_newlines(source.get(prev..a0).unwrap_or(""), out);
            emit_range(source, a0, a1, calls, idx, helper, out);
            prev = a1;
        }
        push_newlines(source.get(prev..call.span.1).unwrap_or(""), out);
        out.push_str("])");
        cursor = call.span.1;
    }
    out.push_str(&source[cursor..end]);
}

/// Parses `source` as a standalone JS script (preventing IIFE breakout) and routes every
/// `new C(...)` expression through `helper(C, [...])` while preserving exact line numbers.
fn rewrite_codec(source: &str, helper: &str) -> Result<String, String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::script()).parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        let msg = parsed
            .diagnostics
            .first()
            .map(|e| e.message.to_string())
            .unwrap_or_else(|| "syntax error".to_string());
        return Err(msg);
    }
    let mut collector = NewCollector { calls: Vec::new() };
    collector.visit_program(&parsed.program);
    if collector.calls.is_empty() {
        return Ok(source.to_string());
    }
    collector.calls.sort_by_key(|c| c.span.0);
    let mut out = String::with_capacity(source.len() + collector.calls.len() * (helper.len() + 6));
    let mut idx = 0;
    emit_range(
        source,
        0,
        source.len(),
        &collector.calls,
        &mut idx,
        helper,
        &mut out,
    );
    Ok(out)
}

fn compile_problem(diagnostic: Diagnostic, source: &str, prelude_len: usize) -> CodecProblem {
    let lines = source.lines().count().max(1) as u32;
    let at = diagnostic
        .location
        .map(|(line, column)| {
            if line > lines {
                return " at its end (a bracket or brace is not closed)".to_string();
            }
            let column = if line == 1 {
                column.saturating_sub(prelude_len as u32)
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireMode {
    Datagram,
    TcpFrame,
    Http,
}

impl WireMode {
    fn is_bytes(self) -> bool {
        matches!(self, Self::Datagram | Self::TcpFrame)
    }
}

/// A `codec.js` compiled once, ready for the engine.
pub struct PsychoScriptCodec {
    runtime: Runtime,
    compiled: Compiled,
    exports: Exports,
    wire_mode: WireMode,
    test_clock: Mutex<Option<TestClock>>,
}

impl std::fmt::Debug for PsychoScriptCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PsychoScriptCodec")
            .field("exports", &self.exports)
            .field("wire_mode", &self.wire_mode)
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

pub(crate) fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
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
        let helper = pick_new_helper(source);
        let prelude = prelude_for(&helper);
        let dispatch = dispatch_for(&helper);
        let rewritten = match rewrite_codec(source, &helper) {
            Ok(rewritten) => rewritten,
            Err(parse_err) => {
                let raw = format!("{prelude}{source}{dispatch}");
                let mut limits = codec_limits();
                limits.max_source_bytes = Some(raw.len() + 64);
                let check_rt = Runtime::make().limits(limits).offload(false);
                if let Err(diagnostic) = check_rt.compile(&raw) {
                    return Err(compile_problem(diagnostic, source, prelude.len()));
                }
                return Err(CodecProblem(format!(
                    "codec.js does not compile: {parse_err}"
                )));
            }
        };
        let program = format!("{prelude}{rewritten}{dispatch}");
        let mut limits = codec_limits();
        limits.max_source_bytes = Some(program.len() + 64);
        let runtime = Runtime::make().limits(limits).offload(false);
        let compiled = runtime
            .compile(&program)
            .map_err(|diagnostic| compile_problem(diagnostic, source, prelude.len()))?;
        let wire_mode = if derived.is_tcp() {
            WireMode::TcpFrame
        } else if matches!(derived.transport, Transport::Udp { .. }) {
            WireMode::Datagram
        } else {
            WireMode::Http
        };
        let mut codec = Self {
            runtime,
            compiled,
            exports: Exports::default(),
            wire_mode,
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
            decode_event: has("decodeEvent"),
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
        let has_stream = derived.http.stream.is_some();
        need(
            self.exports.decode_state || (has_stream && self.exports.decode_event),
            "codec.js needs function decodeState(dev, reply): it turns a reply into facts",
        )?;
        if derived.controls_devices {
            need(
                self.exports.encode_command,
                "codec.js needs function encodeCommand(dev, cmd): a profile in plugin.toml takes requests",
            )?;
        }
        if self.wire_mode.is_bytes() {
            need(
                self.exports.probe || derived.discovery.probe.is_some(),
                "give [discovery] probe in plugin.toml, or function probe() in codec.js",
            )?;
            need(
                self.exports.poll || derived.poll.request.is_some(),
                "give [poll] request in plugin.toml, or function poll(dev) in codec.js",
            )?;
        } else if !has_stream {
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
        args.insert("udp".to_string(), Value::Bool(self.wire_mode.is_bytes()));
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
        let wrap_bytes = |bytes: Vec<u8>| match self.wire_mode {
            WireMode::TcpFrame => CodecRequest::Frame(bytes),
            _ => CodecRequest::Datagram(bytes),
        };
        if let Some(hex) = value.get("hex").and_then(Value::as_str) {
            return unhex(hex)
                .map(|bytes| Some(wrap_bytes(bytes)))
                .ok_or_else(|| malformed("the codec's frame is not bytes"));
        }
        if let Some(text) = value.get("text").and_then(Value::as_str) {
            return Ok(Some(wrap_bytes(text.as_bytes().to_vec())));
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

    fn found(&self, item: &Value) -> Result<Found, CodecError> {
        let id = match item.get("id") {
            Some(Value::String(id)) => id.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => return Err(malformed("identify gave a device without an id")),
        };
        let ask = match item.get("ask") {
            Some(ask) => self.request(ask.clone())?,
            None => None,
        };
        let profile = match item.get("profile").and_then(Value::as_str) {
            Some(profile) => profile.to_string(),
            None if ask.is_some() => String::new(),
            None => return Err(malformed(format!("identify gave {id} no profile"))),
        };
        Ok(Found {
            id,
            profile,
            name: item.get("name").and_then(Value::as_str).map(str::to_string),
            data: item.get("data").cloned().unwrap_or(Value::Null),
            ask,
        })
    }

    fn identified(
        &self,
        reply: &[u8],
        asked: Option<&Found>,
        ctx: &CodecContext,
    ) -> Result<Vec<Found>, CodecError> {
        let mut args = Map::new();
        args.insert("reply".to_string(), reply_value(reply));
        if let Some(asked) = asked {
            args.insert(
                "asked".to_string(),
                json!({ "id": asked.id, "name": asked.name, "data": asked.data }),
            );
        }
        let value = self.call("identify", args, ctx)?;
        value
            .as_array()
            .ok_or_else(|| malformed("identify must give a list"))?
            .iter()
            .map(|item| self.found(item))
            .collect()
    }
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
            Ok(Some(CodecRequest::Datagram(bytes) | CodecRequest::Frame(bytes))) => Some(bytes),
            Ok(_) => None,
            Err(err) => {
                tracing::warn!(error = %err, "the codec's probe failed");
                None
            }
        }
    }

    fn identify(&self, reply: &[u8], ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        self.identified(reply, None, ctx)
    }

    fn identify_asked(
        &self,
        asked: &Found,
        reply: &[u8],
        ctx: &CodecContext,
    ) -> Result<Vec<Found>, CodecError> {
        self.identified(reply, Some(asked), ctx)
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
        if !self.exports.decode_state {
            return Ok(FactMap::new());
        }
        let mut args = Map::new();
        args.insert("dev".to_string(), Self::device(dev));
        args.insert("reply".to_string(), reply_value(reply));
        match self.call("decodeState", args, ctx)? {
            Value::Null => Ok(FactMap::new()),
            Value::Object(map) => Ok(map.into_iter().filter(|(_, v)| !v.is_null()).collect()),
            _ => Err(malformed("decodeState must give an object of facts")),
        }
    }

    fn decode_event(
        &self,
        dev: &Device,
        frame: &[u8],
        ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        if !self.exports.decode_event {
            return self.decode_state(dev, frame, ctx);
        }
        let mut args = Map::new();
        args.insert("dev".to_string(), Self::device(dev));
        args.insert("reply".to_string(), reply_value(frame));
        match self.call("decodeEvent", args, ctx)? {
            Value::Null => Ok(FactMap::new()),
            Value::Object(map) => Ok(map.into_iter().filter(|(_, v)| !v.is_null()).collect()),
            _ => Err(malformed("decodeEvent must give an object of facts")),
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
        let mut command =
            json!({ "trait": cmd.trait_name, "payload": cmd.payload, "current": cmd.current });
        // Legacy manifest codecs can still read the original heat/cool keys.
        if cmd.trait_name == "thermostat" {
            use wrath_adapter_sdk::schemas::traits::thermostat_fields::{RangeKeys, COOL, HEAT};
            let (heat, cool) = RangeKeys::reported(&command["current"])
                .unwrap_or_default()
                .keys();
            for (field, key) in [(HEAT, heat), (COOL, cool)] {
                if let Some(value) = cmd.payload.get(field.canonical) {
                    command["payload"][key] = value.clone();
                }
            }
        }
        args.insert("cmd".to_string(), command);
        let value = self.call("encodeCommand", args, ctx)?;
        self.request(value)?.ok_or(CodecError::Unsupported)
    }
}
