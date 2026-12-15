//! A `codec.js` is plain JavaScript with nothing to reach: no network, files, environment,
//! modules or system randomness, and a budget it cannot outrun. Mistakes are one sentence.

use serde_json::{json, Value};
use wrath_plugin_host::codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device,
};
use wrath_plugin_host::manifest::{Derived, PluginManifest};
use wrath_plugin_host::PsychoScriptCodec;

const NUKI: &str = include_str!("../../../examples/plugins/nuki/plugin.toml");
const KASA: &str = include_str!("../../../examples/plugins/kasa/plugin.toml");

fn derived(text: &str) -> Derived {
    PluginManifest::parse(text).unwrap().derive().unwrap()
}

const CTX: CodecContext = CodecContext {
    now_ms: 1_700_000_000_000,
    random_seed: 9,
};

fn device() -> Device {
    Device {
        id: "d".into(),
        slug: "d".into(),
        profile: "lock".into(),
        host: Some("192.168.1.9".into()),
        name: "D".into(),
        data: Value::Null,
    }
}

/// A codec for the Nuki manifest whose decodeState body is `body`.
fn codec(body: &str) -> PsychoScriptCodec {
    let source = format!(
        "function identify(reply) {{ return []; }}\nfunction poll(dev) {{ return \"/list\"; }}\nfunction encodeCommand(dev, cmd) {{ return null; }}\nfunction decodeState(dev, reply) {{\n{body}\n}}\n"
    );
    PsychoScriptCodec::compile(&source, &derived(NUKI)).unwrap()
}

fn decode(codec: &PsychoScriptCodec, reply: &[u8]) -> Result<Value, CodecError> {
    codec
        .decode_state(&device(), reply, &CTX)
        .map(|facts| json!(facts))
}

#[test]
fn a_codec_reaches_nothing_but_its_inputs() {
    let probe = codec(
        "return { lock: { locked: true, state: [typeof fetch, typeof require, typeof crypto, typeof process, typeof setTimeout, typeof XMLHttpRequest, typeof WebSocket, typeof Deno, typeof Bun, typeof globalThis, typeof eval].join(\",\") } };",
    );
    let facts = decode(&probe, b"{}").unwrap();
    assert_eq!(
        facts["lock"]["state"],
        json!(["undefined"; 11].join(",")),
        "no network, modules, randomness, timers, process or eval"
    );
    // Breaking out of the codec's function does not reach them either.
    let escape = "function identify(r) { return []; } function poll(d) { return \"/x\"; } function decodeState() { return null; }\nreturn {}; })(); const leak = crypto.getRandomValues(new Uint8Array(4)); (function () {";
    let escaped = PsychoScriptCodec::compile(escape, &derived(NUKI));
    assert!(escaped.is_err(), "an escape reaches no crypto");
}

#[test]
fn time_and_chance_are_the_hosts() {
    let probe =
        codec("return { lock: { locked: true, state: Date.now() + \":\" + Math.random() } };");
    let a = decode(&probe, b"{}").unwrap();
    let b = decode(&probe, b"{}").unwrap();
    assert_eq!(a, b);
    assert!(a["lock"]["state"]
        .as_str()
        .unwrap()
        .starts_with("1700000000000:"));
    let other = probe
        .decode_state(
            &device(),
            b"{}",
            &CodecContext {
                now_ms: 5,
                random_seed: 10,
            },
        )
        .unwrap();
    assert_ne!(json!(other), a);
}

#[test]
fn a_codec_that_runs_away_is_stopped_with_a_sentence() {
    let spin = codec("while (true) {}");
    assert_eq!(
        decode(&spin, b"{}"),
        Err(CodecError::Malformed(
            "the codec took longer than 100 ms".into()
        ))
    );
    let hog = codec("const a = []; while (true) a.push(\"x\".repeat(1024));");
    let err = decode(&hog, b"{}").unwrap_err().to_string();
    assert!(
        err == "the codec used more than 4 MiB" || err == "the codec took longer than 100 ms",
        "{err}"
    );
    let big = codec("return { lock: { locked: true, state: \"x\".repeat(200 * 1024) } };");
    assert_eq!(
        decode(&big, b"{}"),
        Err(CodecError::Malformed(
            "the codec's answer is larger than 128 KiB".into()
        ))
    );
    let deep = codec("let v = {}; for (let i = 0; i < 64; i++) v = { v }; return { lock: v };");
    assert!(
        decode(&deep, b"{}").is_err(),
        "a value nested deeper than 32 does not cross"
    );
}

#[test]
fn typed_arrays_count_against_the_heap() {
    let held = codec(
        "const a = []; for (let i = 0; i < 64; i++) a.push(new Uint8Array(1 << 20)); return { lock: { locked: a.length > 0 } };",
    );
    let filled = codec(
        "const a = []; while (true) { const u = new Uint8Array(8 << 20); u.fill(1); a.push(u); }",
    );
    let sliced = codec(
        "const u = new Uint8Array(2 << 20); const a = u.slice(); const b = u.slice(); return { lock: { locked: a.length + b.length > 0 } };",
    );
    let float64 = codec(
        "const a = []; for (let i = 0; i < 8; i++) a.push(new Float64Array(1 << 17)); return { lock: { locked: a.length > 0 } };",
    );
    let buffer = codec(
        "const a = []; for (let i = 0; i < 8; i++) a.push(Buffer.alloc(1 << 20)); return { lock: { locked: a.length > 0 } };",
    );
    let encoded = codec(
        "const te = new TextEncoder(); const s = \"x\".repeat(1 << 20); const a = []; for (let i = 0; i < 8; i++) a.push(te.encode(s)); return { lock: { locked: a.length > 0 } };",
    );
    for hog in [held, filled, sliced, float64, buffer, encoded] {
        assert_eq!(
            decode(&hog, b"{}"),
            Err(CodecError::Malformed(
                "the codec used more than 4 MiB".into()
            ))
        );
    }
}

/// A codec that reads local time every way `Date` offers, including via `.constructor` and `Date()`.
const LOCAL_TIME: &str = "const d = new Date(1700000000000); const RawD = new Date().constructor; return { lock: { locked: true, state: [new Date().getTimezoneOffset(), d.getHours(), d.getDate(), new Date(2024, 0, 1).getTime(), new RawD(2024, 0, 1).getTime(), Date.parse(\"2024-01-01T00:00\"), Date(), d.toString(), d.toTimeString(), d.toLocaleString()].join(\" | \") } };";

/// What [`LOCAL_TIME`] reads at [`CTX`]'s time, on any host.
const LOCAL_TIME_IN_UTC: &str = "0 | 22 | 14 | 1704067200000 | 1704067200000 | 1704067200000 | 2023-11-14T22:13:20.000Z | 2023-11-14T22:13:20.000Z | 22:13:20 GMT+0000 (Coordinated Universal Time) | 2023-11-14T22:13:20.000Z";

/// Set in the child processes of [`local_time_is_utc_whatever_the_host_s_zone`].
const ZONE_CHILD: &str = "WRATH_CODEC_ZONE_CHILD";

#[test]
fn local_time_is_utc_whatever_the_host_s_zone() {
    let facts = decode(&codec(LOCAL_TIME), b"{}").unwrap();
    assert_eq!(facts["lock"]["state"], json!(LOCAL_TIME_IN_UTC));
    if std::env::var_os(ZONE_CHILD).is_some() {
        // The zone really is in effect here: a runtime that does not pin it reads it.
        let host = psychoscript::Runtime::make()
            .execute("return new Date(1700000000000).getTimezoneOffset()")
            .result
            .unwrap()
            .to_json();
        assert_ne!(host, json!(0), "this child runs in a zone other than UTC");
        return;
    }
    // The host's zone is read once per process, so each zone runs this test in its own process.
    for zone in ["Asia/Tokyo", "America/Los_Angeles"] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local_time_is_utc_whatever_the_host_s_zone",
                "--test-threads=1",
            ])
            .env("TZ", zone)
            .env(ZONE_CHILD, "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "under TZ={zone}:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "the child under TZ={zone} ran the test"
        );
    }
}

#[test]
fn errors_refusals_and_bad_replies_say_what_happened() {
    let strict = codec("return { lock: { locked: reply.json().locked } };");
    assert!(matches!(
        decode(&strict, b"not json"),
        Err(CodecError::Malformed(_))
    ));
    assert_eq!(
        decode(&strict, b"{\"locked\":true}").unwrap(),
        json!({ "lock": { "locked": true } })
    );
    let refusing = codec("refuse(\"the bridge is busy\");");
    assert_eq!(
        decode(&refusing, b"{}"),
        Err(CodecError::Refused("the bridge is busy".into()))
    );
    let nothing = codec("return null;");
    assert_eq!(
        decode(&nothing, b"{}").unwrap(),
        json!({}),
        "null is not a state reply"
    );
    let unsupported = codec("return null;");
    let cmd = Command {
        current: None,
        trait_name: "lock".into(),
        payload: json!({ "locked": true }),
    };
    assert_eq!(
        unsupported.encode_command(&device(), &cmd, &CTX),
        Err(CodecError::Unsupported)
    );
}

#[test]
fn binary_replies_arrive_as_bytes_and_bytes_go_out_as_they_are() {
    let source = r#"
function probe() { return new Uint8Array([0xd0, 0xf2, 0x81]); }
function poll(dev) { return new Uint8Array([1, 2, 255]); }
function identify(reply) { return [{ id: Array.from(reply.bytes).join("-"), profile: "plug" }]; }
function decodeState(dev, reply) { return { switch: { on: reply.bytes[0] === 0xff && ArrayBuffer.isView(reply.bytes) && ArrayBuffer.isView(new Uint8Array(1)) } }; }
function encodeCommand(dev, cmd) { return new Uint8Array([cmd.payload.on ? 1 : 0]); }
"#;
    let codec = PsychoScriptCodec::compile(source, &derived(KASA)).unwrap();
    assert_eq!(codec.probe(&CTX), Some(vec![0xd0, 0xf2, 0x81]));
    let found = codec.identify(&[0xd0, 0xf2, 0x81, 0x00], &CTX).unwrap();
    assert_eq!(
        found[0].id, "208-242-129-0",
        "not UTF-8, so it crosses as bytes, exactly"
    );
    let found = codec.identify(b"ok", &CTX).unwrap();
    assert_eq!(
        found[0].id, "111-107",
        "UTF-8 crosses as text, and its bytes are the same"
    );
    assert_eq!(
        codec.poll_request(&device(), &CTX),
        Some(CodecRequest::Datagram(vec![1, 2, 255]))
    );
    let facts = codec.decode_state(&device(), &[0xff], &CTX).unwrap();
    assert_eq!(json!(facts), json!({ "switch": { "on": true } }));
}

#[test]
fn a_codec_that_cannot_serve_its_manifest_is_refused_in_one_sentence() {
    let nuki = derived(NUKI);
    let cases = [
        ("function identify(r) {", "codec.js does not compile at its end"),
        ("function identify(r) { return [ }", "codec.js does not compile at line 1"),
        ("// one\nfunction identify(r) {\n  return [;\n}", "codec.js does not compile at line 3"),
        ("function poll(d) { return \"/list\"; }\nfunction decodeState(d, r) { return null; }\nfunction encodeCommand(d, c) { return null; }", "codec.js needs function identify(reply)"),
        ("function identify(r) { return []; }\nfunction poll(d) { return \"/list\"; }\nfunction encodeCommand(d, c) { return null; }", "codec.js needs function decodeState(dev, reply)"),
        ("function identify(r) { return []; }\nfunction poll(d) { return \"/list\"; }\nfunction decodeState(d, r) { return null; }", "codec.js needs function encodeCommand(dev, cmd)"),
        ("function identify(r) { return []; }\nfunction decodeState(d, r) { return null; }\nfunction encodeCommand(d, c) { return null; }", "codec.js needs function poll(dev)"),
        ("throw new Error(\"broken on purpose\");", "codec.js fails as it loads: broken on purpose"),
    ];
    for (source, sentence) in cases {
        let err = PsychoScriptCodec::compile(source, &nuki)
            .unwrap_err()
            .to_string();
        assert!(err.starts_with(sentence), "{source:?} gave {err:?}");
    }
    let kasa = derived(KASA);
    let err = PsychoScriptCodec::compile(
        "function identify(r) { return []; }\nfunction decodeState(d, r) { return null; }\nfunction encodeCommand(d, c) { return null; }",
        &kasa,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "give [discovery] probe in plugin.toml, or function probe() in codec.js"
    );
}

#[test]
fn heap_limit_cannot_be_bypassed_via_constructor_structured_clone_toctou_or_breakout() {
    let cases = [
        // .constructor escape on TypedArray
        "const Raw = new Uint8Array(0).constructor; const a = []; for (let i = 0; i < 8; i++) a.push(new Raw(8 << 20)); return { lock: { locked: a.length > 0 } };",
        // .constructor escape on ArrayBuffer
        "const RawAB = new ArrayBuffer(0).constructor; const b = new RawAB(64 << 20); return { lock: { locked: b.byteLength > 0 } };",
        // .buffer.constructor escape
        "const RawAB = new Uint8Array(1).buffer.constructor; const b = new RawAB(32 << 20); return { lock: { locked: b.byteLength > 0 } };",
        // .constructor escape on Buffer
        "const RawBuf = Buffer.alloc(1).constructor; const b = RawBuf.alloc(8 << 20); return { lock: { locked: b.byteLength > 0 } };",
        // structuredClone bypass on TypedArray
        "const u = new Uint8Array(2 << 20); const a = structuredClone(u); const b = structuredClone(u); return { lock: { locked: a.length + b.length > 0 } };",
        // structuredClone bypass on ArrayBuffer
        "const ab = new ArrayBuffer(2 << 20); const a = structuredClone(ab); const b = structuredClone(ab); return { lock: { locked: a.byteLength + b.byteLength > 0 } };",
        // structuredClone bypass on DataView
        "const dv = new DataView(new ArrayBuffer(2 << 20)); const a = structuredClone(dv); const b = structuredClone(dv); return { lock: { locked: a.byteLength + b.byteLength > 0 } };",
        // TypedArray prototype allocating methods
        "const u = new Uint8Array(2 << 20); const a = u.toReversed(); const b = u.toSorted(); return { lock: { locked: a.length + b.length > 0 } };",
        "const u = new Uint8Array(2 << 20); const a = u.with(0, 1); const b = u.map((x) => x); return { lock: { locked: a.length + b.length > 0 } };",
        "const big = new Uint8Array((4 << 20) - 16); const small = new Uint8Array(16); const a = small.filter(() => true); return { lock: { locked: big.length + a.length > 0 } };",
        // Spoofed byteLength / length own properties on TypedArray
        "const u = new Uint8Array(2 << 20); Object.defineProperty(u, \"byteLength\", { value: 0 }); Object.defineProperty(u, \"length\", { value: 0 }); const a = u.slice(); const b = u.slice(); return { lock: { locked: a.length + b.length > 0 } };",
    ];
    for body in cases {
        let c = codec(body);
        assert_eq!(
            decode(&c, b"{}"),
            Err(CodecError::Malformed(
                "the codec used more than 4 MiB".into()
            )),
            "bypass must be rejected: {body}"
        );
    }

    // TOCTOU: valueOf() is evaluated once, so the coerced value is both charged and allocated.
    let toctou = codec(
        "let c = 0; const ab = new ArrayBuffer({ valueOf() { return c++ === 0 ? 1 : (64 << 20); } }); let d = 0; const buf = Buffer.alloc({ valueOf() { return d++ === 0 ? 2 : (64 << 20); } }); return { lock: { locked: ab.byteLength === 1 && buf.byteLength === 2 && c === 1 && d === 1 } };",
    );
    assert_eq!(
        decode(&toctou, b"{}").unwrap(),
        json!({ "lock": { "locked": true } })
    );

    // IIFE breakout attempts fail at compile time.
    let breakouts = [
        "function identify() { return []; } function poll() { return \"/x\"; } function decodeState() { return null; } function encodeCommand() { return null; }\nreturn {}; })(() => {}, __s); const Raw = Uint8Array; (function () {",
        "function identify() { return []; } function poll() { return \"/x\"; } function decodeState() { return null; } function encodeCommand() { return null; }\nreturn {}; })(() => {}); const RawD = Date; (function () {",
    ];
    for src in breakouts {
        assert!(
            PsychoScriptCodec::compile(src, &derived(NUKI)).is_err(),
            "IIFE breakout must not compile: {src}"
        );
    }
}

#[test]
fn wrappers_preserve_instanceof_and_date_without_new() {
    let check = codec(concat!(
        "const u = new Uint8Array(1);",
        "const ab = new ArrayBuffer(1);",
        "const d = new Date(1700000000000);",
        "const dNoParens = new Date;",
        "const b = Buffer.from(\"hi\");",
        "const C = Uint8Array;",
        "const dv = new DataView(new ArrayBuffer(4));",
        "const dateStr = Date();",
        "const ok = [",
        "  u instanceof Uint8Array,",
        "  reply.bytes instanceof Uint8Array,",
        "  reply.bytes instanceof C,",
        "  ab instanceof ArrayBuffer,",
        "  d instanceof Date,",
        "  dNoParens instanceof Date,",
        "  b instanceof Buffer,",
        "  b instanceof Uint8Array,",
        "  dv instanceof DataView,",
        "  u.constructor === Uint8Array,",
        "  ab.constructor === ArrayBuffer,",
        "  u.buffer.constructor === ArrayBuffer,",
        "  d.constructor === Date,",
        "  b.constructor === Buffer,",
        "  dateStr === \"2023-11-14T22:13:20.000Z\",",
        "].every(Boolean);",
        "return { lock: { locked: ok, state: dateStr } };",
    ));
    let facts = decode(&check, b"{}").unwrap();
    assert_eq!(
        facts,
        json!({ "lock": { "locked": true, "state": "2023-11-14T22:13:20.000Z" } })
    );
}

const SCRIPT: &str = r#"
export const spec = {
    id: "sample", name: "Sample", category: "security", summary: "A test lock",
    capabilities: { lanHttp: { port: 80 } },
    profiles: { entry: ["lock"] },
};
throw new Error("must not run during inspection");
export async function run(ctx) {}
"#;

#[test]
fn script_spec_is_isolated_and_uses_the_manifest_checks() {
    use wrath_plugin_host::ScriptPackage;
    let script = ScriptPackage::compile(SCRIPT, None).unwrap();
    assert_eq!(script.derived().id, "sample");
    for replacement in [
        "udp:{port: 5000}, egressHosts:['api.example.org']",
        "lanHttp:{port:0}",
        "lanHttp:{cidrs:['127.0.0.0/8']}",
        "lanHttp:{cidrs:['8.8.8.0/24']}",
        "lanHttp:{auth:{scheme:'digest',user:'admin',secret:'unknown'}}",
        "tcp:{port:22}",
        "egressHosts:['bad.example/path']",
        "egressHosts:['*.example.org']",
        "lanHttp:{port:80}, cloudHttp:{baseUrl:'https://example.org'}",
    ] {
        let source = SCRIPT.replace("lanHttp: { port: 80 }", replacement);
        assert!(
            ScriptPackage::compile(&source, None).is_err(),
            "{replacement}"
        );
    }
    for value in [
        "['invented']",
        "['name']",
        "[{name:'lock',safety:'standard'}]",
    ] {
        assert!(ScriptPackage::compile(&SCRIPT.replace("[\"lock\"]", value), None).is_err());
    }
    let clock = SCRIPT.replace("\"Sample\"", "String(Date.now())");
    assert_eq!(
        ScriptPackage::compile(&clock, None).unwrap().derived().name,
        "0"
    );
    for expr in [
        "ctx.bus.mount({})",
        "fetch('http://127.0.0.1')",
        "wrath.backoff(1)",
    ] {
        assert!(ScriptPackage::compile(&SCRIPT.replace("\"Sample\"", expr), None).is_err());
    }
}

#[test]
fn script_spec_loop_is_bounded() {
    let source = SCRIPT.replace("\"Sample\"", "(() => { while (true) {} })()");
    let start = std::time::Instant::now();
    let error = wrath_plugin_host::ScriptPackage::compile(&source, None).unwrap_err();
    assert!(
        error.0.contains("TimeoutExceeded") || error.0.contains("SliceExceeded"),
        "{error}"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn script_spin_after_an_await_fails_the_adapter() {
    use std::sync::Arc;
    use wrath_adapter_sdk::TestHarness;
    use wrath_adapter_vault::{EgressBroker, VaultStore};
    use wrath_plugin_host::{MemoryKv, ScriptAdapter, ScriptPackage};
    let source = SCRIPT
        .replace("throw new Error(\"must not run during inspection\");", "")
        .replace(
            "run(ctx) {}",
            "run(ctx) { await ctx.clock.sleep(1); for (;;) {} }",
        );
    let script = ScriptPackage::compile(&source, None).unwrap();
    let harness = TestHarness::new();
    let adapter = ScriptAdapter::new(
        script,
        Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory()))),
        Arc::new(MemoryKv::new()),
        json!({}),
    );
    let handle = harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if let Some(wrath_core::AdapterStatus::Failed { message }) =
                harness.supervisor().status(&handle.principal)
            {
                assert!(message.contains("SliceExceeded"), "{message}");
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn script_package_loads_the_file_and_rejects_an_oversized_spec_heap() {
    use wrath_plugin_host::{load_integration, LoadedIntegration, ScriptPackage};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("script-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.js"), SCRIPT).unwrap();
    let loaded = load_integration(&dir, None).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert!(matches!(loaded, LoadedIntegration::Script(_)));
    let source = SCRIPT.replace(
        "\"Sample\"",
        "String(new Uint8Array(2 * 1024 * 1024).length)",
    );
    let error = ScriptPackage::compile(&source, None).unwrap_err();
    assert!(error.0.contains("MemoryLimitExceeded"), "{error}");
}

#[test]
fn script_cloud_hosts_and_oauth_handles_are_exact() {
    use wrath_adapter_vault::manifest_allows_host;
    use wrath_plugin_host::ScriptPackage;
    let source = SCRIPT
        .replace(
            "lanHttp: { port: 80 }",
            r#"
        egressHosts:["one.example.org","two.example.org"],
        cloudHttp:{baseUrl:"https://one.example.org",auth:{
            scheme:"oauth2",tokenUrl:"https://auth.example.org/token",
            secret:"secret://refresh",clientId:"sample"
        }}
    "#,
        )
        .replace(
            "profiles:",
            r#"fields:[{key:"refresh",kind:"secret",label:"Refresh"}],profiles:"#,
        );
    let package = ScriptPackage::compile(&source, None).unwrap();
    let caps = &package.derived().capabilities;
    assert!(manifest_allows_host(caps, "one.example.org"));
    assert!(manifest_allows_host(caps, "two.example.org"));
    assert!(!manifest_allows_host(caps, "other.example.org"));
    assert!(!manifest_allows_host(caps, "auth.example.org"));
    assert_eq!(
        package.derived().http.auth.as_ref().unwrap().secret(),
        "__oauth_access"
    );
    assert!(ScriptPackage::compile(
        &source.replace("https://one.example.org", "https://other.example.org"),
        None
    )
    .is_err());
}
