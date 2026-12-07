//! A `codec.js` is plain JavaScript with nothing to reach: no network, files, environment,
//! modules or system randomness, and a budget it cannot outrun. Mistakes are one sentence.

use serde_json::{json, Value};
use totem_plugin_host::codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device,
};
use totem_plugin_host::manifest::{Derived, PluginManifest};
use totem_plugin_host::PsychoScriptCodec;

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
function decodeState(dev, reply) { return { switch: { on: reply.bytes[0] === 0xff } }; }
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
