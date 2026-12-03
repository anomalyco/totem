//! Boundary audits for the LIFX adapter's pure functional core and imperative shell.
//!
//! `src/packet.rs` and `src/pure_codec.rs` are the security and reasoning boundary: they turn
//! untrusted datagrams into Totem paths, schemas, facts and outbound frames. They must therefore
//! be functions from values to values and nothing else. `src/adapter.rs` is the only place
//! effects happen, and it must not hold a second copy of the LIFX model or encode a frame itself.
//!
//! These tests are textual (so a future edit cannot quietly reintroduce an effect or a second
//! encoder) plus behavioural (replay, determinism and adversarial inputs).

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_lifx::packet::{
    decode_packet, encode_packet_vec, Hsbk, Label, LifxPayload, MacAddress, MessageType,
    PacketHeader, TargetField, HEADER_LEN,
};
use totem_adapter_lifx::pure_codec::{
    input_from_frame, reduce, CommandIntent, LifxEffect, LifxEndpoint, LifxInput, LifxReducer,
    LifxState, LightState, ZoneState,
};

/// The complete set of `use` roots permitted in `src/packet.rs` production code.
const PACKET_ALLOWED_USE_ROOTS: &[&str] = &["std::fmt", "thiserror"];

/// The complete set of `use` roots permitted in `src/pure_codec.rs` production code.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "crate::packet",
    "crate::schemas",
    "std::collections",
    "totem_adapter_sdk",
];

/// The only `totem_adapter_sdk` items `src/pure_codec.rs` may name in a `use` line.
const PURE_SDK_IMPORTS: &[&str] = &["BrightnessState", "ColorTempState", "SwitchState"];

/// Tokens forbidden on **every** line of the two pure modules, comments and doc comments
/// included, so a comment can never quietly advertise an effect the code is not allowed to have.
const PURE_FORBIDDEN: &[&str] = &[
    "tokio",
    "reqwest",
    "parking_lot",
    "tracing",
    "chrono",
    "Utc::now",
    "std::fs",
    "std::net",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "std::cell",
    "Mutex",
    "RwLock",
    "RefCell",
    "Cell<",
    "Cell::",
    "OnceLock",
    "OnceCell",
    "LazyLock",
    "Atomic",
    "static mut",
    "thread_local!",
    "async",
    "await",
    "unsafe",
    "HashMap",
    "HashSet",
    "RandomState",
    "rand::",
    "uuid::",
    "url::",
    "Instant",
    "SystemTime",
    "sleep",
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
    "include!",
    "#[path",
    "std::path",
    "std::os",
    "std::backtrace",
    "std::panic",
    "todo!",
    "unimplemented!",
    "unreachable!",
];

/// Tokens that would let the pure modules abort the process.
const PURE_PANIC_FORBIDDEN: &[&str] = &[
    "unwrap(",
    "expect(",
    "panic!",
    "unreachable!",
    "todo!",
    "unimplemented!",
    "assert!(",
    "assert_eq!(",
    "assert_ne!(",
    "unwrap_err(",
    "expect_err(",
];

/// Tokens that would mean `src/pure_codec.rs` reached past the pure core into the bus.
const PURE_BUS_FORBIDDEN: &[&str] = &[
    "totem_core",
    "SchemaName",
    "Schema::new",
    "AdapterApp",
    "AdapterRuntime",
    "RequestContext",
    "HandlerResponse",
    "ThingHandle",
    "mount_thing",
    "emit_typed",
];

/// Tokens that would mean `src/adapter.rs` encodes or interprets a LIFX frame itself instead of
/// delegating to the pure core.
const SHELL_FORBIDDEN: &[&str] = &[
    "LifxPayload",
    "Hsbk",
    "PacketHeader",
    "MessageType",
    "TargetField",
    "encode_packet",
    "to_le_bytes",
    "from_le_bytes",
    "0x0400",
];

/// Tokens that would mean `src/adapter.rs` keeps a second copy of the projection or builds a
/// path itself.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "json!", "BTreeMap", "BTreeSet", "serde_json", "slugify", "Schema::new",
];

/// The functions the pure core's production region must actually define.
const PURE_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn reduce",
    "fn apply",
    "fn discover",
    "fn service_reply",
    "fn label_reply",
    "fn state_reply",
    "fn zone_reply",
    "fn command_reply",
    "fn switch_request",
    "fn plan_color_command",
    "fn poll_tick",
    "fn forget",
    "fn build_datagram",
    "fn input_from_frame",
    "fn observed_from_payload",
];

/// The functions the codec's production region must actually define.
const PACKET_REQUIRED_FUNCTIONS: &[&str] = &["fn encode_packet", "fn decode_packet"];

/// The clippy lints `src/lib.rs` must deny on the `pure_codec` module declaration.
const PURE_DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

/// Personal absolute path prefixes that must never appear in this public repository.
///
/// Built from fragments so this audit file does not itself contain the literal it forbids.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

/// Every line of `source`, comments and blank lines included.
fn all_lines(source: &str) -> Vec<(usize, &str)> {
    source.lines().enumerate().map(|(i, l)| (i + 1, l)).collect()
}

/// The production region: everything before the first `#[cfg(test)]` line.
fn production_region(source: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    for (index, line) in source.lines().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        out.push((index + 1, line));
    }
    out
}

fn production_code_lines(source: &str) -> Vec<(usize, &str)> {
    production_region(source)
        .into_iter()
        .filter(|(_, line)| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("//")
        })
        .collect()
}

fn assert_absent(source_name: &str, lines: &[(usize, &str)], forbidden: &[&str]) {
    for (number, line) in lines {
        for needle in forbidden {
            assert!(
                !line.contains(needle),
                "{source_name}:{number} must not contain {needle:?}:\n    {}",
                line.trim()
            );
        }
    }
}

fn use_statements(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, raw) in production_region(source) {
        let trimmed = raw.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some((start_line, buf)) = current.as_mut() {
            buf.push(' ');
            buf.push_str(trimmed);
            if trimmed.contains(';') {
                out.push((*start_line, buf.clone()));
                current = None;
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("pub use ")
            .or_else(|| trimmed.strip_prefix("use "))
        {
            if rest.contains(';') {
                out.push((index, rest.to_string()));
            } else {
                current = Some((index, rest.to_string()));
            }
        }
    }
    out
}

fn root_allowed(path: &str, allowed: &[&str]) -> bool {
    let path = path.trim().trim_end_matches(';').trim();
    allowed.iter().any(|root| {
        path == *root
            || path.starts_with(&format!("{root}::"))
            || path.starts_with(&format!("{root} "))
            || path.starts_with(&format!("{root}{{"))
    })
}

fn walk_rust_sources(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|err| panic!("read_dir {}: {err}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            walk_rust_sources(&path, root, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let source = fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            out.push((rel, source));
        }
    }
}

fn rust_sources_in(relative_dir: &str) -> Vec<(String, String)> {
    let root = crate_root();
    let dir = root.join(relative_dir);
    let mut files = Vec::new();
    walk_rust_sources(&dir, &root, &mut files);
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

const MAC: MacAddress = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x01]);

fn endpoint() -> LifxEndpoint {
    LifxEndpoint::new("192.168.7.42", 56700)
}

fn mounted_state() -> LifxState {
    let mut reducer = LifxReducer::new("/lifx", 0x544F_544D, 250);
    reducer.reduce(LifxInput::ServiceReply {
        mac: MAC,
        endpoint: endpoint(),
        service: 1,
        port: 56700,
    });
    reducer.reduce(LifxInput::LabelReply {
        mac: MAC,
        label: Label::from_text("Kitchen Lamp"),
    });
    reducer.reduce(LifxInput::StateReply {
        mac: MAC,
        state: LightState::new(Hsbk::new(32_768, 65_535, 32_768, 3_500), 65_535),
    });
    reducer.state().clone()
}

#[test]
fn packet_module_imports_nothing_effectful() {
    let source = read("src/packet.rs");
    for (line, statement) in use_statements(&source) {
        assert!(
            root_allowed(&statement, PACKET_ALLOWED_USE_ROOTS),
            "src/packet.rs:{line} imports {statement:?}, which is outside the allowed roots"
        );
    }
}

#[test]
fn pure_codec_imports_nothing_effectful() {
    let source = read("src/pure_codec.rs");
    for (line, statement) in use_statements(&source) {
        assert!(
            root_allowed(&statement, PURE_ALLOWED_USE_ROOTS),
            "src/pure_codec.rs:{line} imports {statement:?}, which is outside the allowed roots"
        );
    }
}

#[test]
fn pure_codec_only_imports_payload_structs_from_the_sdk() {
    let source = read("src/pure_codec.rs");
    let sdk_lines: Vec<String> = use_statements(&source)
        .into_iter()
        .map(|(_, statement)| statement)
        .filter(|statement| statement.contains("totem_adapter_sdk"))
        .collect();
    assert_eq!(
        sdk_lines.len(),
        1,
        "exactly one SDK import line is expected, got {sdk_lines:?}"
    );
    for item in PURE_SDK_IMPORTS {
        assert!(
            sdk_lines[0].contains(item),
            "the SDK import must name {item}: {:?}",
            sdk_lines[0]
        );
    }
}

#[test]
fn pure_modules_contain_no_effects_anywhere() {
    for (name, source) in [
        ("src/packet.rs", read("src/packet.rs")),
        ("src/pure_codec.rs", read("src/pure_codec.rs")),
    ] {
        assert_absent(name, &all_lines(&source), PURE_FORBIDDEN);
    }
}

#[test]
fn pure_modules_cannot_abort_the_process() {
    for (name, source) in [
        ("src/packet.rs", read("src/packet.rs")),
        ("src/pure_codec.rs", read("src/pure_codec.rs")),
    ] {
        assert_absent(name, &production_code_lines(&source), PURE_PANIC_FORBIDDEN);
    }
}

#[test]
fn pure_codec_never_reaches_past_the_pure_core_into_the_bus() {
    let source = read("src/pure_codec.rs");
    assert_absent(
        "src/pure_codec.rs",
        &all_lines(&source),
        PURE_BUS_FORBIDDEN,
    );
}

#[test]
fn pure_modules_define_the_functions_the_audit_expects() {
    let pure = read("src/pure_codec.rs");
    for needle in PURE_REQUIRED_FUNCTIONS {
        assert!(
            pure.contains(needle),
            "src/pure_codec.rs must define `{needle}`"
        );
    }
    let packet = read("src/packet.rs");
    for needle in PACKET_REQUIRED_FUNCTIONS {
        assert!(
            packet.contains(needle),
            "src/packet.rs must define `{needle}`"
        );
    }
}

#[test]
fn lib_denies_the_panicking_and_indexing_lints_on_the_pure_core() {
    let source = read("src/lib.rs");
    for lint in PURE_DENIED_LINTS {
        assert!(
            source.contains(lint),
            "src/lib.rs must deny {lint} on the pure core"
        );
    }
    assert!(
        source.contains("#![forbid(unsafe_code)]"),
        "the crate must forbid unsafe code"
    );
}

#[test]
fn shell_does_not_encode_or_interpret_frames_itself() {
    let source = read("src/adapter.rs");
    assert_absent(
        "src/adapter.rs",
        &production_code_lines(&source),
        SHELL_FORBIDDEN,
    );
    assert_absent(
        "src/adapter.rs",
        &production_code_lines(&source),
        SHELL_STRUCTURALLY_FORBIDDEN,
    );
}

#[test]
fn shell_actually_drives_the_pure_reducer() {
    let source = read("src/adapter.rs");
    for needle in [
        "LifxReducer::new",
        "shell.reduce(",
        "LifxInput::CommandReply",
        "LifxInput::CommandFailed",
        "input_from_frame",
        "observed_from_payload",
        "decode_packet",
    ] {
        assert!(
            source.contains(needle),
            "src/adapter.rs must drive the pure core through `{needle}`"
        );
    }
}

#[test]
fn no_source_file_contains_a_personal_path_or_a_hard_coded_secret() {
    for (name, source) in rust_sources_in("src") {
        for prefix in PERSONAL_PATH_PREFIXES {
            assert!(
                !source.contains(prefix),
                "{name} must not contain a personal path prefix"
            );
        }
        for needle in ["password", "api_key", "Authorization", "Bearer "] {
            assert!(
                !source.contains(needle),
                "{name} must not contain {needle:?}: the LIFX LAN protocol has no credential"
            );
        }
    }
    for (name, source) in rust_sources_in("tests") {
        for prefix in PERSONAL_PATH_PREFIXES {
            assert!(
                !source.contains(prefix),
                "{name} must not contain a personal path prefix"
            );
        }
    }
}

#[test]
fn every_fuzzed_datagram_decodes_or_errors_without_panicking() {
    // Deterministic pseudo-random bytes: no randomness in the test, but no structure either.
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for length in 0..96usize {
        for _ in 0..24 {
            let bytes: Vec<u8> = (0..length).map(|_| (next() & 0xff) as u8).collect();
            let _ = decode_packet(&bytes);
        }
    }

    // Structured but hostile frames: a valid header with a lying size, type and payload.
    let good = encode_packet_vec(
        &PacketHeader::request(1, TargetField::Mac(MAC), 1, MessageType::State),
        &LifxPayload::State {
            hsbk: Hsbk::DEFAULT,
            power: 65_535,
            label: Some(Label::from_text("x")),
        },
    )
    .expect("encodes");

    for size in [0u16, 1, 35, 36, 37, 44, 45, 1_024, 65_535] {
        let mut frame = good.clone();
        frame[0..2].copy_from_slice(&size.to_le_bytes());
        let _ = decode_packet(&frame);
    }
    for message_type in [0u16, 2, 3, 25, 33, 102, 107, 117, 118, 501, 502, 503, 65_535] {
        let mut frame = good.clone();
        frame[32..34].copy_from_slice(&message_type.to_le_bytes());
        let _ = decode_packet(&frame);
    }
    for protocol in [0u16, 1, 1_023, 1_024, 1_025, 4_096, 65_535] {
        let mut frame = good.clone();
        frame[2..4].copy_from_slice(&protocol.to_le_bytes());
        let _ = decode_packet(&frame);
    }
    for truncate in 0..good.len() {
        let _ = decode_packet(&good[..truncate]);
    }
}

#[test]
fn hostile_labels_never_reach_a_path_verbatim() {
    let long = "x".repeat(4_096);
    for hostile in [
        "../../etc/passwd",
        "/absolute/path",
        "a/b/c",
        "..",
        ".",
        "nul\u{0}byte",
        "percent%2fencoded",
        "question?mark",
        "hash#tag",
        "space separated",
        "💡💡💡",
        long.as_str(),
    ] {
        let mut reducer = LifxReducer::new("/lifx", 1, 250);
        reducer.reduce(LifxInput::ServiceReply {
            mac: MAC,
            endpoint: endpoint(),
            service: 1,
            port: 56700,
        });
        reducer.reduce(LifxInput::LabelReply {
            mac: MAC,
            label: Label::from_text(hostile),
        });
        let path = reducer
            .state()
            .path_for(&MAC)
            .unwrap_or_else(|| panic!("a path must exist for {hostile:?}"));
        assert!(path.starts_with("/lifx/"), "prefix kept for {hostile:?}");
        let segment = path.trim_start_matches("/lifx/");
        assert!(
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'),
            "segment {segment:?} for label {hostile:?} must be a safe slug"
        );
        assert!(!path.contains(".."), "no traversal for {hostile:?}");
        assert!(!path.contains("//"), "no empty segment for {hostile:?}");
    }
}

#[test]
fn hostile_endpoints_never_become_destinations() {
    let state = LifxState::new("/lifx", 1, 250);
    for hostile in [
        "8.8.8.8",
        "1.1.1.1",
        "203.0.113.9",
        "192.168.7.42.7",
        "192.168.7",
        "192.168.7.256",
        "192.168.7.-1",
        "example.invalid",
        "",
        "169.254.1.1 ",
    ] {
        let endpoint = LifxEndpoint::new(hostile, 56700);
        assert!(
            !endpoint.is_local(),
            "{hostile:?} must not count as a local device address"
        );
        let (next, effects) = reduce(
            &state,
            LifxInput::ServiceReply {
                mac: MAC,
                endpoint: endpoint.clone(),
                service: 1,
                port: 56700,
            },
        );
        assert!(
            effects.is_empty(),
            "a service reply from {hostile:?} must produce no datagrams"
        );
        assert!(next.devices().is_empty(), "{hostile:?} must not be tracked");
    }
}

#[test]
fn frames_from_the_wire_reduce_to_the_same_state_as_direct_inputs() {
    let mut via_inputs = LifxReducer::new("/lifx", 0x544F_544D, 250);
    let mut via_frames = LifxReducer::new("/lifx", 0x544F_544D, 250);

    let frames = vec![
        (
            MessageType::StateService,
            LifxPayload::StateService {
                service: 1,
                port: 56700,
            },
        ),
        (
            MessageType::StateLabel,
            LifxPayload::StateLabel {
                label: Label::from_text("Kitchen Lamp"),
            },
        ),
        (
            MessageType::StateVersion,
            LifxPayload::StateVersion {
                vendor: 1,
                product: 55,
                version: 3,
            },
        ),
        (
            MessageType::State,
            LifxPayload::State {
                hsbk: Hsbk::new(32_768, 65_535, 32_768, 3_500),
                power: 65_535,
                label: None,
            },
        ),
        (
            MessageType::StateZone,
            LifxPayload::StateZone {
                count: 4,
                index: 2,
                hsbk: Hsbk::new(1, 2, 3, 4),
            },
        ),
    ];

    for (message_type, payload) in frames {
        let datagram = encode_packet_vec(
            &PacketHeader::new(0, TargetField::Mac(MAC), 9, message_type, 0),
            &payload,
        )
        .expect("encodes");
        let decoded = decode_packet(&datagram).expect("decodes");
        let input = input_from_frame(MAC, &endpoint(), decoded.payload)
            .expect("every modelled frame maps to an input");
        via_frames.reduce(input);
    }

    via_inputs.reduce(LifxInput::ServiceReply {
        mac: MAC,
        endpoint: endpoint(),
        service: 1,
        port: 56700,
    });
    via_inputs.reduce(LifxInput::LabelReply {
        mac: MAC,
        label: Label::from_text("Kitchen Lamp"),
    });
    via_inputs.reduce(LifxInput::VersionReply {
        mac: MAC,
        vendor: 1,
        product: 55,
        version: 3,
    });
    via_inputs.reduce(LifxInput::StateReply {
        mac: MAC,
        state: LightState::new(Hsbk::new(32_768, 65_535, 32_768, 3_500), 65_535),
    });
    via_inputs.reduce(LifxInput::ZoneReply {
        mac: MAC,
        zone: ZoneState {
            count: 4,
            index: 2,
            hsbk: Hsbk::new(1, 2, 3, 4),
        },
    });

    assert_eq!(via_frames.state(), via_inputs.state());
}

#[test]
fn replaying_a_recorded_session_is_deterministic() {
    let inputs = vec![
        LifxInput::Discover {
            endpoints: vec![LifxEndpoint::new("255.255.255.255", 56700)],
        },
        LifxInput::ServiceReply {
            mac: MAC,
            endpoint: endpoint(),
            service: 1,
            port: 56700,
        },
        LifxInput::LabelReply {
            mac: MAC,
            label: Label::from_text("Kitchen Lamp"),
        },
        LifxInput::StateReply {
            mac: MAC,
            state: LightState::new(Hsbk::new(1, 2, 3, 4), 65_535),
        },
        LifxInput::SwitchRequest {
            path: "/lifx/kitchen-lamp".to_string(),
            on: false,
        },
        LifxInput::CommandReply {
            path: "/lifx/kitchen-lamp".to_string(),
            intent: CommandIntent::Switch { on: false },
            observed: totem_adapter_lifx::pure_codec::ObservedState::Power(0),
        },
        LifxInput::PollTick,
    ];

    let mut first = LifxReducer::new("/lifx", 0x544F_544D, 250);
    let mut second = LifxReducer::new("/lifx", 0x544F_544D, 250);
    for input in inputs {
        let left = first.reduce(input.clone());
        let right = second.reduce(input);
        assert_eq!(left, right);
    }
    assert_eq!(first.state(), second.state());
}

#[test]
fn every_emitted_datagram_decodes_back_to_the_command_it_encodes() {
    let mut reducer = LifxReducer::new("/lifx", 0x544F_544D, 250);
    reducer.reduce(LifxInput::ServiceReply {
        mac: MAC,
        endpoint: endpoint(),
        service: 1,
        port: 56700,
    });
    reducer.reduce(LifxInput::LabelReply {
        mac: MAC,
        label: Label::from_text("Kitchen Lamp"),
    });
    reducer.reduce(LifxInput::StateReply {
        mac: MAC,
        state: LightState::new(Hsbk::new(32_768, 65_535, 32_768, 3_500), 65_535),
    });

    let effects = reducer.reduce(LifxInput::ColorRequest {
        path: "/lifx/kitchen-lamp".to_string(),
        hue: 210.0,
        saturation: 0.5,
    });
    let bytes = effects
        .iter()
        .find_map(|effect| match effect {
            LifxEffect::SendDatagram { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a datagram");
    assert!(bytes.len() > HEADER_LEN);

    let decoded = decode_packet(&bytes).expect("the reducer only emits decodable frames");
    assert_eq!(decoded.header.message_type, MessageType::SetColor);
    assert_eq!(decoded.header.target.mac(), Some(MAC));
    match decoded.payload {
        LifxPayload::SetColor { hsbk, .. } => {
            assert_eq!(hsbk.brightness, 32_768, "brightness is preserved");
            assert!((hsbk.hue as f64 - 38_229.0).abs() <= 1.0);
        }
        other => panic!("expected SetColor, got {other:?}"),
    }
}

#[test]
fn mounted_state_helper_is_what_the_shell_would_hold() {
    let state = mounted_state();
    assert_eq!(state.path_for(&MAC), Some("/lifx/kitchen-lamp"));
    let device = state.device(&MAC).expect("device tracked");
    assert!(device.mounted);
    assert_eq!(device.endpoint, Some(endpoint()));
}
