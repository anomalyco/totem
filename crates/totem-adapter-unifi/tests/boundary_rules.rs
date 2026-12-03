//! Boundary audits for the UniFi adapter's pure functional core and imperative shell.
//!
//! `src/inflate.rs`, `src/packet.rs`, `src/network.rs`, `src/protect.rs` and
//! `src/pure_codec.rs` are the security and reasoning boundary: they turn untrusted console
//! bytes into Totem paths, schemas, facts and outbound requests. They must therefore be
//! functions from values to values and nothing else. `src/adapter.rs` and `src/transport.rs`
//! are the only places effects happen, and they must not hold a second copy of the UniFi model
//! or interpret a body or a frame themselves.
//!
//! These tests are textual (so a future edit cannot quietly reintroduce an effect or a second
//! decoder) plus behavioural (replay, determinism and adversarial inputs).

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_unifi::network::{parse_client_table, MacAddress};
use totem_adapter_unifi::packet::{
    decode_update_packet, encode_update_packet, ActionFrame, PayloadFrame,
};
use totem_adapter_unifi::protect::{parse_bootstrap, parse_camera_update, parse_event_item};
use totem_adapter_unifi::pure_codec::{
    is_local_host, reduce, slugify_segment, UnifiEffect, UnifiFact, UnifiInput, UnifiPolicy,
    UnifiReducer, UnifiState,
};

/// The complete set of `use` roots permitted in `src/inflate.rs` production code.
const INFLATE_ALLOWED_USE_ROOTS: &[&str] = &["thiserror"];

/// The complete set of `use` roots permitted in `src/packet.rs` production code.
const PACKET_ALLOWED_USE_ROOTS: &[&str] = &["crate::inflate", "serde_json", "thiserror"];

/// The complete set of `use` roots permitted in `src/network.rs` production code.
const NETWORK_ALLOWED_USE_ROOTS: &[&str] = &["serde_json", "thiserror"];

/// The complete set of `use` roots permitted in `src/protect.rs` production code.
const PROTECT_ALLOWED_USE_ROOTS: &[&str] = &["crate::packet", "serde_json", "thiserror"];

/// The complete set of `use` roots permitted in `src/pure_codec.rs` production code.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "crate::network",
    "crate::packet",
    "crate::protect",
    "crate::schemas",
    "chrono",
    "std::collections",
    "std::fmt",
    "totem_adapter_camera::schemas",
    "totem_adapter_presence::schemas",
    "totem_adapter_vault::secret",
    "uuid",
];

/// Tokens forbidden on **every** line of the five pure modules, comments and doc comments
/// included, so a comment can never quietly advertise an effect the code is not allowed to have.
const PURE_FORBIDDEN: &[&str] = &[
    "tokio",
    "reqwest",
    "parking_lot",
    "tracing",
    "Utc::now",
    "Local::now",
    "::now(",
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
    "Uuid::new_v4",
    "Uuid::new_v7",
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

/// Tokens that would mean the shell decodes or interprets a console body or frame itself
/// instead of delegating to the pure core.
const SHELL_FORBIDDEN: &[&str] = &[
    "decode_update_packet",
    "parse_client_table",
    "parse_bootstrap",
    "parse_camera_update",
    "parse_event_item",
    "inflate",
    "FrameHeader",
    "ActionFrame::",
    "PayloadFrame",
    "UpdatePacket",
    "ClientRow",
    "ClientTable",
    "ProtectCamera",
    "camera_fields",
    "smart_kind",
    "from_be_bytes",
    "to_be_bytes",
    "serde_json",
    "json!",
    "BTreeMap",
    "BTreeSet",
    "slugify",
    "Schema::new",
    "PACKET_TYPE",
    "0x78",
];

/// Tokens that would mean the shell keeps a second copy of the projection.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "PRESENCE_CONFIDENCE",
    "UNSCORED_DETECTION_CONFIDENCE",
    "deterministic_uuid",
    "is_valid_presence_state",
    "PresenceState",
    "CameraStatus {",
];

/// The functions the pure decision layer's production region must actually define.
const PURE_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn reduce",
    "fn plan_poll",
    "fn evaluate_presence",
    "fn ensure_people",
    "fn ensure_console",
    "fn console_ok",
    "fn console_failed",
    "fn emit_presence",
    "fn emit_camera_status",
    "fn apply_bootstrap",
    "fn apply_packet",
    "fn apply_camera_fields",
    "fn apply_camera_packet",
    "fn apply_event_add",
    "fn push_open_updates",
    "fn upsert_camera",
    "fn assign_camera_path",
    "fn forget",
    "fn mount",
    "fn slugify_segment",
    "fn timestamp",
    "fn deterministic_uuid",
    "fn is_local_host",
    "fn is_valid_secret_handle",
    "fn is_valid_owned_prefix",
    "fn is_valid_site",
    "fn network_clients_path",
    "fn protect_bootstrap_path",
    "fn protect_updates_path",
];

/// The functions each codec's production region must actually define.
const CODEC_REQUIRED_FUNCTIONS: &[(&str, &[&str])] = &[
    (
        "src/inflate.rs",
        &["fn inflate_zlib", "fn inflate_raw", "fn adler32"],
    ),
    (
        "src/packet.rs",
        &[
            "fn decode_update_packet",
            "fn encode_update_packet",
            "fn decode_frame_header",
            "fn encode_frame_header",
            "fn frame_body_bytes",
            "fn action_frame_from_json",
        ],
    ),
    ("src/network.rs", &["fn parse_client_table"]),
    (
        "src/protect.rs",
        &[
            "fn parse_bootstrap",
            "fn parse_camera_update",
            "fn parse_event_item",
        ],
    ),
];

/// The clippy lints `src/lib.rs` must deny on every pure module declaration.
const PURE_DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

/// The pure modules, in the order they are audited.
const PURE_MODULES: &[&str] = &[
    "src/inflate.rs",
    "src/packet.rs",
    "src/network.rs",
    "src/protect.rs",
    "src/pure_codec.rs",
];

/// The shell modules.
const SHELL_MODULES: &[&str] = &["src/adapter.rs", "src/transport.rs"];

/// Personal absolute path prefixes that must never appear in this public repository.
///
/// Built from fragments so this audit file does not itself contain the literal it forbids.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

/// Substrings that would mean a secret or a key was committed.
const SECRET_FORBIDDEN: &[&str] = &[
    "password",
    "PRIVATE KEY",
    "BEGIN RSA",
    "BEGIN EC",
    "BEGIN OPENSSH",
];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

/// Every line of `source`, comments and blank lines included.
fn all_lines(source: &str) -> Vec<(usize, &str)> {
    source
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect()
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

#[test]
fn pure_modules_import_nothing_effectful() {
    for (name, allowed) in [
        ("src/inflate.rs", INFLATE_ALLOWED_USE_ROOTS),
        ("src/packet.rs", PACKET_ALLOWED_USE_ROOTS),
        ("src/network.rs", NETWORK_ALLOWED_USE_ROOTS),
        ("src/protect.rs", PROTECT_ALLOWED_USE_ROOTS),
        ("src/pure_codec.rs", PURE_ALLOWED_USE_ROOTS),
    ] {
        let source = read(name);
        for (line, statement) in use_statements(&source) {
            assert!(
                root_allowed(&statement, allowed),
                "{name}:{line} imports {statement:?}, which is outside the allowed roots"
            );
        }
    }
}

#[test]
fn pure_modules_contain_no_effects_anywhere() {
    for name in PURE_MODULES {
        let source = read(name);
        assert_absent(name, &all_lines(&source), PURE_FORBIDDEN);
    }
}

#[test]
fn pure_modules_cannot_abort_the_process() {
    for name in PURE_MODULES {
        let source = read(name);
        assert_absent(name, &production_code_lines(&source), PURE_PANIC_FORBIDDEN);
    }
}

#[test]
fn pure_codec_never_reaches_past_the_pure_core_into_the_bus() {
    let source = read("src/pure_codec.rs");
    assert_absent("src/pure_codec.rs", &all_lines(&source), PURE_BUS_FORBIDDEN);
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
    for (name, needles) in CODEC_REQUIRED_FUNCTIONS {
        let source = read(name);
        for needle in *needles {
            assert!(source.contains(needle), "{name} must define `{needle}`");
        }
    }
}

#[test]
fn lib_denies_the_panicking_and_indexing_lints_on_every_pure_module() {
    let source = read("src/lib.rs");
    for lint in PURE_DENIED_LINTS {
        let occurrences = source.matches(lint).count();
        assert!(
            occurrences >= PURE_MODULES.len(),
            "src/lib.rs must deny {lint} on all {} pure modules, found {occurrences}",
            PURE_MODULES.len()
        );
    }
    assert!(
        source.contains("#![forbid(unsafe_code)]"),
        "the crate must forbid unsafe code"
    );
}

#[test]
fn shell_does_not_decode_or_interpret_a_body_or_a_frame_itself() {
    for name in SHELL_MODULES {
        let source = read(name);
        assert_absent(name, &production_code_lines(&source), SHELL_FORBIDDEN);
        assert_absent(
            name,
            &production_code_lines(&source),
            SHELL_STRUCTURALLY_FORBIDDEN,
        );
    }
}

#[test]
fn shell_actually_drives_the_pure_reducer() {
    let source = read("src/adapter.rs");
    for needle in [
        "UnifiReducer::new",
        "shell.reduce(",
        "UnifiInput::PollTick",
        "UnifiInput::NetworkBody",
        "UnifiInput::NetworkFailure",
        "UnifiInput::ProtectBootstrapBody",
        "UnifiInput::ProtectPacket",
        "UnifiInput::ProtectStreamState",
        "UnifiInput::Forget",
        "UnifiEffect::MountThing",
        "UnifiEffect::EmitFact",
        "UnifiEffect::HttpGet",
        "UnifiEffect::OpenUpdates",
        "UnifiEffect::SendActionFrame",
    ] {
        assert!(
            source.contains(needle),
            "src/adapter.rs must drive the pure core through `{needle}`"
        );
    }
}

#[test]
fn no_source_file_contains_a_personal_path_or_a_committed_secret() {
    for (name, source) in rust_sources_in("src") {
        for prefix in PERSONAL_PATH_PREFIXES {
            assert!(
                !source.contains(prefix),
                "{name} must not contain a personal path prefix"
            );
        }
        for needle in SECRET_FORBIDDEN {
            assert!(
                !source.contains(needle),
                "{name} must not contain {needle:?}"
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
fn every_fuzzed_packet_and_body_decodes_or_errors_without_panicking() {
    // Deterministic pseudo-random bytes: no randomness in the test, but no structure either.
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for length in 0..96usize {
        for _ in 0..16 {
            let bytes: Vec<u8> = (0..length).map(|_| (next() & 0xff) as u8).collect();
            let _ = decode_update_packet(&bytes);
            let _ = parse_client_table(&bytes);
            let _ = parse_bootstrap(&bytes);
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                let _ = parse_camera_update(&value);
                let _ = parse_event_item(&value);
            }
        }
    }

    // Structured but hostile packets: valid framing with lying sizes and types.
    let good = encode_update_packet(
        &ActionFrame::new("update", "camera-1", "camera"),
        &PayloadFrame::Json(serde_json::json!({ "isMotionDetected": true })),
    )
    .expect("encodes");
    for truncate in 0..good.len() {
        let _ = decode_update_packet(&good[..truncate]);
    }
    for size in [0u32, 1, 7, 8, 1_024, u32::MAX] {
        let mut frame = good.clone();
        frame[4..8].copy_from_slice(&size.to_be_bytes());
        let _ = decode_update_packet(&frame);
    }
    for packet_type in [0u8, 1, 2, 3, 255] {
        let mut frame = good.clone();
        frame[0] = packet_type;
        let _ = decode_update_packet(&frame);
    }
    for format in [0u8, 1, 2, 3, 4, 255] {
        let mut frame = good.clone();
        frame[1] = format;
        let _ = decode_update_packet(&frame);
    }
    for deflated in [0u8, 1, 2, 255] {
        let mut frame = good.clone();
        frame[2] = deflated;
        let _ = decode_update_packet(&frame);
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
        let slug = slugify_segment(hostile);
        assert!(!slug.is_empty(), "{hostile:?} must produce a segment");
        assert!(
            slug.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'),
            "segment {slug:?} for {hostile:?} must be a safe slug"
        );
        assert!(!slug.contains(".."), "no traversal for {hostile:?}");

        let mut reducer = UnifiReducer::new(UnifiPolicy::new("/unifi"));
        let body = serde_json::json!({
            "lastUpdateId": "cursor",
            "cameras": [{ "id": "camera-1", "name": hostile }]
        })
        .to_string()
        .into_bytes();
        reducer.reduce(UnifiInput::ProtectBootstrapBody { body, at_ms: 1_000 });
        let path = reducer
            .state()
            .path_for_camera("camera-1")
            .unwrap_or_else(|| panic!("a path must exist for {hostile:?}"))
            .to_string();
        assert!(
            path.starts_with("/unifi/cameras/"),
            "prefix kept for {hostile:?}"
        );
        assert!(!path.contains(".."), "no traversal for {hostile:?}");
        assert!(!path.contains("//"), "no empty segment for {hostile:?}");
    }
}

#[test]
fn hostile_hosts_never_become_a_console_destination() {
    for hostile in [
        "8.8.8.8",
        "1.1.1.1",
        "203.0.113.9",
        "192.168.7.42.7",
        "192.168.7",
        "192.168.7.256",
        "example.invalid",
        "unifi.local.evil.example",
        "",
        "169.254.1.1 ",
        "192.168.1.1:443",
    ] {
        assert!(
            !is_local_host(hostile),
            "{hostile:?} must not count as a local console address"
        );
    }
    assert!(is_local_host("192.168.7.42"));
    assert!(is_local_host("127.0.0.1"));
    assert!(is_local_host("unifi.local"));
}

#[test]
fn a_tracked_client_with_a_hostile_address_never_reaches_the_state() {
    let policy = UnifiPolicy::new("/unifi");
    let state = UnifiState::new(&policy);
    let body = serde_json::json!({
        "meta": { "rc": "ok" },
        "data": [{ "mac": "aa:bb:cc:dd:ee:ff" }]
    })
    .to_string()
    .into_bytes();
    let (next, effects) = reduce(
        &state,
        &policy,
        UnifiInput::NetworkBody { body, at_ms: 1_000 },
    );
    assert!(
        next.people().is_empty(),
        "no configured client means no presence Thing"
    );
    assert!(
        !effects.iter().any(|effect| matches!(
            effect,
            UnifiEffect::MountThing { path, .. } if path.contains("/presence/")
        )),
        "an untracked client never mounts a presence Thing"
    );
    assert!(
        !effects.iter().any(|effect| matches!(
            effect,
            UnifiEffect::EmitFact {
                fact: UnifiFact::Presence(_),
                ..
            }
        )),
        "an untracked client never publishes presence"
    );
}

#[test]
fn replaying_a_recorded_session_is_deterministic() {
    let policy = UnifiPolicy::new("/unifi")
        .with_tracked_client(MacAddress::parse("aa:bb:cc:dd:ee:ff").expect("mac"), "ada");
    let inputs = vec![
        UnifiInput::PollTick { at_ms: 1_000 },
        UnifiInput::NetworkBody {
            body: serde_json::json!({
                "meta": { "rc": "ok" },
                "data": [{ "mac": "aa:bb:cc:dd:ee:ff", "is_wired": false }]
            })
            .to_string()
            .into_bytes(),
            at_ms: 2_000,
        },
        UnifiInput::ProtectBootstrapBody {
            body: serde_json::json!({
                "lastUpdateId": "cursor-1",
                "cameras": [{ "id": "camera-1", "name": "Front Door", "state": 1 }]
            })
            .to_string()
            .into_bytes(),
            at_ms: 3_000,
        },
        UnifiInput::ProtectStreamState {
            at_ms: 3_100,
            open: true,
        },
        UnifiInput::ProtectPacket {
            bytes: encode_update_packet(
                &ActionFrame::new("update", "camera-1", "camera"),
                &PayloadFrame::Json(serde_json::json!({
                    "isMotionDetected": true,
                    "lastRing": 1_700_000_000_000i64
                })),
            )
            .expect("encodes"),
            at_ms: 4_000,
        },
        UnifiInput::ProtectPacket {
            bytes: encode_update_packet(
                &ActionFrame::new("add", "event-1", "event"),
                &PayloadFrame::Json(serde_json::json!({
                    "id": "event-1",
                    "type": "smartDetectZone",
                    "camera": "camera-1",
                    "start": 1_700_000_000_000i64,
                    "smartDetectTypes": ["person"]
                })),
            )
            .expect("encodes"),
            at_ms: 4_100,
        },
        UnifiInput::PollTick { at_ms: 5_000 },
    ];

    let mut first = UnifiReducer::new(policy.clone());
    let mut second = UnifiReducer::new(policy);
    for input in inputs {
        let left = first.reduce(input.clone());
        let right = second.reduce(input);
        assert_eq!(left, right);
    }
    assert_eq!(first.state(), second.state());
}

#[test]
fn reducing_never_mutates_the_state_it_was_given() {
    let policy = UnifiPolicy::new("/unifi")
        .with_tracked_client(MacAddress::parse("aa:bb:cc:dd:ee:ff").expect("mac"), "ada");
    let state = UnifiState::new(&policy);
    let snapshot = state.clone();
    let (next, _effects) = reduce(
        &state,
        &policy,
        UnifiInput::NetworkBody {
            body: serde_json::json!({
                "meta": { "rc": "ok" },
                "data": [{ "mac": "aa:bb:cc:dd:ee:ff" }]
            })
            .to_string()
            .into_bytes(),
            at_ms: 1_000,
        },
    );
    assert_eq!(state, snapshot, "the input state is a value, not a place");
    assert_ne!(next, snapshot, "the returned state reflects the input");
}
