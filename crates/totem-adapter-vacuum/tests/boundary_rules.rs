//! Boundary audits for the vacuum adapter.
//!
//! What every integration shares is checked for all of them by
//! `crates/totem-daemon/tests/integration_boundaries.rs`; the tests here pin what is particular
//! to this crate.

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_sdk::pure::{SchemaTag, ThingDelta, ThingKey};
use totem_adapter_vacuum::codec::{
    looks_like_valetudo_state, MqttTopicBase, VacuumCodec, VacuumCommand, VacuumState,
    BATTERY_KEY, ROBOT_KEY,
};

/// Tokens that would let the pure codec abort the process.
///
/// Applied to the production region only: the module's own tests legitimately assert.
const CODEC_PANIC_FORBIDDEN: &[&str] = &[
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

/// Tokens forbidden anywhere in `src/**`, whatever the module.
///
/// Unlike the pure lists this one is short: the shell legitimately uses a runtime, an HTTP
/// client and the adapter builder. What must never appear anywhere is unsafe code, a hidden
/// module include, a raw secret handle, a detached task, or a hand-rolled bus event constructor
/// that would bypass the SDK's correlated-response handling.
const CRATE_FORBIDDEN: &[&str] = &[
    "secret://",
    "#[path",
    "include!",
    "unsafe",
    "static mut",
    "thread_local!",
    "tokio::spawn",
    "Event::fact",
    "Event::response_to",
    "Event::derived_from",
];

/// Valetudo vocabulary the shell must never name: the shell performs a request, it does not
/// know what a capability or an attribute is.
const SHELL_FORBIDDEN: &[&str] = &[
    "StatusStateAttribute",
    "BatteryStateAttribute",
    "FanSpeedStateAttribute",
    "ErrorStateAttribute",
    "BasicControlCapability",
    "FanSpeedControlCapability",
    "MapSegmentationCapability",
    "LocateCapability",
    "availablePresets",
    "repeat_count",
    "segment_ids",
    "/api/v2/",
];

/// The pure functions the audit expects `src/codec.rs` to define.
const CODEC_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn decode_state",
    "fn decode_fan_speed_capability",
    "fn decode_map_segmentation_capability",
    "fn decode_mqtt_message",
    "fn decode_command_response",
    "fn encode_command",
    "fn encode_mqtt_command",
    "fn plan",
    "fn observe",
    "fn project",
    "fn apply",
    "fn state_observations",
    "fn mqtt_observation",
    "fn bounded_level",
    "fn normalize_error_code",
    "fn looks_like_valetudo_state",
];

/// The codec entry points the shell must actually drive.
const SHELL_REQUIRED_CALLS: &[&str] = &[
    "VacuumCodec::new",
    "decode_state(",
    "decode_mqtt_message(",
    "decode_command_response(",
    "encode_mqtt_command(",
    ".plan(",
    "apply_deltas(",
    "mount_thing(",
];

/// Crates that must never appear in `[dependencies]`.
const FORBIDDEN_DEPENDENCIES: &[&str] = &["totem-core", "totem-adapter-vault"];

/// The clippy lints `src/lib.rs` must deny on the pure codec module declaration.
const CODEC_DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

/// Every key the codec is allowed to produce.
const CANONICAL_KEYS: &[&str] = &[ROBOT_KEY, BATTERY_KEY];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn scrub(line: &str) -> String {
    line.replace("#![forbid(unsafe_code)]", "")
        .replace("#![deny(unsafe_code)]", "")
}

/// The production region: everything before the first `#[cfg(test)]` line.
fn production_lines(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (index, raw) in source.lines().enumerate() {
        if raw.trim() == "#[cfg(test)]" {
            break;
        }
        let trimmed = raw.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        out.push((index + 1, scrub(raw)));
    }
    out
}

fn assert_absent(source_name: &str, lines: &[(usize, String)], forbidden: &[&str]) {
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

fn src_files() -> Vec<(String, String)> {
    let files = rust_sources_in("src");
    assert!(!files.is_empty(), "src/ must contain at least one module");
    files
}

fn dependencies_block(manifest: &str) -> String {
    let start = manifest
        .find("[dependencies]")
        .expect("Cargo.toml must declare a [dependencies] section");
    let rest = &manifest[start + "[dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    rest[..end].to_string()
}

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("a canonical key is valid")
}

fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("a canonical schema tag is valid")
}

fn topic_base() -> MqttTopicBase {
    MqttTopicBase::new("valetudo", "robot-1").expect("a static topic base is valid")
}

/// Documents built to escape the adapter's owned prefix, poison a retained payload or wedge the
/// parser.
fn hostile_documents() -> Vec<Vec<u8>> {
    let long = "x".repeat(8_192);
    vec![
        br#"{"attributes":[{"__class":"StatusStateAttribute","value":"cleaning"}]}"#.to_vec(),
        br#"{"attributes":"not-an-array"}"#.to_vec(),
        br#"{"attributes":[null,42,"text",{"__class":42},{"__class":"StatusStateAttribute"}]}"#
            .to_vec(),
        br#"{"attributes":[{"__class":"StatusStateAttribute","value":"../../etc/passwd"}]}"#
            .to_vec(),
        br#"{"attributes":[{"__class":"StatusStateAttribute","value":"cleaning","flag":42}]}"#
            .to_vec(),
        br#"{"attributes":[{"__class":"BatteryStateAttribute","level":1e400,"flag":null}]}"#
            .to_vec(),
        br#"{"attributes":[{"__class":"BatteryStateAttribute","level":-5},{"__class":"BatteryStateAttribute","level":999}]}"#.to_vec(),
        br#"{"attributes":[{"__class":"FanSpeedStateAttribute","value":"../../etc/passwd"}]}"#.to_vec(),
        br#"{"attributes":[{"__class":"FanSpeedStateAttribute","value":"MAX WITH SPACES"}]}"#.to_vec(),
        br#"{"attributes":[{"__class":"ErrorStateAttribute","error":{"message":"../../etc/passwd"}}]}"#.to_vec(),
        br#"{"attributes":[{"__class":"ErrorStateAttribute","error":[1,2,3]}]}"#.to_vec(),
        format!(
            r#"{{"attributes":[{{"__class":"ErrorStateAttribute","error":{{"message":"{long}"}}}}]}}"#
        )
        .into_bytes(),
        br#"{"meta":{"name":"Kitchen Robot"},"attributes":[{"__class":"StatusStateAttribute","value":"docked"}]}"#.to_vec(),
        br#"{"attributes":[{"__class":"StatusStateAttribute","value":"docked"}],"map":{"segments":[{"id":"1","name":"Kitchen"}]}}"#.to_vec(),
        br#"[]"#.to_vec(),
        br#""just a string""#.to_vec(),
        b"not json at all".to_vec(),
        Vec::new(),
    ]
}

#[test]
fn the_pure_codec_cannot_abort_the_process() {
    let codec = read("src/codec.rs");
    assert_absent(
        "src/codec.rs",
        &production_lines(&codec),
        CODEC_PANIC_FORBIDDEN,
    );
}

#[test]
fn the_pure_codec_defines_the_functions_the_audit_expects() {
    let codec = read("src/codec.rs");
    for needle in CODEC_REQUIRED_FUNCTIONS {
        assert!(
            codec.contains(needle),
            "src/codec.rs must define `{needle}`"
        );
    }
}

#[test]
fn no_source_file_carries_a_forbidden_token() {
    let files = src_files();
    for expected in [
        "src/codec.rs",
        "src/schemas.rs",
        "src/discovery.rs",
        "src/lib.rs",
        "src/host.rs",
        "src/mqtt.rs",
    ] {
        assert!(
            files.iter().any(|(name, _)| name == expected),
            "expected {expected}"
        );
    }
    for (label, source) in files {
        assert_absent(&label, &production_lines(&source), CRATE_FORBIDDEN);
    }
}

#[test]
fn the_shell_does_not_speak_valetudo_itself() {
    for module in ["src/host.rs", "src/mqtt.rs"] {
        let source = read(module);
        assert_absent(module, &production_lines(&source), SHELL_FORBIDDEN);
    }
}

#[test]
fn the_shell_actually_drives_the_pure_codec() {
    let shell = read("src/host.rs");
    for needle in SHELL_REQUIRED_CALLS {
        assert!(
            shell.contains(needle),
            "src/host.rs must drive the pure codec through `{needle}`"
        );
    }
}

#[test]
fn lib_denies_the_panicking_and_indexing_lints_on_the_pure_codec() {
    let lib = read("src/lib.rs");
    for lint in CODEC_DENIED_LINTS {
        assert!(lib.contains(lint), "src/lib.rs must deny {lint}");
    }
}

#[test]
fn dependencies_hold_no_hidden_table_and_no_direct_core() {
    let manifest = read("Cargo.toml");
    assert!(
        !manifest.contains("[target.") && !manifest.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );

    let block = dependencies_block(&manifest);
    let lower = block.to_ascii_lowercase();
    for needle in FORBIDDEN_DEPENDENCIES {
        assert!(
            !lower.contains(needle),
            "Cargo.toml [dependencies] must not contain {needle:?}:\n{block}"
        );
    }

    let sdk_line = block
        .lines()
        .find(|line| line.trim_start().starts_with("totem-adapter-sdk"))
        .expect("Cargo.toml must depend on totem-adapter-sdk");
    assert!(
        sdk_line.contains("default-features = false"),
        "totem-adapter-sdk must be declared with default-features = false: {sdk_line}"
    );
}

#[test]
fn no_source_file_hard_codes_a_credential_shaped_literal() {
    for (label, source) in src_files() {
        for needle in ["api_key", "Authorization", "Bearer ", "secret://"] {
            assert!(
                !source.contains(needle),
                "{label} must not contain {needle:?}: the Valetudo local API has no credential"
            );
        }
    }
}

#[test]
fn hostile_and_fuzzed_documents_never_panic_and_never_escape_the_two_owned_keys() {
    let codec = VacuumCodec::new();
    let base = topic_base();
    let mut state = VacuumState::default();

    for document in hostile_documents() {
        if let Ok((next, deltas)) = codec.decode_state(&state, 200, &document) {
            for delta in &deltas {
                assert!(
                    CANONICAL_KEYS.contains(&delta.key().as_str()),
                    "a hostile document produced the key {:?}",
                    delta.key().as_str()
                );
            }
            state = next;
        }
        let _ = looks_like_valetudo_state(&document);
        let _ = codec.decode_fan_speed_capability(&state, 200, &document);
        let _ = codec.decode_map_segmentation_capability(&state, 200, &document);
        let _ = codec.decode_command_response(&state, &key(ROBOT_KEY), 200, &document);
        let _ = codec.decode_mqtt_message(&state, &base, "valetudo/robot-1/StatusStateAttribute/status", &document);
    }

    // Deterministic pseudo-random bytes: no randomness in the test, but no structure either.
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut next_byte = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for length in 0..96usize {
        for _ in 0..16 {
            let bytes: Vec<u8> = (0..length).map(|_| (next_byte() & 0xff) as u8).collect();
            let _ = codec.decode_state(&state, 200, &bytes);
            let _ = codec.decode_fan_speed_capability(&state, 200, &bytes);
            let _ = codec.decode_map_segmentation_capability(&state, 200, &bytes);
            let _ = codec.decode_mqtt_message(&state, &base, "valetudo/robot-1/BatteryStateAttribute/level", &bytes);
            let _ = looks_like_valetudo_state(&bytes);
        }
    }

    // Every status the codec publishes is one of the five the schema enumerates.
    for status in totem_adapter_vacuum::VacuumStatus::ALL {
        assert!(matches!(
            status.as_str(),
            "docked" | "cleaning" | "paused" | "returning" | "error"
        ));
    }
}

#[test]
fn a_hostile_capability_document_never_becomes_a_key_or_a_segment_name() {
    let codec = VacuumCodec::new();
    let (state, _) = codec
        .decode_state(
            &VacuumState::default(),
            200,
            br#"{"attributes":[{"__class":"StatusStateAttribute","value":"docked"}]}"#,
        )
        .expect("decodes");

    let long = "y".repeat(4_096);
    let document = format!(
        r#"{{"properties":{{"segments":[
            {{"id":"../../etc/passwd","name":"Kitchen"}},
            {{"id":"a b","name":"Hall"}},
            {{"id":"{long}","name":"Long"}},
            {{"id":"1","name":"../../etc/passwd"}},
            "2",
            3,
            null
        ]}}}}"#
    );
    let (next, deltas) = codec
        .decode_map_segmentation_capability(&state, 200, document.as_bytes())
        .expect("decodes");

    let ids: Vec<&str> = next
        .segments
        .iter()
        .map(totem_adapter_vacuum::SegmentId::as_str)
        .collect();
    assert_eq!(
        ids,
        vec!["1", "2"],
        "only a string entry or an object with a string/numeric id is modelled; a bare number \
         is not a segment"
    );

    let rendered = serde_json::to_string(&deltas).expect("deltas serialize");
    assert!(!rendered.contains("Kitchen"), "a segment name is never published");
    assert!(!rendered.contains("passwd"), "a hostile id is never published");
    for delta in &deltas {
        assert!(CANONICAL_KEYS.contains(&delta.key().as_str()));
    }
}

#[test]
fn a_hostile_command_never_becomes_a_request() {
    let codec = VacuumCodec::new();
    let state = VacuumState::default();
    let robot = key(ROBOT_KEY);
    let schema = tag(totem_adapter_vacuum::VACUUM_SCHEMA_TAG);

    for hostile in [
        "../../etc/passwd",
        "a/b",
        "..",
        ".",
        "a b",
        "a?b=1",
        "a#b",
        "a%2fb",
        "nul\u{0}byte",
        "https://example.invalid/x",
        "//example.invalid",
    ] {
        assert!(
            codec
                .encode_command(&state, &robot, &schema, VacuumCommand::set_fan_speed(hostile))
                .is_err(),
            "{hostile:?} must never become a fan speed preset"
        );
        assert!(
            codec
                .encode_command(
                    &state,
                    &robot,
                    &schema,
                    VacuumCommand::clean_segments([hostile])
                )
                .is_err(),
            "{hostile:?} must never become a segment id"
        );
    }

    // A key outside the two this adapter owns is refused rather than reinterpreted.
    for foreign in ["robot/segments", "robot/battery/level", "elsewhere", "robot/../robot"] {
        let Ok(foreign_key) = ThingKey::new(foreign) else {
            continue;
        };
        assert!(matches!(
            codec.encode_command(
                &state,
                &foreign_key,
                &schema,
                VacuumCommand::new(totem_adapter_vacuum::VacuumAction::Start)
            ),
            Err(totem_adapter_sdk::pure::AlgebraError::UnknownThing { .. })
        ));
    }
}

#[test]
fn replaying_a_recorded_session_is_deterministic() {
    let codec = VacuumCodec::new();
    let base = topic_base();
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        (
            "rest",
            br#"{"attributes":[{"__class":"StatusStateAttribute","value":"cleaning"},{"__class":"BatteryStateAttribute","level":64,"flag":"discharging"}]}"#.to_vec(),
        ),
        (
            "rest",
            br#"{"attributes":[{"__class":"StatusStateAttribute","value":"error"},{"__class":"ErrorStateAttribute","error":{"message":"Wheel stuck"}}]}"#.to_vec(),
        ),
    ];

    let mut first = VacuumState::default();
    let mut second = VacuumState::default();
    for (_, body) in &inputs {
        let (left, left_deltas) = codec.decode_state(&first, 200, body).expect("decodes");
        let (right, right_deltas) = codec.decode_state(&second, 200, body).expect("decodes");
        assert_eq!(left, right);
        assert_eq!(left_deltas, right_deltas);
        first = left;
        second = right;
    }

    let topic = base.state_topic("StatusStateAttribute/status");
    let payload = br#"{"value":"docked"}"#.to_vec();
    let (left, left_deltas) = codec
        .decode_mqtt_message(&first, &base, &topic, &payload)
        .expect("decodes");
    let (right, right_deltas) = codec
        .decode_mqtt_message(&second, &base, &topic, &payload)
        .expect("decodes");
    assert_eq!(left, right);
    assert_eq!(left_deltas, right_deltas);
    assert!(left_deltas.iter().all(|delta| matches!(
        delta,
        ThingDelta::Upsert { .. } | ThingDelta::Emit { .. } | ThingDelta::Remove { .. }
    )));
}
