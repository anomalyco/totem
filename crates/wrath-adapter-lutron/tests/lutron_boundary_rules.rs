//! Boundary audits and behavioural proofs for the Lutron adapter's pure functional core.
//!
//! The textual tests walk `src/` (and `tests/`, for the privacy audit) and prove that
//! `src/pure_codec.rs` is a value-to-value function with no I/O, no task runtime, no clock, no
//! locks and no randomness, that it imports only from a fixed allowlist, that it cannot panic,
//! and that `src/adapter.rs` holds no parallel copy of the topology model.
//!
//! The behavioural tests prove the algebra itself: deterministic replay, the friendly and
//! canonical path policies, and a battery of adversarial inputs that must never panic.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use wrath_adapter_lutron::leap::{
    AreasBody, DevicesBody, LeapMessage, OccupancyGroupsBody, ZonesBody,
};
use wrath_adapter_lutron::pure_codec::{
    decode_leap_frame, occupancy_path, reduce, slugify_segment, zone_path, LutronCommand,
    LutronEffect, LutronFact, LutronInput, LutronReducer, LutronSchema, LutronState,
};
use wrath_adapter_lutron::{CommuniqueType, LeapHeader, LutronConfig, ZoneKind, DEFAULT_LEAP_PORT};
use wrath_adapter_sdk::schemas::{self, BrightnessState, OccupancyState, SwitchState};

/// Tokens that must not appear on ANY line of `src/pure_codec.rs`, comments included.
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
    "wrath_core",
    "SchemaName",
    "Arc<",
    "Arc::",
    "rand::",
    "uuid::",
    "rcgen",
    "rustls",
    "Instant",
    "SystemTime",
    "sleep",
    "println!",
    "eprintln!",
    "dbg!",
    "print!",
    "eprint!",
    "include!",
    "#[path",
    "std::path",
    "std::os",
    "std::backtrace",
    "std::panic",
    "assert_ne!(",
    "unwrap_err(",
    "expect_err(",
    "todo!",
    "unimplemented!",
    "unreachable!",
    "AdapterApp",
    "AdapterRuntime",
    "TcpJsonClient",
    "ThingHandle",
    "HandlerResponse",
    "RequestContext",
    "mount_thing",
    "emit_typed",
    "schemas::switch",
    "schemas::brightness",
    "schemas::occupancy",
];

/// The complete set of `use` roots permitted in `src/pure_codec.rs` production code.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate::leap",
    "serde",
    "serde_json",
    "std::collections",
    "wrath_adapter_sdk",
];

/// The only `wrath_adapter_sdk` items `src/pure_codec.rs` may name.
const PURE_ALLOWED_SDK_ITEMS: &[&str] = &[
    "BrightnessState",
    "OccupancyState",
    "SwitchState",
    "SdkError",
];

/// I/O, task-runtime, clock, lock and nondeterminism tokens forbidden in `src/leap.rs`
/// production code.
const LEAP_FORBIDDEN: &[&str] = &[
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
    "Instant",
    "SystemTime",
    "sleep",
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
];

/// The complete set of `use` roots permitted in `src/leap.rs` production code.
const LEAP_ALLOWED_USE_ROOTS: &[&str] = &["serde", "serde_json", "wrath_adapter_sdk"];

/// Panicking constructs forbidden in `src/pure_codec.rs` production code.
const PURE_FORBIDDEN_PANICS: &[&str] = &[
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

/// Projection and encoding logic that must live only in the pure core.
const SHELL_FORBIDDEN: &[&str] = &[
    "ZoneKind::classify",
    "extract_zone_statuses",
    "extract_occupancy_statuses",
    "normalized_level",
    "is_on(",
    "href_id",
    "go_to_level",
    "fn slugify_segment",
    "TopologyState",
    "MountedZone",
    "MountedOccupancy",
    "lookup_zone_by_path",
    "emit_zone_statuses",
    "emit_occupancy_statuses",
    "handle_push_message",
    "associated_areas",
    "associated_sensors",
    "associated_zones",
    "local_zones",
    "device_type",
    "OccupancyStatus::",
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

fn code_lines(source: &str) -> Vec<(usize, String)> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                return None;
            }
            Some((index + 1, line.to_string()))
        })
        .collect()
}

fn every_line(source: &str) -> Vec<(usize, String)> {
    source
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.to_string()))
        .collect()
}

/// Everything before the first `#[cfg(test)]` line.
fn production_region(source: &str) -> String {
    let mut out = String::new();
    for line in source.lines() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn assert_absent_in(lines: &[(usize, String)], label: &str, forbidden: &[&str]) {
    for (number, line) in lines {
        for needle in forbidden {
            assert!(
                !line.contains(needle),
                "{label}:{number} must not contain {needle:?}:\n    {}",
                line.trim()
            );
        }
    }
}

fn use_statements(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, raw) in source.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some((start_line, ref mut buf)) = current {
            buf.push(' ');
            buf.push_str(trimmed);
            if trimmed.contains(';') {
                out.push((start_line, buf.clone()));
                current = None;
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("pub use ")
            .or_else(|| trimmed.strip_prefix("use "))
        {
            if rest.contains(';') {
                out.push((line_no, rest.to_string()));
            } else {
                current = Some((line_no, rest.to_string()));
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
    })
}

/// The leaf identifiers a single `use` statement names, ignoring `self` and wildcards.
fn use_leaf_names(statement: &str) -> Vec<String> {
    statement
        .trim()
        .trim_end_matches(';')
        .split(|ch: char| ch == ':' || ch == '{' || ch == '}' || ch == ',' || ch.is_whitespace())
        .filter(|part| !part.is_empty() && *part != "self")
        .map(str::to_string)
        .collect()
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

/// Bytes that make a dotted-quad candidate part of a longer token.
fn is_context_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Parses a dotted-quad IPv4 literal starting at `start`, returning it with its length.
fn parse_quad_at(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if start > 0 && is_context_byte(bytes[start - 1]) {
        return None;
    }

    let mut cursor = start;
    for position in 0..4 {
        let group_start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        let digits = cursor - group_start;
        if digits == 0 || digits > 3 {
            return None;
        }
        let group = std::str::from_utf8(&bytes[group_start..cursor]).ok()?;
        if group.parse::<u16>().ok()? > 255 {
            return None;
        }
        if position < 3 {
            if cursor >= bytes.len() || bytes[cursor] != b'.' {
                return None;
            }
            cursor += 1;
        }
    }

    if cursor < bytes.len() && is_context_byte(bytes[cursor]) {
        return None;
    }
    let text = std::str::from_utf8(&bytes[start..cursor]).ok()?.to_string();
    Some((text, cursor - start))
}

/// Every dotted-quad IPv4 literal on one line.
fn dotted_quads(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut found = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        match parse_quad_at(bytes, index) {
            Some((text, len)) => {
                found.push(text);
                index += len;
            }
            None => index += 1,
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Textual audits
// ---------------------------------------------------------------------------

#[test]
fn pure_codec_has_no_io_async_clock_or_locks() {
    let source = read("src/pure_codec.rs");
    assert!(
        source.contains("pub struct LutronReducer"),
        "src/pure_codec.rs must declare the reducer"
    );
    assert_absent_in(&every_line(&source), "src/pure_codec.rs", PURE_FORBIDDEN);
}

#[test]
fn pure_codec_imports_only_from_the_allowlist() {
    let source = read("src/pure_codec.rs");
    let imports = use_statements(&source);
    assert!(
        !imports.is_empty(),
        "the pure core must have explicit imports"
    );
    for (line, stmt) in imports {
        assert!(
            root_allowed(&stmt, PURE_ALLOWED_USE_ROOTS),
            "src/pure_codec.rs:{line} imports `{stmt}`, which is outside the pure allowlist \
             {PURE_ALLOWED_USE_ROOTS:?}"
        );
    }
}

#[test]
fn pure_codec_production_code_cannot_panic() {
    let source = read("src/pure_codec.rs");
    let production = production_region(&source);
    assert_absent_in(
        &code_lines(&production),
        "src/pure_codec.rs (production)",
        PURE_FORBIDDEN_PANICS,
    );
}

#[test]
fn pure_codec_names_only_the_allowed_sdk_items() {
    let source = read("src/pure_codec.rs");
    let imports = use_statements(&source);
    let sdk_imports: Vec<(usize, String)> = imports
        .iter()
        .filter(|(_, stmt)| stmt.trim().starts_with("wrath_adapter_sdk"))
        .cloned()
        .collect();
    assert!(
        !sdk_imports.is_empty(),
        "the pure core must import the canonical schemas from wrath_adapter_sdk"
    );
    for (line, stmt) in &sdk_imports {
        assert!(
            !stmt.contains('*'),
            "src/pure_codec.rs:{line} must not glob-import wrath_adapter_sdk: {stmt}"
        );
        for name in use_leaf_names(stmt) {
            if name == "wrath_adapter_sdk" || name == "schemas" {
                continue;
            }
            assert!(
                PURE_ALLOWED_SDK_ITEMS.contains(&name.as_str()),
                "src/pure_codec.rs:{line} names `{name}` from wrath_adapter_sdk; only \
                 {PURE_ALLOWED_SDK_ITEMS:?} are allowed: {stmt}"
            );
        }
        assert!(
            stmt.trim() != "wrath_adapter_sdk",
            "src/pure_codec.rs:{line} must not blanket-import the sdk root: {stmt}"
        );
    }
}

#[test]
fn leap_production_code_has_no_io_async_clock_or_locks() {
    let source = read("src/leap.rs");
    let production = production_region(&source);
    assert!(
        production.contains("pub struct LeapMessage"),
        "src/leap.rs must declare the LEAP envelope"
    );
    assert_absent_in(
        &every_line(&production),
        "src/leap.rs (production)",
        LEAP_FORBIDDEN,
    );
    assert_absent_in(
        &code_lines(&production),
        "src/leap.rs (production)",
        PURE_FORBIDDEN_PANICS,
    );
}

#[test]
fn leap_imports_only_from_the_allowlist() {
    let source = read("src/leap.rs");
    let imports = use_statements(&source);
    assert!(
        !imports.is_empty(),
        "the LEAP codec must have explicit imports"
    );
    for (line, stmt) in imports {
        assert!(
            root_allowed(&stmt, LEAP_ALLOWED_USE_ROOTS),
            "src/leap.rs:{line} imports `{stmt}`, which is outside the allowlist \
             {LEAP_ALLOWED_USE_ROOTS:?}"
        );
    }
}

#[test]
fn pure_codec_test_module_is_the_last_top_level_item() {
    let source = read("src/pure_codec.rs");
    let lines: Vec<&str> = source.lines().collect();
    let index = lines
        .iter()
        .position(|line| line.trim() == "#[cfg(test)]")
        .expect("src/pure_codec.rs must have a #[cfg(test)] module");
    assert_eq!(
        lines.get(index + 1).map(|line| line.trim()),
        Some("mod tests {"),
        "the first #[cfg(test)] in src/pure_codec.rs must be immediately followed by `mod tests`"
    );
    let tail: Vec<&str> = lines
        .iter()
        .skip(index + 2)
        .copied()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(!tail.is_empty(), "the test module must have a body");
    let last = tail[tail.len() - 1];
    assert_eq!(
        last, "}",
        "the test module's closing brace must be the last line of src/pure_codec.rs"
    );
    for line in &tail[..tail.len() - 1] {
        assert!(
            line.starts_with(' '),
            "only the test module's closing brace may sit at column 0 after #[cfg(test)]: {line}"
        );
    }

    let production = production_region(&source);
    for required in [
        "fn reduce_in_place",
        "fn apply_topology",
        "fn project_statuses",
        "fn project_reply",
    ] {
        assert!(
            production.contains(required),
            "src/pure_codec.rs production code must define {required}"
        );
    }
}

#[test]
fn pure_codec_is_substantial() {
    let source = read("src/pure_codec.rs");
    let production = production_region(&source);
    let lines = code_lines(&production);
    assert!(
        lines.len() > 600,
        "the pure core audit must see real code: only {} non-comment production lines",
        lines.len()
    );
}

#[test]
fn shell_holds_no_parallel_model() {
    let source = read("src/adapter.rs");
    assert_absent_in(&code_lines(&source), "src/adapter.rs", SHELL_FORBIDDEN);
    assert!(
        source.contains("pure_codec"),
        "src/adapter.rs must delegate to the pure core"
    );
    // The shell must drive the reducer and nothing else: no parallel path index, no second
    // copy of the topology model, no hand-rolled JSON literals and no zone classification.
    assert!(
        source.contains("LutronReducer::new"),
        "src/adapter.rs must construct the reducer"
    );
    assert!(
        source.contains(".reduce("),
        "src/adapter.rs must feed inputs through the reducer"
    );
    for needle in ["HashMap", "BTreeMap", "json!", "ZoneKind", "handles"] {
        assert!(
            !source.contains(needle),
            "src/adapter.rs must not contain {needle:?}"
        );
    }
}

#[test]
fn lib_rs_denies_panicking_constructs_in_the_pure_core() {
    let source = read("src/lib.rs");
    let lines: Vec<&str> = source.lines().collect();
    let module_index = lines
        .iter()
        .position(|line| line.trim() == "pub mod pure_codec;")
        .expect("src/lib.rs must declare the pure_codec module");
    let start = lines[..module_index]
        .iter()
        .rposition(|line| line.trim_start().starts_with("#[cfg_attr("))
        .expect("the pure_codec module declaration must carry a #[cfg_attr(...)] attribute");
    let attribute = lines[start..module_index].join("\n");
    assert!(
        attribute.contains("not(test)"),
        "the deny list must be gated on not(test): {attribute}"
    );
    for lint in [
        "clippy::unwrap_used",
        "clippy::expect_used",
        "clippy::panic",
        "clippy::todo",
        "clippy::unimplemented",
        "clippy::indexing_slicing",
        "clippy::arithmetic_side_effects",
    ] {
        assert!(
            attribute.contains(lint),
            "src/lib.rs must deny {lint} on the pure core: {attribute}"
        );
    }
}

#[test]
fn no_personal_absolute_path_in_the_crate() {
    for relative_dir in ["src", "tests"] {
        for (label, source) in rust_sources_in(relative_dir) {
            for (number, line) in every_line(&source) {
                for needle in PERSONAL_PATH_PREFIXES {
                    assert!(
                        !line.contains(needle),
                        "{label}:{number} leaks a personal absolute path:\n    {}",
                        line.trim()
                    );
                }
            }
        }
    }
}

#[test]
fn pure_codec_hard_codes_no_ipv4_literal() {
    let source = read("src/pure_codec.rs");
    for (number, line) in every_line(&source) {
        let literals = dotted_quads(&line);
        assert!(
            literals.is_empty(),
            "src/pure_codec.rs:{number} hard-codes the IPv4 literals {literals:?}:\n    {}",
            line.trim()
        );
    }
}

// ---------------------------------------------------------------------------
// Behavioural proofs
// ---------------------------------------------------------------------------

fn areas(body: Value) -> AreasBody {
    serde_json::from_value(body).expect("areas body")
}

fn devices(body: Value) -> DevicesBody {
    serde_json::from_value(body).expect("devices body")
}

fn zones(body: Value) -> ZonesBody {
    serde_json::from_value(body).expect("zones body")
}

fn groups(body: Value) -> OccupancyGroupsBody {
    serde_json::from_value(body).expect("occupancy groups body")
}

fn leap_frame(
    communique_type: CommuniqueType,
    url: &str,
    status_code: Option<&str>,
    body: Option<Value>,
) -> LeapMessage {
    LeapMessage {
        communique_type,
        header: LeapHeader {
            url: url.to_string(),
            client_tag: None,
            status_code: status_code.map(str::to_string),
            message_body_type: None,
        },
        body,
    }
}

fn mounted_paths(effects: &[LutronEffect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            LutronEffect::MountThing { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

fn rejected_code(effects: &[LutronEffect]) -> Option<&str> {
    match effects {
        [LutronEffect::Rejected { code, .. }] => Some(code.as_str()),
        _ => None,
    }
}

/// A full discovery snapshot shaped the way a Smart Bridge 2 emits it, including a synthetic
/// `root` area and wrapped `AssociatedAreas` / `AssociatedSensors` objects.
fn smart_bridge_topology() -> LutronInput {
    LutronInput::Topology {
        areas: areas(json!({
            "Areas": [
                {
                    "href": "/area/0",
                    "Name": "root",
                    "AssociatedZones": [{ "href": "/zone/9" }]
                },
                {
                    "href": "/area/1",
                    "Name": "Area Alpha",
                    "AssociatedZones": [{ "href": "/zone/1" }],
                    "AssociatedOccupancyGroups": [{ "href": "/occupancygroup/1" }]
                },
                {
                    "href": "/area/2",
                    "Name": "Area Beta",
                    "AssociatedZones": [{ "href": "/zone/2" }]
                }
            ]
        })),
        devices: devices(json!({
            "Devices": [
                { "href": "/device/1", "Name": "Bridge", "DeviceType": "SmartBridge2" },
                {
                    "href": "/device/2",
                    "Name": "Dimmer 1",
                    "DeviceType": "WallDimmer",
                    "LocalZones": [{ "href": "/zone/1" }],
                    "AssociatedArea": { "href": "/area/1" }
                },
                {
                    "href": "/device/3",
                    "Name": "Switch 1",
                    "DeviceType": "WallSwitch",
                    "LocalZones": [{ "href": "/zone/2" }],
                    "AssociatedArea": { "href": "/area/2" }
                },
                {
                    "href": "/device/4",
                    "Name": "Occupancy Sensor 1",
                    "DeviceType": "RPSOccupancySensor",
                    "AssociatedArea": { "href": "/area/1" }
                }
            ]
        })),
        zones: zones(json!({
            "Zones": [
                {
                    "href": "/zone/1",
                    "Name": "Dimmer 1",
                    "ControlType": "Dimmed",
                    "AssociatedArea": { "href": "/area/1" }
                },
                {
                    "href": "/zone/2",
                    "Name": "Switch 1",
                    "ControlType": "Switched",
                    "AssociatedArea": { "href": "/area/2" }
                },
                { "href": "/zone/9", "Name": "Root Lamp", "ControlType": "Switched" }
            ]
        })),
        occupancy_groups: groups(json!({
            "OccupancyGroups": [
                {
                    "href": "/occupancygroup/1",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/4" } }]
                }
            ]
        })),
    }
}

/// One step of the fixed replay script: a literal input, or a `CommandReply` built from the
/// command the previous step's `SendLeap` effect carried.
enum ReplayStep {
    Input(LutronInput),
    ReplyToPreviousSend(LeapMessage),
}

/// The fixed replay script: discovery, status snapshots, push frames, requests and replies.
fn replay_script() -> Vec<ReplayStep> {
    vec![
        ReplayStep::Input(smart_bridge_topology()),
        ReplayStep::Input(LutronInput::ZoneStatusBody {
            body: Some(json!({
                "ZoneStatuses": [
                    { "Zone": { "href": "/zone/1" }, "Level": 45 },
                    { "Zone": { "href": "/zone/2" }, "SwitchedLevel": "On" }
                ]
            })),
        }),
        ReplayStep::Input(LutronInput::OccupancyStatusBody {
            body: Some(json!({
                "OccupancyGroupStatuses": [
                    {
                        "OccupancyGroup": { "href": "/occupancygroup/1" },
                        "OccupancyStatus": "Occupied"
                    }
                ]
            })),
        }),
        ReplayStep::Input(LutronInput::ZoneStatusBody {
            body: Some(json!({ "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 0 } })),
        }),
        ReplayStep::Input(LutronInput::PushMessage {
            message: leap_frame(
                CommuniqueType::ReadResponse,
                "/server/1/status/ping",
                Some("200 OK"),
                Some(json!({ "PingResponse": { "LEAPVersion": 1.132 } })),
            ),
        }),
        ReplayStep::Input(LutronInput::PushMessage {
            message: leap_frame(
                CommuniqueType::ReadResponse,
                "/zone/status",
                Some("200 OK"),
                Some(json!({ "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 80 } })),
            ),
        }),
        ReplayStep::Input(LutronInput::PushMessage {
            message: leap_frame(
                CommuniqueType::UpdateResponse,
                "/occupancygroup/status",
                Some("200 OK"),
                Some(json!({
                    "OccupancyGroupStatus": {
                        "OccupancyGroup": { "href": "/occupancygroup/1" },
                        "OccupancyStatus": "Unoccupied"
                    }
                })),
            ),
        }),
        ReplayStep::Input(LutronInput::SwitchRequest {
            path: "/lutron/area_alpha/dimmer_1".to_string(),
            on: true,
        }),
        ReplayStep::ReplyToPreviousSend(leap_frame(
            CommuniqueType::UpdateResponse,
            "/zone/1/commandprocessor",
            Some("200 OK"),
            Some(json!({ "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 100 } })),
        )),
        ReplayStep::Input(LutronInput::BrightnessRequest {
            path: "/lutron/area_alpha/dimmer_1".to_string(),
            level: 0.25,
        }),
        ReplayStep::ReplyToPreviousSend(leap_frame(
            CommuniqueType::ExceptionResponse,
            "/zone/1/commandprocessor",
            Some("404 NotFound"),
            Some(json!({ "Message": "no such zone" })),
        )),
        ReplayStep::Input(LutronInput::SwitchRequest {
            path: "/lutron/zone/does-not-exist".to_string(),
            on: false,
        }),
    ]
}

/// Runs the replay script through `apply`, threading each `CommandReply` from the command the
/// previous step's `SendLeap` effect carried.
fn drive<F>(steps: &[ReplayStep], mut apply: F) -> Vec<Vec<LutronEffect>>
where
    F: FnMut(LutronInput) -> Vec<LutronEffect>,
{
    let mut out = Vec::new();
    let mut last_command: Option<LutronCommand> = None;
    for step in steps {
        let input = match step {
            ReplayStep::Input(input) => input.clone(),
            ReplayStep::ReplyToPreviousSend(reply) => LutronInput::CommandReply {
                command: last_command
                    .clone()
                    .expect("a reply step must follow a step that produced a SendLeap effect"),
                reply: reply.clone(),
            },
        };
        let effects = apply(input);
        for effect in &effects {
            if let LutronEffect::SendLeap { command, .. } = effect {
                last_command = Some(command.clone());
            }
        }
        out.push(effects);
    }
    out
}

fn run_script(reducer: &mut LutronReducer, steps: &[ReplayStep]) -> Vec<Vec<LutronEffect>> {
    drive(steps, |input| reducer.reduce(input))
}

/// The exact effect trace every step of [`replay_script`] must produce.
fn golden_trace() -> Vec<Vec<LutronEffect>> {
    let go_to_level = |level: u8| LeapMessage {
        communique_type: CommuniqueType::CreateRequest,
        header: LeapHeader {
            url: "/zone/1/commandprocessor".to_string(),
            client_tag: None,
            status_code: None,
            message_body_type: None,
        },
        body: Some(json!({
            "Command": {
                "CommandType": "GoToLevel",
                "Parameter": [{ "Type": "Level", "Value": level }]
            }
        })),
    };
    vec![
        // Discovery: three zones and one occupancy group.
        vec![
            LutronEffect::MountThing {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                emitted: vec![LutronSchema::Switch, LutronSchema::Brightness],
                accepted: vec![LutronSchema::Switch, LutronSchema::Brightness],
            },
            LutronEffect::MountThing {
                path: "/lutron/area_beta/switch_1".to_string(),
                emitted: vec![LutronSchema::Switch],
                accepted: vec![LutronSchema::Switch],
            },
            LutronEffect::MountThing {
                path: "/lutron/root_lamp".to_string(),
                emitted: vec![LutronSchema::Switch],
                accepted: vec![LutronSchema::Switch],
            },
            LutronEffect::MountThing {
                path: "/lutron/area_alpha/area_alpha_occupancy".to_string(),
                emitted: vec![LutronSchema::Occupancy],
                accepted: vec![],
            },
        ],
        // /zone/status snapshot.
        vec![
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                fact: LutronFact::Brightness(BrightnessState { level: 0.45 }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                fact: LutronFact::Switch(SwitchState { on: true }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/area_beta/switch_1".to_string(),
                fact: LutronFact::Switch(SwitchState { on: true }),
            },
        ],
        // /occupancygroup/status snapshot.
        vec![LutronEffect::EmitFact {
            path: "/lutron/area_alpha/area_alpha_occupancy".to_string(),
            fact: LutronFact::Occupancy(OccupancyState { occupied: true }),
        }],
        // A singular ZoneStatus body.
        vec![
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                fact: LutronFact::Brightness(BrightnessState { level: 0.0 }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                fact: LutronFact::Switch(SwitchState { on: false }),
            },
        ],
        // A ping push frame projects nothing.
        vec![],
        // A /zone/status push frame.
        vec![
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                fact: LutronFact::Brightness(BrightnessState { level: 0.8 }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                fact: LutronFact::Switch(SwitchState { on: true }),
            },
        ],
        // An /occupancygroup/status push frame.
        vec![LutronEffect::EmitFact {
            path: "/lutron/area_alpha/area_alpha_occupancy".to_string(),
            fact: LutronFact::Occupancy(OccupancyState { occupied: false }),
        }],
        // switch@1 on the dimmer.
        vec![LutronEffect::SendLeap {
            message: go_to_level(100),
            command: LutronCommand::Switch {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                kind: ZoneKind::Dimmer,
                on: true,
            },
        }],
        // Its reply, built from the command the SendLeap effect carried.
        vec![LutronEffect::Respond {
            fact: LutronFact::Switch(SwitchState { on: true }),
            caused_facts: vec![LutronFact::Brightness(BrightnessState { level: 1.0 })],
        }],
        // brightness@1 on the dimmer.
        vec![LutronEffect::SendLeap {
            message: go_to_level(25),
            command: LutronCommand::Brightness {
                path: "/lutron/area_alpha/dimmer_1".to_string(),
                leap_level: 25,
            },
        }],
        // Its ExceptionResponse reply, rebuilt from sanitised bridge text.
        vec![LutronEffect::Rejected {
            code: "leap_error".to_string(),
            message: "LEAP request to '/zone/1/commandprocessor' failed: 404 NotFound".to_string(),
        }],
        // An unknown path.
        vec![LutronEffect::Rejected {
            code: "unknown_zone".to_string(),
            message: "no LEAP zone at '/lutron/zone/does-not-exist'".to_string(),
        }],
    ]
}

#[test]
fn deterministic_replay() {
    let script = replay_script();

    let mut first = LutronReducer::new("/lutron", true);
    let mut second = LutronReducer::new("/lutron", true);
    let left = run_script(&mut first, &script);
    let right = run_script(&mut second, &script);
    assert_eq!(left, right, "two independent reducers must agree exactly");
    assert_eq!(first.state(), second.state());

    // The literal free-function algebra matches the in-place reducer at every step.
    let mut threaded = LutronState::new("/lutron", true);
    let mut in_place = LutronReducer::new("/lutron", true);
    let threaded_trace = drive(&script, |input| {
        let expected = in_place.reduce(input.clone());
        let (next, produced) = reduce(threaded.clone(), input);
        assert_eq!(produced, expected, "the free function diverged");
        assert_eq!(&next, in_place.state(), "the threaded state diverged");
        threaded = next;
        expected
    });
    assert_eq!(threaded_trace, left);

    // The whole trace is pinned: every step's effects, in order, as a literal.
    assert_eq!(left, golden_trace());

    // The script is not vacuous: discovery mounts four Things and the wrapped occupancy
    // group's references resolve.
    assert_eq!(
        mounted_paths(&left[0]),
        vec![
            "/lutron/area_alpha/dimmer_1".to_string(),
            "/lutron/area_beta/switch_1".to_string(),
            "/lutron/root_lamp".to_string(),
            "/lutron/area_alpha/area_alpha_occupancy".to_string(),
        ]
    );
    assert_eq!(first.state().mounted_zone_count(), 3);
    assert_eq!(first.state().mounted_occupancy_count(), 1);

    // A ping push produces nothing; the ExceptionResponse reply is the only effect of its input.
    assert!(left[4].is_empty());
    assert_eq!(rejected_code(&left[10]), Some("leap_error"));
    assert_eq!(rejected_code(&left[11]), Some("unknown_zone"));
}

fn path_policy_topology() -> LutronInput {
    LutronInput::Topology {
        areas: areas(json!({
            "Areas": [
                {
                    "href": "/area/0",
                    "Name": "root",
                    "AssociatedZones": [{ "href": "/zone/3" }]
                },
                {
                    "href": "/area/1",
                    "Name": "Area Alpha",
                    "AssociatedZones": [{ "href": "/zone/1" }]
                }
            ]
        })),
        devices: devices(json!({
            "Devices": [
                {
                    "href": "/device/1",
                    "Name": "Dimmer 1",
                    "DeviceType": "WallDimmer",
                    "LocalZones": [{ "href": "/zone/1" }],
                    "AssociatedArea": { "href": "/area/1" }
                }
            ]
        })),
        zones: zones(json!({
            "Zones": [
                {
                    "href": "/zone/1",
                    "Name": "Dimmer 1",
                    "ControlType": "Dimmed",
                    "AssociatedArea": { "href": "/area/1" }
                },
                { "href": "/zone/2", "Name": "Hall Lamp", "ControlType": "Switched" },
                { "href": "/zone/3", "Name": "---", "ControlType": "Switched" },
                {
                    "href": "/zone/4",
                    "Name": "Root Lamp",
                    "ControlType": "Switched",
                    "AssociatedArea": { "href": "/area/0" }
                }
            ]
        })),
        occupancy_groups: groups(json!({
            "OccupancyGroups": [
                {
                    "href": "/occupancygroup/1",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/2" } }]
                },
                {
                    "href": "/occupancygroup/2",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/3" } }]
                },
                {
                    "href": "/occupancygroup/3",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": []
                }
            ]
        })),
    }
}

#[test]
fn friendly_and_canonical_paths() {
    // Friendly paths.
    let mut friendly = LutronReducer::new("/lutron", true);
    let effects = friendly.reduce(path_policy_topology());
    assert_eq!(
        mounted_paths(&effects),
        vec![
            "/lutron/area_alpha/dimmer_1".to_string(),
            "/lutron/hall_lamp".to_string(),
            "/lutron/zone/3".to_string(),
            "/lutron/root_lamp".to_string(),
            // Two groups in one area: the first claims the friendly path, the second falls back
            // to its canonical path, so one path is never mounted twice.
            "/lutron/area_alpha/area_alpha_occupancy".to_string(),
            "/lutron/occupancy/2".to_string(),
        ]
    );
    assert_eq!(
        friendly.state().occupancy_path_for("1"),
        Some("/lutron/area_alpha/area_alpha_occupancy")
    );
    assert_eq!(
        friendly.state().occupancy_path_for("2"),
        Some("/lutron/occupancy/2")
    );
    // A group with no associated sensors is skipped entirely under friendly paths.
    assert_eq!(friendly.state().occupancy_path_for("3"), None);
    assert_eq!(friendly.state().mounted_occupancy_count(), 2);
    // The `root` area never contributes a slug: /zone/4 resolves to the bare name slug.
    assert_eq!(
        friendly.state().zone_path_for("4"),
        Some("/lutron/root_lamp")
    );
    // An empty name slug falls back to the canonical path.
    assert_eq!(friendly.state().zone_path_for("3"), Some("/lutron/zone/3"));
    // A zone with no resolvable area keeps its bare name slug.
    assert_eq!(
        friendly.state().zone_path_for("2"),
        Some("/lutron/hall_lamp")
    );

    // Canonical paths.
    let mut canonical = LutronReducer::new("/lutron", false);
    let effects = canonical.reduce(path_policy_topology());
    assert_eq!(
        mounted_paths(&effects),
        vec![
            "/lutron/zone/1".to_string(),
            "/lutron/zone/2".to_string(),
            "/lutron/zone/3".to_string(),
            "/lutron/zone/4".to_string(),
            "/lutron/occupancy/1".to_string(),
            "/lutron/occupancy/2".to_string(),
            "/lutron/occupancy/3".to_string(),
        ]
    );
    assert_eq!(canonical.state().mounted_occupancy_count(), 3);
    assert_eq!(
        canonical.state().zone_id_for_path("/lutron/zone/1"),
        Some("1")
    );

    // `LutronConfig` delegates to the one source of truth.
    let cfg = LutronConfig::default();
    assert_eq!(cfg.zone_path("1"), zone_path("/lutron", "1"));
    assert_eq!(cfg.occupancy_path("1"), occupancy_path("/lutron", "1"));
    assert_eq!(cfg.zone_path("1"), "/lutron/zone/1");
    assert_eq!(cfg.occupancy_path("1"), "/lutron/occupancy/1");
    assert_eq!(DEFAULT_LEAP_PORT, 8081);
    assert_eq!(slugify_segment("Area Alpha"), "area_alpha");
}

fn adversarial_topology() -> LutronInput {
    let long_id = "a".repeat(129);
    let long_name = "a".repeat(300);
    let mut zones_body = json!({
        "Zones": [
            { "href": "/zone/1", "Name": "", "ControlType": "Dimmed" },
            { "href": "/zone/2", "Name": "Ünïcødé ✨ Lamp", "ControlType": "Switched" },
            {
                "href": "/zone/3",
                "Name": "Lamp",
                "ControlType": "Dimmed",
                "AssociatedArea": { "href": "/area/1" }
            },
            {
                "href": "/zone/4",
                "Name": "Lamp",
                "ControlType": "Switched",
                "AssociatedArea": { "href": "/area/1" }
            },
            { "href": "", "Name": "No Id", "ControlType": "Switched" },
            { "href": "/", "Name": "Slash Id", "ControlType": "Switched" },
            { "href": "/zone/a:b", "Name": "Colon Id", "ControlType": "Dimmed" },
            { "href": "/zone/a b", "Name": "Space Id", "ControlType": "Dimmed" },
            { "href": "/zone/..", "Name": "Dotdot Id", "ControlType": "Dimmed" },
            { "href": "/zone/.", "Name": "Dot Id", "ControlType": "Dimmed" },
            { "href": "/zone/6", "Name": "Lamp\n/bad\u{1b}[31m", "ControlType": "Dimmed" },
            { "href": "/zone/7", "Name": "Seven", "ControlType": "Dimmed" }
        ]
    });
    zones_body["Zones"]
        .as_array_mut()
        .expect("zones array")
        .push(json!({ "href": format!("/zone/{long_id}"), "Name": "Long Id" }));
    zones_body["Zones"]
        .as_array_mut()
        .expect("zones array")
        .push(json!({ "href": "/zone/8", "Name": long_name }));

    LutronInput::Topology {
        areas: areas(json!({
            "Areas": [
                {
                    "href": "/area/1",
                    "Name": "Area Alpha",
                    "AssociatedZones": [{ "href": "/zone/3" }, { "href": "/zone/4" }]
                },
                {
                    "href": "/area/0",
                    "Name": "ROOT",
                    "AssociatedZones": [{ "href": "/zone/2" }]
                }
            ]
        })),
        devices: devices(json!({ "Devices": [] })),
        zones: zones(zones_body),
        occupancy_groups: groups(json!({
            "OccupancyGroups": [
                {
                    "href": "/occupancygroup/5",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/9" } }]
                },
                {
                    "href": "",
                    "Name": "no id",
                    "AssociatedAreas": [],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/9" } }]
                },
                {
                    "href": "/occupancygroup/a:b",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/9" } }]
                },
                {
                    "href": "/occupancygroup/..",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/9" } }]
                }
            ]
        })),
    }
}

#[test]
fn adversarial_inputs_never_panic() {
    let mut reducer = LutronReducer::new("/lutron", true);
    let mounts = reducer.reduce(adversarial_topology());
    let paths = mounted_paths(&mounts);
    assert_eq!(
        paths,
        vec![
            "/lutron/zone/1".to_string(),
            "/lutron/n_c_d_lamp".to_string(),
            "/lutron/area_alpha/lamp".to_string(),
            "/lutron/zone/4".to_string(),
            "/lutron/lamp_bad_31m".to_string(),
            "/lutron/seven".to_string(),
            format!("/lutron/{}", "a".repeat(128)),
            "/lutron/area_alpha/area_alpha_occupancy".to_string(),
        ]
    );
    assert_eq!(reducer.state().mounted_zone_count(), 7);
    assert_eq!(reducer.state().mounted_occupancy_count(), 1);

    // Hostile ids and hostile names still produce only paths the core accepts: every mounted
    // path parses, lives under the owned prefix, and appears exactly once.
    for path in &paths {
        assert!(
            wrath_core::Path::new(path).is_ok(),
            "the reducer mounted a path wrath-core would refuse: {path}"
        );
        assert!(
            path.starts_with("/lutron"),
            "the reducer mounted a path outside the owned prefix: {path}"
        );
    }
    let mut unique = paths.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), paths.len(), "two mounts share one path");

    // Hostile ids never reach the model at all.
    for hostile in ["a:b", "a b", "..", ".", &"a".repeat(129)] {
        assert_eq!(reducer.state().zone_kind(hostile), None, "id {hostile:?}");
        assert_eq!(
            reducer.state().occupancy_path_for(hostile),
            None,
            "id {hostile:?}"
        );
    }

    // Duplicate names in one area: the first zone keeps the friendly path and the second falls
    // back to its canonical path, so both stay mounted and neither shadows the other.
    assert_eq!(
        reducer.state().zone_id_for_path("/lutron/area_alpha/lamp"),
        Some("3")
    );
    assert_eq!(reducer.state().zone_path_for("4"), Some("/lutron/zone/4"));

    // Non-finite and out-of-range levels are rejected before any zone lookup.
    for level in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 1.5] {
        let effects = reducer.reduce(LutronInput::BrightnessRequest {
            path: "/lutron/area_alpha/lamp".to_string(),
            level,
        });
        assert_eq!(
            rejected_code(&effects),
            Some("invalid_level"),
            "level {level}"
        );
    }

    // A switch-only zone refuses brightness; an unknown path refuses everything.
    let effects = reducer.reduce(LutronInput::BrightnessRequest {
        path: "/lutron/n_c_d_lamp".to_string(),
        level: 0.5,
    });
    assert_eq!(rejected_code(&effects), Some("not_dimmable"));

    for path in ["/lutron/zone/404", "", "/", "/lutron/nope"] {
        let effects = reducer.reduce(LutronInput::BrightnessRequest {
            path: path.to_string(),
            level: 0.5,
        });
        assert_eq!(
            rejected_code(&effects),
            Some("unknown_zone"),
            "path {path:?}"
        );
        let effects = reducer.reduce(LutronInput::SwitchRequest {
            path: path.to_string(),
            on: true,
        });
        assert_eq!(
            rejected_code(&effects),
            Some("unknown_zone"),
            "path {path:?}"
        );
    }

    // Every status shape: unknown zones and groups, Unknown/Other occupancy, odd levels.
    let mut effects = reducer.reduce(LutronInput::ZoneStatusBody {
        body: Some(json!({
            "ZoneStatuses": [
                { "Zone": { "href": "/zone/1" }, "Level": 0 },
                { "Zone": { "href": "/zone/1" }, "Level": 100 },
                { "Zone": { "href": "/zone/1" }, "Level": 255 },
                { "Zone": { "href": "/zone/2" }, "SwitchedLevel": "On" },
                { "Zone": { "href": "/zone/2" }, "SwitchedLevel": "Off" },
                { "Zone": { "href": "/zone/2" }, "SwitchedLevel": "weird" },
                { "Zone": { "href": "/zone/404" }, "Level": 50 },
                { "Zone": { "href": "" }, "Level": 50 }
            ]
        })),
    });
    effects.extend(reducer.reduce(LutronInput::OccupancyStatusBody {
        body: Some(json!({
            "OccupancyGroupStatuses": [
                {
                    "OccupancyGroup": { "href": "/occupancygroup/5" },
                    "OccupancyStatus": "Unknown"
                },
                {
                    "OccupancyGroup": { "href": "/occupancygroup/5" },
                    "OccupancyStatus": "Other"
                },
                {
                    "OccupancyGroup": { "href": "/occupancygroup/5" },
                    "OccupancyStatus": "Occupied"
                },
                {
                    "OccupancyGroup": { "href": "/occupancygroup/404" },
                    "OccupancyStatus": "Occupied"
                },
                { "OccupancyGroup": { "href": "" }, "OccupancyStatus": "Occupied" }
            ]
        })),
    }));
    assert_eq!(
        effects,
        vec![
            LutronEffect::EmitFact {
                path: "/lutron/zone/1".to_string(),
                fact: LutronFact::Brightness(BrightnessState { level: 0.0 }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/zone/1".to_string(),
                fact: LutronFact::Switch(SwitchState { on: false }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/zone/1".to_string(),
                fact: LutronFact::Brightness(BrightnessState { level: 1.0 }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/zone/1".to_string(),
                fact: LutronFact::Switch(SwitchState { on: true }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/zone/1".to_string(),
                fact: LutronFact::Brightness(BrightnessState { level: 1.0 }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/zone/1".to_string(),
                fact: LutronFact::Switch(SwitchState { on: true }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/n_c_d_lamp".to_string(),
                fact: LutronFact::Switch(SwitchState { on: true }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/n_c_d_lamp".to_string(),
                fact: LutronFact::Switch(SwitchState { on: false }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/area_alpha_occupancy".to_string(),
                fact: LutronFact::Occupancy(OccupancyState { occupied: false }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/area_alpha_occupancy".to_string(),
                fact: LutronFact::Occupancy(OccupancyState { occupied: false }),
            },
            LutronEffect::EmitFact {
                path: "/lutron/area_alpha/area_alpha_occupancy".to_string(),
                fact: LutronFact::Occupancy(OccupancyState { occupied: true }),
            },
        ]
    );

    // A status body that is null, an empty object or a non-object projects nothing.
    for body in [None, Some(json!({})), Some(json!(5)), Some(json!("nope"))] {
        assert!(reducer
            .reduce(LutronInput::ZoneStatusBody { body: body.clone() })
            .is_empty());
        assert!(reducer
            .reduce(LutronInput::OccupancyStatusBody { body })
            .is_empty());
    }

    // Replies with unusable bodies fall back to the requested state.
    for body in [None, Some(json!({})), Some(json!(7))] {
        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Brightness {
                path: "/lutron/zone/1".to_string(),
                leap_level: 20,
            },
            reply: leap_frame(
                CommuniqueType::UpdateResponse,
                "/zone/1/commandprocessor",
                Some("200 OK"),
                body,
            ),
        });
        assert_eq!(
            effects,
            vec![LutronEffect::Respond {
                fact: LutronFact::Brightness(BrightnessState { level: 0.2 }),
                caused_facts: vec![LutronFact::Switch(SwitchState { on: true })],
            }]
        );
    }

    // An ExceptionResponse and a non-2xx StatusCode are both rejected as leap_error.
    let command = LutronCommand::Switch {
        path: "/lutron/zone/1".to_string(),
        kind: ZoneKind::Dimmer,
        on: true,
    };
    for reply in [
        leap_frame(
            CommuniqueType::ExceptionResponse,
            "/zone/1/commandprocessor",
            Some("404 NotFound"),
            None,
        ),
        leap_frame(
            CommuniqueType::ReadResponse,
            "/zone/1/commandprocessor",
            Some("500 InternalError"),
            None,
        ),
    ] {
        let effects = reducer.reduce(LutronInput::CommandReply {
            command: command.clone(),
            reply,
        });
        assert_eq!(rejected_code(&effects), Some("leap_error"));
    }

    // A push on the ping url, and a push with an unsupported communique type, do nothing.
    assert!(reducer
        .reduce(LutronInput::PushMessage {
            message: leap_frame(
                CommuniqueType::ReadResponse,
                "/server/1/status/ping",
                Some("200 OK"),
                Some(json!({ "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 10 } })),
            ),
        })
        .is_empty());
    assert!(reducer
        .reduce(LutronInput::PushMessage {
            message: leap_frame(
                CommuniqueType::SubscribeResponse,
                "/zone/status",
                Some("200 OK"),
                Some(json!({ "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 10 } })),
            ),
        })
        .is_empty());

    // An empty topology mounts nothing.
    let mut empty = LutronReducer::new("/lutron", true);
    assert!(empty
        .reduce(LutronInput::Topology {
            areas: areas(json!({})),
            devices: devices(json!({})),
            zones: zones(json!({})),
            occupancy_groups: groups(json!({})),
        })
        .is_empty());
    assert_eq!(empty.state().mounted_zone_count(), 0);
    assert_eq!(empty.state().mounted_occupancy_count(), 0);
}

#[test]
fn frame_decoding_is_pure_and_total() {
    let good = json!({
        "CommuniqueType": "ReadResponse",
        "Header": { "Url": "/zone/status", "StatusCode": "200 OK" },
        "Body": { "ZoneStatuses": [] }
    });
    let message = decode_leap_frame(&good).expect("a well-formed frame decodes");
    assert_eq!(message.communique_type, CommuniqueType::ReadResponse);
    assert_eq!(message.header.url, "/zone/status");

    for bad in [
        json!({ "nope": true }),
        json!(5),
        json!("text"),
        json!(null),
        json!([1, 2, 3]),
    ] {
        assert!(
            decode_leap_frame(&bad).is_err(),
            "a malformed frame must be an error, not a panic: {bad}"
        );
    }

    // Decoding never mutates its input and is repeatable: the value still equals the literal it
    // was built from, and decoding it again yields the same message.
    let again = decode_leap_frame(&good).expect("decodes again");
    assert_eq!(message, again);
    assert_eq!(
        good,
        json!({
            "CommuniqueType": "ReadResponse",
            "Header": { "Url": "/zone/status", "StatusCode": "200 OK" },
            "Body": { "ZoneStatuses": [] }
        })
    );
    assert_eq!(message.body.as_ref(), good.get("Body"));
}

/// The canonical `wrath_adapter_sdk` schema every [`LutronSchema`] tag maps to.
///
/// The match is exhaustive on purpose: a new variant fails to compile here, and a swapped
/// mapping fails [`schema_tags_cover_the_three_canonical_schemas`].
fn canonical_schema_name(schema: LutronSchema) -> wrath_adapter_sdk::wrath_core::SchemaName {
    match schema {
        LutronSchema::Switch => schemas::switch(),
        LutronSchema::Brightness => schemas::brightness(),
        LutronSchema::Occupancy => schemas::occupancy(),
    }
}

#[test]
fn schema_tags_cover_the_three_canonical_schemas() {
    assert_eq!(
        canonical_schema_name(LutronSchema::Switch),
        schemas::switch()
    );
    assert_eq!(
        canonical_schema_name(LutronSchema::Brightness),
        schemas::brightness()
    );
    assert_eq!(
        canonical_schema_name(LutronSchema::Occupancy),
        schemas::occupancy()
    );
    // The three canonical names are distinct, so no two tags can collapse onto one schema.
    assert_ne!(schemas::switch(), schemas::brightness());
    assert_ne!(schemas::brightness(), schemas::occupancy());
    assert_ne!(schemas::switch(), schemas::occupancy());
}
