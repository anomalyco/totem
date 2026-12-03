//! Boundary audits for the Frigate/Reolink adapter's pure functional core and imperative shell.
//!
//! `src/wire.rs`, `src/net_policy.rs`, `src/http.rs`, `src/frigate.rs`, `src/reolink.rs`,
//! `src/credential.rs`, `src/pure_codec.rs` and `src/discovery.rs` are the security and
//! reasoning boundary: they turn untrusted device bytes into Totem paths, schemas, facts and
//! outbound requests. They must therefore be functions from values to values and nothing else.
//! `src/adapter.rs` and `src/transport.rs` are the only places effects happen, and they must not
//! hold a second copy of the model or interpret a document themselves.
//!
//! These tests are textual (so a future edit cannot quietly reintroduce an effect or a second
//! decoder) plus behavioural (replay, determinism and adversarial inputs).

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_frigate::credential::{parse_sealed_secret, CredentialKind};
use totem_adapter_frigate::frigate::{
    decode_mqtt, parse_config, parse_events, parse_mqtt_event, parse_stats, parse_topic,
};
use totem_adapter_frigate::http::{encode_request, parse_response};
use totem_adapter_frigate::net_policy::is_local_host;
use totem_adapter_frigate::pure_codec::{
    is_valid_secret_handle, reduce, slugify_segment, FrigateEffect, FrigateInput, FrigatePolicy,
    FrigateReducer, FrigateState,
};
use totem_adapter_frigate::reolink::{is_auth_failure, parse_login_response, parse_poll_response};
use totem_adapter_frigate::wire::{RequestPurpose, WireRequest};

/// The pure modules, in the order they are audited.
const PURE_MODULES: &[&str] = &[
    "src/wire.rs",
    "src/net_policy.rs",
    "src/http.rs",
    "src/frigate.rs",
    "src/reolink.rs",
    "src/credential.rs",
    "src/pure_codec.rs",
    "src/discovery.rs",
];

/// The shell modules.
const SHELL_MODULES: &[&str] = &["src/adapter.rs", "src/transport.rs"];

/// The complete set of `use` roots permitted in each pure module's production code.
const PURE_ALLOWED_USE_ROOTS: &[(&str, &[&str])] = &[
    ("src/wire.rs", &["std::fmt", "thiserror"]),
    ("src/net_policy.rs", &["std::fmt"]),
    ("src/http.rs", &["crate::wire", "thiserror"]),
    (
        "src/frigate.rs",
        &["crate::wire", "serde_json", "std::fmt", "thiserror"],
    ),
    (
        "src/reolink.rs",
        &[
            "crate::wire",
            "serde_json",
            "thiserror",
            "totem_adapter_camera::schemas",
        ],
    ),
    ("src/credential.rs", &["serde_json", "std::fmt"]),
    (
        "src/pure_codec.rs",
        &[
            "crate::frigate",
            "crate::reolink",
            "crate::schemas",
            "crate::wire",
            "chrono",
            "std::collections",
            "std::fmt",
            "thiserror",
            "totem_adapter_camera::schemas",
            "totem_adapter_vault::secret",
            "uuid",
        ],
    ),
    (
        "src/discovery.rs",
        &["serde", "serde_json", "std::collections"],
    ),
];

/// Tokens forbidden on **every** line of the pure modules, comments and doc comments included,
/// so a comment can never quietly advertise an effect the code is not allowed to have.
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

/// Tokens that would mean the shell builds or decodes a document itself instead of delegating.
///
/// The session and credential seam is deliberately **not** in this list: the shell calls
/// `parse_login_response`, `is_auth_failure`, `login_body`, `with_token`, `login_request` and
/// `parse_sealed_secret`, which are pure functions of their arguments. What the shell must never
/// do is *implement* a decoder or *compose* a document, so the JSON-construction tokens and every
/// document decoder are forbidden here.
const SHELL_FORBIDDEN: &[&str] = &[
    "json!",
    "serde_json",
    "from_str::<",
    "from_slice::<",
    "BTreeMap",
    "BTreeSet",
    "HashMap",
    "slugify",
    "normalize_box",
    "frigate_kind",
    "ai_kind",
    "parse_config",
    "parse_stats",
    "parse_events",
    "parse_event_object",
    "parse_poll_response",
    "decode_mqtt",
    "parse_topic",
    "latest_snapshot_path",
    "snapshot_query",
    "deterministic_uuid",
    "UNSCORED_DETECTION_CONFIDENCE",
    "Detection {",
    "CameraSnapshot {",
    "MotionEvent {",
    "Availability {",
    "Schema::new",
];

/// Tokens that would mean the shell keeps a second copy of the projection.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "struct FrigateState",
    "struct CameraTrack",
    "struct EventMemo",
    "struct SnapshotKey",
    "struct FrigatePolicy",
    "fn reduce",
    "fn plan_poll",
    "fn apply_config",
    "fn apply_stats",
    "fn apply_events",
    "fn apply_reolink",
    "fn apply_mqtt",
    "fn apply_event",
    "fn apply_count",
    "fn apply_alarm",
    "fn upsert_camera",
    "fn assign_camera_path",
    "fn emit_motion",
    "fn emit_detection",
    "fn emit_ring",
    "fn emit_snapshot",
    "fn normalize_box",
    "fn slugify_segment",
    "fn deterministic_uuid",
];

/// The functions the pure decision layer's production region must actually define.
const PURE_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn reduce",
    "fn plan_poll",
    "fn apply_config",
    "fn apply_stats",
    "fn apply_events",
    "fn apply_reolink",
    "fn apply_mqtt",
    "fn apply_event",
    "fn apply_count",
    "fn apply_alarm",
    "fn upsert_camera",
    "fn assign_camera_path",
    "fn emit_motion",
    "fn emit_detection",
    "fn emit_ring",
    "fn emit_snapshot",
    "fn ensure_source",
    "fn source_ok",
    "fn source_failed",
    "fn forget",
    "fn mount",
    "fn diagnostic",
    "fn camera_schemas",
    "fn snapshot_for",
    "fn bounded_diagnostic",
    "fn short_id",
    "fn slugify_segment",
    "fn timestamp",
    "fn deterministic_uuid",
    "fn normalize_box",
    "fn frigate_kind",
    "fn is_valid_owned_prefix",
    "fn is_valid_secret_handle",
    "fn is_valid_topic_prefix",
];

/// The functions each codec's production region must actually define.
const CODEC_REQUIRED_FUNCTIONS: &[(&str, &[&str])] = &[
    (
        "src/wire.rs",
        &[
            "fn target",
            "fn validate",
            "fn percent_encode",
            "fn is_valid_path",
            "fn is_valid_query_part",
            "fn is_valid_header_part",
        ],
    ),
    (
        "src/net_policy.rs",
        &[
            "fn classify_host",
            "fn is_local_host",
            "fn validate_port",
            "fn parse_ipv4_octets",
            "fn is_lan_ipv4_octets",
            "fn is_lan_ipv6",
            "fn is_safe_dns_label",
        ],
    ),
    (
        "src/http.rs",
        &[
            "fn encode_request",
            "fn parse_response",
            "fn decode_chunked",
            "fn find_subsequence",
            "fn header_value",
            "fn is_valid_host_header",
        ],
    ),
    (
        "src/frigate.rs",
        &[
            "fn parse_config",
            "fn parse_stats",
            "fn parse_events",
            "fn parse_event_object",
            "fn parse_mqtt_event",
            "fn parse_topic",
            "fn decode_mqtt",
            "fn config_request",
            "fn stats_request",
            "fn events_request",
            "fn latest_snapshot_path",
            "fn is_safe_id",
            "fn is_reserved_topic_segment",
        ],
    ),
    (
        "src/reolink.rs",
        &[
            "fn parse_poll_response",
            "fn parse_login_response",
            "fn is_auth_failure",
            "fn login_body",
            "fn login_request",
            "fn poll_request",
            "fn snap_request",
            "fn snapshot_query",
            "fn with_token",
            "fn parse_ai_classes",
            "fn ai_kind",
            "fn is_safe_token",
            "fn parse_device",
            "fn alarm_state",
        ],
    ),
    (
        "src/credential.rs",
        &["fn parse_sealed_secret", "fn bounded_field"],
    ),
    (
        "src/discovery.rs",
        &[
            "fn frigate_discovery_rules",
            "fn frigate_discovery_rules_json",
            "fn rule",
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
];

/// Personal absolute path prefixes that must never appear in this public repository.
///
/// Built from fragments so this audit file does not itself contain the literal it forbids.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

/// Substrings that would mean key material was committed.
const KEY_MATERIAL_FORBIDDEN: &[&str] = &[
    "PRIVATE KEY",
    "BEGIN RSA",
    "BEGIN EC",
    "BEGIN OPENSSH",
    "BEGIN PGP",
];

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "chrono",
    "parking_lot",
    "serde",
    "serde_json",
    "thiserror",
    "tokio",
    "totem-adapter-camera",
    "totem-adapter-sdk",
    "totem-adapter-vault",
    "totem-core",
    "tracing",
    "uuid",
];

/// Crates that must never appear in `[dependencies]` or `[dev-dependencies]`.
///
/// This adapter owns a real transport, so `tokio`, `parking_lot` and `tracing` are legitimate.
/// What must never appear is an HTTP client, a server, an MQTT client or a WebSocket client:
/// the framing is hand-written and bounded on purpose, and MQTT is a seam rather than a client.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "axum",
    "reqwest",
    "hyper",
    "rumqttc",
    "tokio-tungstenite",
    "tokio-stream",
    "tower",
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
        .map(|(index, line)| (index + 1, line))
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

/// Returns `true` for an address that cannot identify a person or a real public host.
///
/// Accepted: loopback, RFC 1918 private ranges, RFC 3927 link-local (a local-device adapter must
/// be able to name a link-local camera) and the RFC 5737 documentation ranges.
fn is_safe_ipv4(literal: &str) -> bool {
    let octets: Vec<u16> = literal
        .split('.')
        .filter_map(|part| part.parse::<u16>().ok())
        .collect();
    let [a, b, c, _] = octets.as_slice() else {
        return false;
    };
    let loopback = *a == 127;
    let rfc1918 = *a == 10 || (*a == 172 && (16..=31).contains(b)) || (*a == 192 && *b == 168);
    let link_local = *a == 169 && *b == 254;
    let documentation = (*a == 192 && *b == 0 && *c == 2)
        || (*a == 198 && *b == 51 && *c == 100)
        || (*a == 203 && *b == 0 && *c == 113);
    loopback || rfc1918 || link_local || documentation
}

fn manifest_block(manifest: &str, header: &str) -> String {
    let start = manifest
        .find(header)
        .unwrap_or_else(|| panic!("Cargo.toml must declare a {header} section"));
    let rest = &manifest[start + header.len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    rest[..end].to_string()
}

#[test]
fn pure_modules_import_nothing_effectful() {
    let mut audited = 0usize;
    for (name, allowed) in PURE_ALLOWED_USE_ROOTS {
        let source = read(name);
        for (line, statement) in use_statements(&source) {
            audited += 1;
            assert!(
                root_allowed(&statement, allowed),
                "{name}:{line} imports {statement:?}, which is outside the allowed roots {allowed:?}"
            );
        }
    }
    assert!(
        audited >= PURE_MODULES.len(),
        "the import audit must see real `use` statements, saw {audited}"
    );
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
fn every_source_file_is_either_the_crate_root_a_descriptor_module_or_declared() {
    let files = rust_sources_in("src");
    for (label, _) in &files {
        let allowed = label == "src/lib.rs"
            || label == "src/schemas.rs"
            || PURE_MODULES.contains(&label.as_str())
            || SHELL_MODULES.contains(&label.as_str());
        assert!(
            allowed,
            "{label} is neither the crate root, the descriptor module, a declared pure module \
             nor a declared shell module; a new module must be added to PURE_MODULES or \
             SHELL_MODULES"
        );
    }
    for module in PURE_MODULES.iter().chain(SHELL_MODULES.iter()) {
        assert!(
            files.iter().any(|(name, _)| name == module),
            "expected {module}"
        );
    }
}

#[test]
fn shell_does_not_decode_or_compose_a_document_itself() {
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
        "FrigateReducer::new",
        "shell.step(",
        "FrigateInput::PollTick",
        "FrigateInput::FrigateConfigBody",
        "FrigateInput::FrigateStatsBody",
        "FrigateInput::FrigateEventsBody",
        "FrigateInput::ReolinkBody",
        "FrigateInput::MqttMessage",
        "FrigateInput::Failure",
        "FrigateInput::Forget",
        "FrigateEffect::MountThing",
        "FrigateEffect::EmitFact",
        "FrigateEffect::SendRequest",
        "FrigateEffect::Diagnostic",
    ] {
        assert!(
            source.contains(needle),
            "src/adapter.rs must drive the pure core through `{needle}`"
        );
    }
}

#[test]
fn shell_owns_the_socket_and_the_credential_seam() {
    let transport = read("src/transport.rs");
    for needle in [
        "tokio::net::TcpStream",
        "ip_in_cidrs",
        "parse_sealed_secret",
        "parse_login_response",
        "login_body",
        "with_token",
    ] {
        assert!(
            transport.contains(needle),
            "src/transport.rs must own `{needle}`"
        );
    }
}

#[test]
fn dependencies_hold_no_http_client_server_or_mqtt_client() {
    let manifest = read("Cargo.toml");
    assert!(
        !manifest.contains("[target.") && !manifest.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );

    for header in ["[dependencies]", "[dev-dependencies]"] {
        let block = manifest_block(&manifest, header);
        let lower = block.to_ascii_lowercase();
        for needle in FORBIDDEN_DEPENDENCIES {
            assert!(
                !lower.contains(needle),
                "Cargo.toml {header} must not contain {needle:?}:\n{block}"
            );
        }
        for line in block.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
                continue;
            }
            let Some((raw_name, _)) = trimmed.split_once('=') else {
                continue;
            };
            let name = raw_name.trim().split('.').next().unwrap_or(raw_name).trim();
            assert!(
                ALLOWED_DEPENDENCIES.contains(&name),
                "Cargo.toml {header} declares an unexpected dependency {name:?}"
            );
        }
    }
}

#[test]
fn no_source_file_contains_a_personal_path_or_key_material() {
    for (name, source) in rust_sources_in("src") {
        for prefix in PERSONAL_PATH_PREFIXES {
            assert!(
                !source.contains(prefix),
                "{name} must not contain a personal path prefix"
            );
        }
        for needle in KEY_MATERIAL_FORBIDDEN {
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
fn production_code_hard_codes_no_non_documentation_ipv4_literal() {
    for (name, source) in rust_sources_in("src") {
        for (number, line) in production_code_lines(&source) {
            for literal in dotted_quads(line) {
                assert!(
                    is_safe_ipv4(&literal),
                    "{name}:{number} hard-codes the IPv4 literal {literal:?}, which is neither \
                     loopback, RFC 1918 private, RFC 3927 link-local nor an RFC 5737 \
                     documentation address:\n    {}",
                    line.trim()
                );
            }
        }
    }
}

#[test]
fn every_fuzzed_document_decodes_or_errors_without_panicking() {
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
            let _ = parse_config(&bytes);
            let _ = parse_stats(&bytes);
            let _ = parse_events(&bytes);
            let _ = parse_mqtt_event(&bytes);
            let _ = parse_poll_response(&bytes);
            let _ = parse_login_response(&bytes);
            let _ = is_auth_failure(&bytes);
            let _ = parse_response(&bytes);
            let _ = decode_mqtt("frigate", "frigate/events", &bytes);
            let _ = decode_mqtt("frigate", "frigate/front_door/motion", &bytes);
            let _ = decode_mqtt("frigate", "frigate/front_door/person", &bytes);
            let _ = parse_sealed_secret(
                std::str::from_utf8(&bytes).unwrap_or(""),
                CredentialKind::BearerToken,
            );
            let _ = parse_sealed_secret(
                std::str::from_utf8(&bytes).unwrap_or(""),
                CredentialKind::UserPassword,
            );
            let _ = slugify_segment(std::str::from_utf8(&bytes).unwrap_or(""));
            let _ = parse_topic("frigate", std::str::from_utf8(&bytes).unwrap_or(""));
            let _ = is_local_host(std::str::from_utf8(&bytes).unwrap_or(""));
        }
    }

    // Structured but hostile documents: valid JSON with lying shapes.
    for hostile in [
        br#"{"cameras":[]}"#.to_vec(),
        br#"{"cameras":{"a":{"detect":{"width":999999999}}}}"#.to_vec(),
        br#"{"cameras":{"a":{"detect":{"width":-1}}}}"#.to_vec(),
        br#"[{"id":1,"camera":2,"label":3}]"#.to_vec(),
        br#"[{"id":"e","camera":"c","label":"person","box":[1,2,3]}]"#.to_vec(),
        br#"[{"id":"e","camera":"c","label":"person","box":[1,2,3,4,5]}]"#.to_vec(),
        br#"[{"cmd":"GetEvents","code":0,"value":[]}]"#.to_vec(),
        br#"[{"cmd":"GetAiState","code":0,"value":{"people":"yes"}}]"#.to_vec(),
        br#"{"type":"new"}"#.to_vec(),
    ] {
        let _ = parse_config(&hostile);
        let _ = parse_stats(&hostile);
        let _ = parse_events(&hostile);
        let _ = parse_mqtt_event(&hostile);
        let _ = parse_poll_response(&hostile);
        let _ = parse_login_response(&hostile);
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

        let mut reducer = FrigateReducer::new(FrigatePolicy::new("/frigate"));
        let body = format!(
            r#"{{"cameras":{{"camera-1":{{"friendly_name":{}}}}}}}"#,
            serde_json::to_string(hostile).expect("json")
        );
        reducer.reduce(FrigateInput::FrigateConfigBody {
            body: body.into_bytes(),
            at_ms: 1_000,
        });
        let path = reducer
            .state()
            .path_for_camera("camera-1")
            .unwrap_or_else(|| panic!("a path must exist for {hostile:?}"))
            .to_string();
        assert!(
            path.starts_with("/frigate/cameras/"),
            "prefix kept for {hostile:?}"
        );
        assert!(!path.contains(".."), "no traversal for {hostile:?}");
        assert!(!path.contains("//"), "no empty segment for {hostile:?}");
    }
}

#[test]
fn hostile_hosts_never_become_a_device_destination() {
    for hostile in [
        "8.8.8.8",
        "1.1.1.1",
        "203.0.113.9",
        "192.168.7.42.7",
        "192.168.7",
        "192.168.7.256",
        "example.invalid",
        "frigate.local.evil.example",
        "metadata.google.internal",
        "",
        "169.254.1.1 ",
        "192.168.1.1:5000",
        "http://192.168.1.1",
        "user@192.168.1.1",
        "192.168.1.1\r\nX: 1",
    ] {
        assert!(
            !is_local_host(hostile),
            "{hostile:?} must not count as a local device address"
        );
    }
    assert!(is_local_host("192.168.7.42"));
    assert!(is_local_host("127.0.0.1"));
    assert!(is_local_host("frigate.local"));
    assert!(is_local_host("169.254.4.5"));
}

#[test]
fn a_secret_handle_that_is_not_a_vault_reference_is_refused() {
    for hostile in [
        "",
        "hunter2",
        "secret://",
        "secret://bad name",
        "secret://a/../b",
        "secret://a//b",
        "token",
    ] {
        assert!(
            !is_valid_secret_handle(hostile),
            "{hostile:?} must not count as a vault handle"
        );
    }
    assert!(is_valid_secret_handle("secret://frigate/token"));
}

#[test]
fn a_request_can_never_carry_a_second_origin() {
    let base = WireRequest::get(RequestPurpose::FrigateConfig, "/api/config");
    assert!(encode_request("192.168.0.20", &base).is_ok());

    for hostile in [
        "http://evil.example/api/config",
        "//evil.example/api/config",
        "/api/../secret",
        "/api/config?x=1",
        "/api/config#frag",
        "/api/config\r\nX: 1",
    ] {
        let request = WireRequest::get(RequestPurpose::FrigateConfig, hostile);
        assert!(
            encode_request("192.168.0.20", &request).is_err(),
            "{hostile:?} must be refused"
        );
    }
}

#[test]
fn replaying_a_recorded_session_is_deterministic() {
    let policy = FrigatePolicy::new("/frigate");
    let inputs = vec![
        FrigateInput::PollTick { at_ms: 1_000 },
        FrigateInput::FrigateConfigBody {
            body: br#"{"cameras":{"front_door":{"detect":{"width":1000,"height":1000}}}}"#.to_vec(),
            at_ms: 2_000,
        },
        FrigateInput::FrigateStatsBody {
            body: br#"{"cameras":{"front_door":{"detection_fps":5.0}}}"#.to_vec(),
            at_ms: 3_000,
        },
        FrigateInput::FrigateEventsBody {
            body: br#"[{"id":"e1","camera":"front_door","label":"person","score":0.8,
                "box":[100,200,400,600],"current_zones":["driveway"],"start_time":1700000000.0}]"#
                .to_vec(),
            at_ms: 4_000,
        },
        FrigateInput::MqttMessage {
            topic: "frigate/front_door/motion".to_string(),
            payload: b"ON".to_vec(),
            at_ms: 5_000,
        },
        FrigateInput::MqttMessage {
            topic: "frigate/front_door/person".to_string(),
            payload: b"1".to_vec(),
            at_ms: 5_500,
        },
        FrigateInput::Failure {
            purpose: Some(RequestPurpose::FrigateEvents),
            kind: totem_adapter_frigate::pure_codec::FailureKind::Timeout,
            at_ms: 6_000,
        },
        FrigateInput::PollTick { at_ms: 7_000 },
    ];

    let mut first = FrigateReducer::new(policy.clone());
    let mut second = FrigateReducer::new(policy);
    for input in inputs {
        let left = first.reduce(input.clone());
        let right = second.reduce(input);
        assert_eq!(left, right);
    }
    assert_eq!(first.state(), second.state());
}

#[test]
fn reducing_never_mutates_the_state_it_was_given() {
    let policy = FrigatePolicy::new("/frigate");
    let state = FrigateState::new(&policy);
    let snapshot = state.clone();
    let (next, _effects) = reduce(
        &state,
        &policy,
        FrigateInput::FrigateConfigBody {
            body: br#"{"cameras":{"front_door":{}}}"#.to_vec(),
            at_ms: 1_000,
        },
    );
    assert_eq!(state, snapshot, "the input state is a value, not a place");
    assert_ne!(next, snapshot, "the returned state reflects the input");
}

#[test]
fn no_effect_ever_carries_a_credential_or_a_body_it_did_not_build() {
    let policy = FrigatePolicy::new("/frigate");
    let mut reducer = FrigateReducer::new(policy);
    let effects = reducer.reduce(FrigateInput::PollTick { at_ms: 1_000 });
    for effect in &effects {
        if let FrigateEffect::SendRequest { request } = effect {
            assert!(request.validate().is_ok());
            for (name, _) in &request.headers {
                assert!(
                    !name.eq_ignore_ascii_case("authorization")
                        && !name.eq_ignore_ascii_case("cookie"),
                    "a planned request must never carry a credential header"
                );
            }
            assert!(
                !request.query.iter().any(|(name, _)| name == "token"),
                "a planned request must never carry a session token"
            );
        }
    }
}
