//! Boundary audits for the Govee adapter's pure functional core and imperative shell.
//!
//! `src/codec.rs`, `src/net_policy.rs`, `src/discovery.rs` and `src/schemas.rs` are the security
//! and reasoning boundary: they turn an untrusted datagram into Totem paths, schemas, facts and
//! outbound commands. They must therefore be functions from values to values and nothing else.
//! `src/adapter.rs` is the only place effects happen, and it must not hold a second copy of the
//! Govee model or encode a datagram itself.
//!
//! These tests are textual (so a future edit cannot quietly reintroduce an effect or a second
//! encoder) plus behavioural (replay, determinism and adversarial inputs).

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_govee::codec::{
    decode_datagram, encode_command, GoveeCodec, GoveeCommand, GoveeDatagram, GoveeEffect,
    GoveeInput, GoveeScanReply, GoveeStatus, Rgb,
};
use totem_adapter_govee::net_policy::GoveeEndpoint;

/// Every module that must stay a pure function of its arguments.
const PURE_MODULES: &[&str] = &[
    "src/codec.rs",
    "src/discovery.rs",
    "src/net_policy.rs",
    "src/schemas.rs",
];

/// The complete set of `use` roots permitted in the pure modules.
///
/// `std` is allowed as a root because a pure function may still use `std::collections`,
/// `std::fmt` and `std::error`; the denylist below removes every `std` module that could reach a
/// clock, a socket, a lock, a task or the environment.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate",
    "std",
    "serde",
    "serde_json",
    "totem_adapter_sdk",
    "totem_core",
];

/// Tokens forbidden everywhere in a pure module, comments and doc comments included.
const PURE_FORBIDDEN: &[&str] = &[
    "tokio",
    "parking_lot",
    "tracing",
    "chrono",
    "std::fs",
    "std::net",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "std::cell",
    "std::path",
    "std::os",
    "std::backtrace",
    "std::panic",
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
    "HashMap",
    "HashSet",
    "RandomState",
    "rand::",
    "uuid::",
    "url::",
    "Instant",
    "SystemTime",
    "sleep",
    "async",
    "await",
    "unsafe",
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
    "include!",
    "#[path",
    "todo!",
    "unimplemented!",
];

/// Tokens that would let the production code of the codec or net policy abort the process.
const PURE_PANIC_FORBIDDEN: &[&str] = &[
    "unwrap(",
    "expect(",
    "panic!",
    "unreachable!",
    "todo!",
    "unimplemented!",
    "assert!",
    "assert_eq!",
    "assert_ne!",
    "unwrap_err(",
    "expect_err(",
];

/// Tokens that would mean `src/codec.rs` reached past the pure core into the bus.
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

/// Tokens that would mean `src/adapter.rs` encodes or interprets a datagram itself instead of
/// delegating to the pure core.
const SHELL_FORBIDDEN: &[&str] = &[
    "GoveeCommand",
    "GoveeStatus",
    "GoveeScanReply",
    "encode_command",
    "serde_json",
    "json!",
    "colorTemInKelvin",
    "account_topic",
];

/// Tokens that would mean `src/adapter.rs` keeps a second copy of the projection or builds a
/// path itself.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "BTreeMap",
    "BTreeSet",
    "slugify",
    "Schema::new",
    "fn facts(",
    "fn rgb_to_hs",
];

/// The functions the pure core's production region must actually define.
const PURE_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn reduce",
    "fn apply",
    "fn scan_reply",
    "fn status_reply",
    "fn command_reply",
    "fn plan_command",
    "fn poll_tick",
    "fn forget",
    "fn encode_command",
    "fn decode_datagram",
];

/// The clippy lints `src/lib.rs` must deny on the `codec` module declaration.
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

fn dependencies_block(manifest: &str) -> String {
    let start = manifest
        .find("[dependencies]")
        .expect("Cargo.toml must declare a [dependencies] section");
    let rest = &manifest[start + "[dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    rest[..end].to_string()
}

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "parking_lot",
    "serde",
    "serde_json",
    "tokio",
    "totem-adapter-sdk",
    "totem-core",
    "tracing",
];

/// Crates that must never appear in `[dependencies]`.
const FORBIDDEN_DEPENDENCIES: &[&str] = &["axum", "reqwest", "hyper", "totem-adapter-vault"];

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
/// Accepted: loopback, RFC 1918 private ranges, the RFC 5737 documentation ranges, link-local,
/// the unspecified bind address and the IPv4 multicast range. Everything globally routable is
/// rejected.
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
    let documentation = (*a == 192 && *b == 0 && *c == 2)
        || (*a == 198 && *b == 51 && *c == 100)
        || (*a == 203 && *b == 0 && *c == 113);
    let link_local = *a == 169 && *b == 254;
    let multicast = (224..=239).contains(a);
    let unspecified = *a == 0 && *b == 0 && *c == 0;
    loopback || rfc1918 || documentation || link_local || multicast || unspecified
}

const DEVICE: &str = "AA:BB:CC:DD:EE:FF";

fn endpoint() -> GoveeEndpoint {
    GoveeEndpoint::new("192.168.1.44", 4002)
}

fn scan_input() -> GoveeInput {
    GoveeInput::ScanReply {
        endpoint: endpoint(),
        reply: GoveeScanReply {
            ip: "192.168.1.44".to_string(),
            device: DEVICE.to_string(),
            sku: "H6159".to_string(),
            ble_version_hard: "3.01.01".to_string(),
            wifi_version_soft: "1.00.00".to_string(),
        },
    }
}

fn status_input() -> GoveeInput {
    GoveeInput::StatusReply {
        endpoint: endpoint(),
        status: GoveeStatus::new(true, 50, Rgb::new(255, 0, 0), 4000),
    }
}

fn mounted_codec() -> GoveeCodec {
    let mut codec = GoveeCodec::new("/govee", 4003);
    codec.reduce(scan_input());
    codec.reduce(status_input());
    codec
}

#[test]
fn every_pure_module_imports_only_from_the_allowlist() {
    let mut audited_imports = 0usize;
    for module in PURE_MODULES {
        let source = read(module);
        for (line, statement) in use_statements(&source) {
            audited_imports += 1;
            assert!(
                root_allowed(&statement, PURE_ALLOWED_USE_ROOTS),
                "{module}:{line} imports {statement:?}, which is outside the pure allowlist"
            );
        }
    }
    assert!(
        audited_imports >= PURE_MODULES.len(),
        "the import audit must see real use statements, saw {audited_imports}"
    );
}

#[test]
fn pure_modules_contain_no_effects_anywhere() {
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(module, &all_lines(&source), PURE_FORBIDDEN);
    }
}

#[test]
fn pure_production_code_cannot_abort_the_process() {
    for module in ["src/codec.rs", "src/net_policy.rs", "src/discovery.rs"] {
        let source = read(module);
        assert_absent(
            module,
            &production_code_lines(&source),
            PURE_PANIC_FORBIDDEN,
        );
    }
}

#[test]
fn the_codec_never_reaches_past_the_pure_core_into_the_bus() {
    let source = read("src/codec.rs");
    assert_absent("src/codec.rs", &all_lines(&source), PURE_BUS_FORBIDDEN);
}

#[test]
fn pure_modules_define_the_functions_the_audit_expects() {
    let source = read("src/codec.rs");
    for needle in PURE_REQUIRED_FUNCTIONS {
        assert!(
            source.contains(needle),
            "src/codec.rs must define `{needle}`"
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
fn the_shell_is_the_only_module_that_may_hold_effects() {
    let files = rust_sources_in("src");
    for module in PURE_MODULES {
        assert!(
            files.iter().any(|(name, _)| name == module),
            "expected {module}"
        );
    }
    for (label, _) in &files {
        let allowed = label == "src/lib.rs"
            || label == "src/adapter.rs"
            || PURE_MODULES.contains(&label.as_str());
        assert!(
            allowed,
            "{label} is neither the crate root, the shell nor a declared pure module; \
             a new module must be added to PURE_MODULES or justified here"
        );
    }

    let shell = read("src/adapter.rs");
    assert!(
        shell.contains("tokio::net"),
        "the shell is expected to own the sockets"
    );
}

#[test]
fn shell_does_not_encode_or_interpret_datagrams_itself() {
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
fn shell_actually_drives_the_pure_codec() {
    let source = read("src/adapter.rs");
    for needle in [
        "GoveeCodec::new",
        "shell.reduce(",
        "GoveeInput::CommandReply",
        "GoveeInput::CommandFailed",
        "decode_datagram",
        "GoveeDatagram::Status",
        "GoveeInput::ScanReply",
    ] {
        assert!(
            source.contains(needle),
            "src/adapter.rs must drive the pure core through `{needle}`"
        );
    }
}

#[test]
fn dependencies_hold_no_http_client_server_or_vault() {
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
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_name, _)) = trimmed.split_once('=') else {
            continue;
        };
        let name = raw_name.trim().split('.').next().unwrap_or(raw_name).trim();
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name),
            "Cargo.toml declares an unexpected dependency {name:?}"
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
                "{name} must not contain {needle:?}: the Govee LAN protocol has no credential"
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
fn source_hard_codes_no_public_ipv4_literal() {
    for (label, source) in rust_sources_in("src") {
        for (number, line) in all_lines(&source) {
            for literal in dotted_quads(line) {
                assert!(
                    is_safe_ipv4(&literal),
                    "{label}:{number} hard-codes the IPv4 literal {literal:?}, which is neither \
                     loopback, RFC 1918 private, RFC 5737 documentation, link-local, unspecified \
                     nor multicast:\n    {}",
                    line.trim()
                );
            }
        }
    }
}

#[test]
fn reducers_are_deterministic_and_replay_to_the_same_effects() {
    let state = mounted_codec();
    let first = state
        .state()
        .clone()
        .devices()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(first, vec![DEVICE.to_string()]);

    let input = GoveeInput::TurnRequest {
        path: "/govee/h6159-aa-bb-cc-dd-ee-ff".to_string(),
        on: false,
    };
    let (left_state, left) = totem_adapter_govee::codec::reduce(state.state(), input.clone());
    let (right_state, right) = totem_adapter_govee::codec::reduce(state.state(), input);
    assert_eq!(left, right);
    assert_eq!(left_state, right_state);
    assert_eq!(left.len(), 2, "command plus status query");
}

#[test]
fn a_recorded_scan_and_status_replay_to_the_same_mount_and_facts() {
    let replay = || {
        let mut codec = GoveeCodec::new("/govee", 4003);
        let mut effects = codec.reduce(scan_input());
        effects.extend(codec.reduce(status_input()));
        effects
    };
    let first = replay();
    let second = replay();
    assert_eq!(first, second);
    assert!(first
        .iter()
        .any(|effect| matches!(effect, GoveeEffect::MountThing { .. })));
    assert!(first
        .iter()
        .any(|effect| matches!(effect, GoveeEffect::EmitFact { .. })));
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
            let _ = decode_datagram(&bytes);
        }
    }

    // Structured but hostile documents: a valid envelope with lying fields.
    for document in [
        r#"{"msg":{"cmd":"devStatus","data":{"onOff":"yes","brightness":50}}}"#,
        r#"{"msg":{"cmd":"devStatus","data":{"onOff":1,"brightness":50,"color":"red"}}}"#,
        r#"{"msg":{"cmd":"scan","data":{"device":123}}}"#,
        r#"{"msg":{"cmd":"scan","data":{"device":"A","ip":"192.168.1.1","sku":null}}}"#,
        r#"{"msg":{"cmd":42,"data":{}}}"#,
        r#"{"msg":"not an object"}"#,
    ] {
        let _ = decode_datagram(document.as_bytes());
    }
}

#[test]
fn every_command_encodes_to_valid_json_with_the_envelope() {
    let commands = [
        GoveeCommand::Scan,
        GoveeCommand::DevStatus,
        GoveeCommand::Turn { on: true },
        GoveeCommand::Brightness { value: 1 },
        GoveeCommand::ColorWc {
            color: Rgb::BLACK,
            color_tem_kelvin: 4000,
        },
    ];
    for command in commands {
        let bytes = encode_command(&command).expect("encodes");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(value["msg"]["cmd"], command.name());
    }
}

#[test]
fn an_unknown_command_decodes_to_unknown() {
    let body = br#"{"msg":{"cmd":"newFirmwareFeature","data":{}}}"#;
    assert_eq!(
        decode_datagram(body).expect("decodes"),
        GoveeDatagram::Unknown
    );
}
