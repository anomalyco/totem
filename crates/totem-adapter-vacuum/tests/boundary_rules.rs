//! Boundary audits for the vacuum adapter.
//!
//! These tests walk `src/` (and `tests/`, for the privacy audit) recursively and verify:
//!
//! - an **allowlist** over `use` imports in every pure module (`src/codec.rs`, `src/schemas.rs`
//!   and `src/discovery.rs`);
//! - a **denylist** over effectful tokens in those modules, a narrower one over the whole crate
//!   for what must never appear anywhere, and a protocol-vocabulary denylist over the shell so
//!   it cannot grow a second copy of the Valetudo model;
//! - a **manifest audit** over `Cargo.toml` (no hidden dependency tables, no direct `totem-core`
//!   dependency, `totem-adapter-sdk` with `default-features = false`, the exact `host` feature);
//! - a **privacy audit**: no personal absolute path anywhere in `src/` or `tests/`, and no
//!   hard-coded non-documentation IPv4 literal in `src/`;
//! - **behavioural** properties of the pure core: hostile and fuzzed input never panics, never
//!   produces a key outside the two this adapter owns, and never publishes a device-supplied
//!   name.
//!
//! The codec is the security boundary: it turns an untrusted robot document into validated keys
//! and outbound requests, so it must be a function from values to values and nothing else.

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_sdk::pure::{SchemaTag, ThingDelta, ThingKey};
use totem_adapter_vacuum::codec::{
    looks_like_valetudo_state, MqttTopicBase, VacuumCodec, VacuumCommand, VacuumState,
    BATTERY_KEY, ROBOT_KEY,
};

/// Every module that must stay a pure function of its arguments.
const PURE_MODULES: &[&str] = &["src/codec.rs", "src/schemas.rs", "src/discovery.rs"];

/// The complete set of `use` roots permitted in `src/codec.rs` production code.
const CODEC_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "serde",
    "serde_json",
    "std::collections",
    "totem_adapter_sdk::pure",
];

/// The complete set of `use` roots permitted in `src/schemas.rs` production code.
const SCHEMAS_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate",
    "serde",
    "serde_json",
    "totem_adapter_sdk",
];

/// The complete set of `use` roots permitted in `src/discovery.rs` production code.
const DISCOVERY_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate",
    "std::collections",
    "serde",
    "serde_json",
];

/// Tokens that would give a pure module a clock, a socket, a lock, a task, a logger, a random
/// source or a way to abort the process.
///
/// The second half closes the gap the `use` allowlist leaves open: a fully qualified inline path
/// (`std::cell::Cell::new(..)`, `core::sync::atomic::AtomicUsize::new(0)`) never appears in a
/// `use` statement, so the allowlist cannot see it. These tokens are therefore denied outright,
/// together with the printing macros.
const EFFECT_FORBIDDEN: &[&str] = &[
    "secret://",
    "Authorization",
    "EgressRule",
    "EgressPolicy",
    "HttpClient",
    "clock_glob",
    "subscribe_clock_ticks",
    "run_clock_poller",
    "tokio",
    "parking_lot",
    "reqwest",
    "hyper",
    "tracing",
    "chrono",
    "rand",
    "std::net",
    "std::fs",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "std::cell",
    "std::path",
    "std::os",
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
    "SystemTime",
    "Instant",
    "sleep",
    "Arc<",
    "Arc::",
    "async",
    "await",
    "unsafe",
    "#[path",
    "include!",
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
    "totem_adapter_vault",
    "totem_adapter_sdk::interpreter",
    "totem_adapter_sdk::http",
    "totem_adapter_sdk::tcp_json",
    "totem_adapter_sdk::serial",
    "AdapterApp",
    "mount_thing",
    "register_thing",
    "Event::response_to",
    "Event::derived_from",
    "HandlerResponse",
    "RequestContext",
    "ThingHandle",
    "emit_typed",
    "HashMap",
    "HashSet",
    "RandomState",
    "uuid::",
    "url::",
];

/// Tokens that mean `src/codec.rs` reached past the pure core into the bus or the host runtime.
///
/// `src/schemas.rs` legitimately names `SchemaName` and `Schema::new` - that is what a schema
/// module is for - so those two tokens are denied in the codec only.
const CODEC_EXTRA_FORBIDDEN: &[&str] = &[
    "core::",
    "totem_core",
    "SchemaName",
    "Schema::new",
    "totem_adapter_sdk::app",
];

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

/// Dependency names the `host` feature must bring, all optional.
const HOST_DEPENDENCIES: &[&str] = &[
    "async-trait",
    "parking_lot",
    "reqwest",
    "tokio",
    "tracing",
    "url",
];

/// Dependencies the pure half needs, which must therefore not be optional.
const ALWAYS_DEPENDENCIES: &[&str] = &["serde", "serde_json", "totem-adapter-sdk"];

/// Personal absolute path prefixes that must never appear in this public repository.
///
/// Built from fragments so this audit file does not itself contain the literal it forbids.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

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

fn code_lines(source: &str) -> Vec<(usize, String)> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                return None;
            }
            Some((index + 1, scrub(line)))
        })
        .collect()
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
            || path.starts_with(&format!("{root}{{"))
    })
}

/// The nearest preceding line that is neither blank nor a comment.
fn attribute_before<'a>(lines: &[&'a str], index: usize) -> Option<&'a str> {
    let mut cursor = index;
    while cursor > 0 {
        cursor -= 1;
        let line = lines[cursor];
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        return Some(line);
    }
    None
}

/// Bytes that make a dotted-quad candidate part of a longer token (so `1.2.3.4.5` and
/// `v1.2.3.4` are not mistaken for an address).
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
/// Accepted: loopback (`127.0.0.0/8`), RFC 1918 private ranges (a local-device adapter must be
/// able to name a LAN default), RFC 5737 documentation ranges, and the link-local block
/// `169.254.0.0/16` - an SSRF guard's own tests must be able to name a cloud metadata address
/// in order to prove it is refused. Everything else - in particular any globally routable
/// address - is rejected.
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
fn every_pure_module_imports_only_from_its_allowlist() {
    for (module, allowed) in [
        ("src/codec.rs", CODEC_ALLOWED_USE_ROOTS),
        ("src/schemas.rs", SCHEMAS_ALLOWED_USE_ROOTS),
        ("src/discovery.rs", DISCOVERY_ALLOWED_USE_ROOTS),
    ] {
        let source = read(module);
        let imports = use_statements(&source);
        assert!(
            !imports.is_empty(),
            "{module} must declare explicit imports so the audit can see them"
        );
        for (line, statement) in imports {
            assert!(
                root_allowed(&statement, allowed),
                "{module}:{line} imports `{statement}`, which is outside the allowlist {allowed:?}"
            );
        }
    }
}

#[test]
fn the_pure_modules_contain_no_effects_anywhere() {
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(module, &code_lines(&source), EFFECT_FORBIDDEN);
    }
    let codec = read("src/codec.rs");
    assert_absent("src/codec.rs", &code_lines(&codec), CODEC_EXTRA_FORBIDDEN);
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
fn the_audit_actually_sees_source_lines() {
    for module in PURE_MODULES {
        let source = read(module);
        assert!(
            code_lines(&source).len() > 40,
            "the audit of {module} must see real code, not only comments"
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
fn crate_forbids_unsafe_code() {
    let lib = read("src/lib.rs");
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must retain #![forbid(unsafe_code)]"
    );
}

#[test]
fn lib_denies_the_panicking_and_indexing_lints_on_the_pure_codec() {
    let lib = read("src/lib.rs");
    for lint in CODEC_DENIED_LINTS {
        assert!(lib.contains(lint), "src/lib.rs must deny {lint}");
    }
}

#[test]
fn only_the_shell_modules_are_feature_gated() {
    let lib = read("src/lib.rs");
    let lines: Vec<&str> = lib.lines().map(str::trim).collect();

    for module in ["pub mod codec;", "pub mod schemas;", "pub mod discovery;"] {
        let index = lines
            .iter()
            .position(|line| *line == module)
            .unwrap_or_else(|| panic!("{module} must always be declared"));
        let attribute = attribute_before(&lines, index);
        assert!(
            attribute.is_none_or(|attr| !attr.starts_with("#[cfg(")),
            "{module} must be unconditional, found attribute {attribute:?}"
        );
    }

    for module in ["pub mod host;", "pub mod mqtt;"] {
        let index = lines
            .iter()
            .position(|line| *line == module)
            .unwrap_or_else(|| panic!("{module} must be declared"));
        assert_eq!(
            attribute_before(&lines, index),
            Some("#[cfg(feature = \"host\")]"),
            "{module} must be gated behind the host feature"
        );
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
fn host_feature_brings_exactly_the_runtime_the_shell_needs() {
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("default = [\"host\"]"),
        "the daemon expects the host surface by default"
    );
    assert!(
        manifest.contains("\"totem-adapter-sdk/interpreter\""),
        "the host feature must bring the SDK interpreter (it owns `adapter.ack@1`)"
    );

    let block = dependencies_block(&manifest);
    for dependency in HOST_DEPENDENCIES {
        let line = block
            .lines()
            .find(|line| line.trim_start().starts_with(dependency))
            .unwrap_or_else(|| panic!("{dependency} must be declared"));
        assert!(
            line.contains("optional = true"),
            "{dependency} is host-only and must be optional: {line}"
        );
        assert!(
            manifest.contains(&format!("\"dep:{dependency}\"")),
            "the host feature must enable {dependency}"
        );
    }

    for always in ALWAYS_DEPENDENCIES {
        let line = block
            .lines()
            .find(|line| line.trim_start().starts_with(always))
            .unwrap_or_else(|| panic!("{always} must be declared"));
        assert!(
            !line.contains("optional = true"),
            "{always} is needed by the pure half and must not be optional: {line}"
        );
    }
}

#[test]
fn no_personal_absolute_path_anywhere_in_the_crate() {
    for relative_dir in ["src", "tests"] {
        for (label, source) in rust_sources_in(relative_dir) {
            for (number, line) in source.lines().enumerate() {
                for needle in PERSONAL_PATH_PREFIXES {
                    for start in occurrences(line, needle) {
                        // A personal path leaks at the start of a path, not in the middle of a
                        // word: an MQTT topic whose segments are a capability name, then
                        // `home`, then `set` is not a filesystem path, so a preceding
                        // identifier byte exempts the match.
                        let preceded_by_identifier = start
                            .checked_sub(1)
                            .and_then(|index| line.as_bytes().get(index))
                            .is_some_and(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                            });
                        assert!(
                            !preceded_by_identifier,
                            "{label}:{} leaks a personal absolute path:\n    {}",
                            number + 1,
                            line.trim()
                        );
                    }
                }
            }
        }
    }
}

/// Every byte offset at which `needle` starts in `haystack`.
fn occurrences(haystack: &str, needle: &str) -> Vec<usize> {
    let mut found = Vec::new();
    let mut cursor = 0usize;
    while let Some(offset) = haystack[cursor..].find(needle) {
        let start = cursor + offset;
        found.push(start);
        cursor = start + needle.len();
    }
    found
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
fn source_hard_codes_no_non_documentation_ipv4_literal() {
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            for literal in dotted_quads(&line) {
                assert!(
                    is_safe_ipv4(&literal),
                    "{label}:{number} hard-codes the IPv4 literal {literal:?}, which is neither \
                     loopback, RFC 1918 private, link-local nor an RFC 5737 documentation \
                     address:\n    {}",
                    line.trim()
                );
            }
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
