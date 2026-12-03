//! Boundary audits for the UPS adapter's pure functional core and imperative shell.
//!
//! `src/nut.rs` and `src/pure_codec.rs` are the security and reasoning boundary: they turn
//! untrusted text from a NUT data server into Totem paths, schemas, facts and outbound command
//! lines. They must therefore be functions from values to values and nothing else.
//! `src/adapter.rs` is the only place effects happen, and it must not hold a second copy of the
//! NUT model or decide what a protocol line looks like.
//!
//! These tests are textual (so a future edit cannot quietly reintroduce an effect, a second
//! encoder or a credential), manifest-level (so no new external crate can appear) and behavioural
//! (replay, determinism and adversarial input).

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_ups::nut::{
    decode_line, decode_response, encode_command, tokenize, NutCommand, NutError, NutLine,
    MAX_LINE_BYTES,
};
use totem_adapter_ups::pure_codec::{
    reduce, ConnectFailure, UpsEffect, UpsEndpoint, UpsInput, UpsReducer, UpsState,
};
use totem_adapter_ups::schemas::{battery, power, ups_status};

/// Every module that must stay a pure function of its arguments.
const PURE_MODULES: &[&str] = &["src/nut.rs", "src/pure_codec.rs"];

/// The complete set of `use` roots permitted in `src/nut.rs` production code.
const CODEC_ALLOWED_USE_ROOTS: &[&str] = &["std::fmt", "thiserror"];

/// The complete set of `use` roots permitted in `src/pure_codec.rs` production code.
///
/// Note what is *absent*: no SDK import at all. Every payload type this adapter publishes lives in
/// `crate::schemas`, so the reducer has no reason to name a bus type.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &["crate::nut", "crate::schemas", "std::collections"];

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

/// Tokens that would mean `src/adapter.rs` decides what a protocol line looks like, or what a
/// reported variable means, instead of delegating to the pure core.
const SHELL_FORBIDDEN: &[&str] = &[
    "tokenize",
    "decode_response",
    "encode_command",
    "encode_list_ups",
    "encode_list_var",
    "encode_get_var",
    "encode_logout",
    "NutCommand",
    "NutErrorCode",
    "validate_token",
    "unit_facts",
    "parse_flags",
    "parse_number",
    "parse_percent",
    "parse_seconds",
    "parse_voltage",
    "parse_watts",
    "ups.status",
    "battery.charge",
    "battery.runtime",
    "battery.charger.status",
    "ups.load",
    "ups.realpower",
    "input.voltage",
];

/// Tokens that would mean `src/adapter.rs` keeps a second copy of the projection or builds a
/// payload itself.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "json!",
    "BTreeMap",
    "BTreeSet",
    "serde_json",
    "slugify",
    "Schema::new",
];

/// The functions the pure reducer's production region must actually define.
const PURE_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn reduce",
    "fn apply",
    "fn discover",
    "fn connected",
    "fn connect_failed",
    "fn disconnected",
    "fn line_step",
    "fn poll_tick",
    "fn forget",
    "fn register_unit",
    "fn allocate_path",
    "fn request_var_lists",
    "fn emit_unit",
    "fn unit_facts",
    "fn parse_flags",
    "fn parse_number",
];

/// The functions the codec's production region must actually define.
const CODEC_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn encode_command",
    "fn decode_line",
    "fn decode_response",
    "fn tokenize",
    "fn validate_token",
];

/// The clippy lints `src/lib.rs` must deny on the pure core.
const PURE_DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "serde",
    "serde_json",
    "thiserror",
    "totem-adapter-sdk",
    "parking_lot",
    "tokio",
    "tracing",
];

/// Crates that must never appear in `[dependencies]`.
const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "axum",
    "reqwest",
    "hyper",
    "totem-core",
    "totem-adapter-vault",
];

/// Strings that would mean a credential had been hard-coded into this public repository.
const SECRET_FORBIDDEN: &[&str] = &[
    "secret://",
    "api_key",
    "Authorization",
    "Bearer ",
    "-----BEGIN",
    "PRIVATE KEY",
];

/// Command verbs this adapter must never be able to put on the wire.
///
/// The adapter is an observer: it may enumerate and read, never write, never actuate and never
/// authenticate.
const FORBIDDEN_COMMAND_VERBS: &[&str] = &[
    "SET ", "INSTCMD", "FSD", "USERNAME", "PASSWORD", "LOGIN", "STARTTLS", "ATTACH",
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
/// Accepted: loopback, RFC 1918 private ranges, RFC 3927 link-local (a LAN adapter must be able to
/// name its own default egress list) and the RFC 5737 documentation ranges.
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

fn endpoint() -> UpsEndpoint {
    UpsEndpoint::new("127.0.0.1", 3493)
}

fn mounted_state() -> UpsState {
    let mut reducer = UpsReducer::new("/ups");
    reducer.reduce(UpsInput::Discover {
        endpoints: vec![endpoint()],
    });
    reducer.reduce(UpsInput::Connected {
        endpoint: endpoint(),
    });
    for line in
        decode_response("BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n").expect("decodes")
    {
        reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line,
        });
    }
    for line in decode_response(
        "BEGIN LIST VAR su700\n\
         VAR su700 ups.status \"OL CHRG\"\n\
         VAR su700 battery.charge \"100\"\n\
         VAR su700 battery.runtime \"1080\"\n\
         VAR su700 ups.load \"23.4\"\n\
         VAR su700 ups.realpower \"300\"\n\
         VAR su700 input.voltage \"230.5\"\n\
         END LIST VAR su700\n",
    )
    .expect("decodes")
    {
        reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line,
        });
    }
    reducer.state().clone()
}

#[test]
fn codec_module_imports_nothing_effectful() {
    let source = read("src/nut.rs");
    let statements = use_statements(&source);
    assert!(
        !statements.is_empty(),
        "the audit must see real `use` statements in src/nut.rs"
    );
    for (line, statement) in statements {
        assert!(
            root_allowed(&statement, CODEC_ALLOWED_USE_ROOTS),
            "src/nut.rs:{line} imports {statement:?}, which is outside the allowed roots"
        );
    }
}

#[test]
fn pure_codec_imports_nothing_effectful_and_names_no_bus_type() {
    let source = read("src/pure_codec.rs");
    let statements = use_statements(&source);
    assert!(
        !statements.is_empty(),
        "the audit must see real `use` statements in src/pure_codec.rs"
    );
    for (line, statement) in &statements {
        assert!(
            root_allowed(statement, PURE_ALLOWED_USE_ROOTS),
            "src/pure_codec.rs:{line} imports {statement:?}, which is outside the allowed roots"
        );
    }
    assert!(
        !statements
            .iter()
            .any(|(_, statement)| statement.contains("totem_adapter_sdk")),
        "the reducer owns no payload type of its own, so it must import nothing from the SDK"
    );
}

#[test]
fn pure_modules_contain_no_effects_anywhere() {
    for module in PURE_MODULES {
        assert_absent(module, &all_lines(&read(module)), PURE_FORBIDDEN);
    }
}

#[test]
fn pure_modules_cannot_abort_the_process() {
    for module in PURE_MODULES {
        assert_absent(
            module,
            &production_code_lines(&read(module)),
            PURE_PANIC_FORBIDDEN,
        );
    }
}

#[test]
fn pure_codec_never_reaches_past_the_pure_core_into_the_bus() {
    assert_absent(
        "src/pure_codec.rs",
        &all_lines(&read("src/pure_codec.rs")),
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
    let codec = read("src/nut.rs");
    for needle in CODEC_REQUIRED_FUNCTIONS {
        assert!(codec.contains(needle), "src/nut.rs must define `{needle}`");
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
            || label == "src/schemas.rs"
            || label == "src/discovery.rs"
            || PURE_MODULES.contains(&label.as_str());
        assert!(
            allowed,
            "{label} is neither the crate root, the shell, a declarative module nor a declared \
             pure module; a new module must be added to PURE_MODULES or justified here"
        );
    }

    let shell = read("src/adapter.rs");
    assert!(
        shell.contains("tokio::net"),
        "the shell is expected to own the sockets"
    );
}

#[test]
fn shell_does_not_encode_or_interpret_a_protocol_line_itself() {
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
        "UpsReducer::new",
        "shell.reduce(",
        "UpsInput::Line",
        "UpsInput::Connected",
        "UpsInput::ConnectFailed",
        "UpsInput::Disconnected",
        "UpsInput::PollTick",
        "UpsInput::Discover",
        "decode_line",
    ] {
        assert!(
            source.contains(needle),
            "src/adapter.rs must drive the pure core through `{needle}`"
        );
    }
}

#[test]
fn the_shell_module_is_the_only_feature_gated_surface() {
    let lib = read("src/lib.rs");
    let lines: Vec<&str> = lib.lines().map(str::trim).collect();

    for module in ["pub mod nut;", "pub mod pure_codec;", "pub mod schemas;"] {
        let index = lines
            .iter()
            .position(|line| *line == module)
            .unwrap_or_else(|| panic!("{module} must always be declared"));
        let mut cursor = index;
        let mut attribute = None;
        while cursor > 0 {
            cursor -= 1;
            let candidate = lines[cursor];
            if candidate.is_empty() || candidate.starts_with("//") {
                continue;
            }
            attribute = Some(candidate);
            break;
        }
        assert!(
            attribute.is_none_or(|attr| !attr.starts_with("#[cfg")),
            "{module} must be unconditional, found attribute {attribute:?}"
        );
    }

    let host_index = lines
        .iter()
        .position(|line| *line == "pub mod adapter;")
        .expect("the shell module must be declared");
    assert_eq!(
        lines[host_index - 1],
        "#[cfg(feature = \"host\")]",
        "the shell module must be gated behind the host feature"
    );
}

#[test]
fn dependencies_add_no_external_crate_and_no_bus_bypass() {
    let manifest = read("Cargo.toml");
    assert!(
        !manifest.contains("[target.") && !manifest.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );
    assert!(
        !manifest.contains("[patch") && !manifest.contains("[replace"),
        "Cargo.toml must not redirect a dependency"
    );

    let block = dependencies_block(&manifest);
    let lower = block.to_ascii_lowercase();
    for needle in FORBIDDEN_DEPENDENCIES {
        assert!(
            !lower.contains(needle),
            "Cargo.toml [dependencies] must not contain {needle:?}:\n{block}"
        );
    }

    let mut seen = 0usize;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_name, _)) = trimmed.split_once('=') else {
            continue;
        };
        seen += 1;
        let name = raw_name.trim().split('.').next().unwrap_or(raw_name).trim();
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name),
            "Cargo.toml declares an unexpected dependency {name:?}"
        );
        assert!(
            trimmed.contains("workspace = true") || trimmed.contains("path = \"../"),
            "dependency {name:?} must come from the workspace table or a sibling crate, \
             never from the registry: {trimmed}"
        );
    }
    assert!(seen >= 4, "the dependency audit must see real entries");

    let sdk_line = block
        .lines()
        .find(|line| line.trim_start().starts_with("totem-adapter-sdk"))
        .expect("Cargo.toml must depend on totem-adapter-sdk");
    assert!(
        sdk_line.contains("default-features = false"),
        "totem-adapter-sdk must be declared with default-features = false: {sdk_line}"
    );

    assert!(
        manifest.contains("default = [\"host\"]"),
        "the daemon expects the host surface by default"
    );
    for needle in ["dep:parking_lot", "dep:tokio", "dep:tracing"] {
        assert!(
            manifest.contains(needle),
            "the host feature must bring {needle}"
        );
    }
    assert!(
        !manifest.contains("totem-adapter-sdk/interpreter"),
        "this adapter runs its own shell and must not need the HTTP interpreter"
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
        for needle in SECRET_FORBIDDEN {
            assert!(
                !source.contains(needle),
                "{name} must not contain {needle:?}: read-only NUT access has no credential"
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
    for (label, source) in rust_sources_in("src") {
        for (number, line) in production_code_lines(&source) {
            for literal in dotted_quads(line) {
                assert!(
                    is_safe_ipv4(&literal),
                    "{label}:{number} hard-codes the IPv4 literal {literal:?}, which is neither \
                     loopback, RFC 1918 private, RFC 3927 link-local nor an RFC 5737 \
                     documentation address:\n    {}",
                    line.trim()
                );
            }
        }
    }
}

#[test]
fn no_command_this_adapter_can_emit_writes_authenticates_or_actuates() {
    let commands = [
        NutCommand::ListUps,
        NutCommand::ListVar {
            ups: "su700".to_string(),
        },
        NutCommand::GetVar {
            ups: "su700".to_string(),
            var: "ups.status".to_string(),
        },
        NutCommand::Logout,
    ];
    for command in &commands {
        let line = encode_command(command).expect("encodes");
        for verb in FORBIDDEN_COMMAND_VERBS {
            assert!(
                !line.contains(verb),
                "{line:?} must not contain the verb {verb:?}: this adapter is an observer"
            );
        }
    }
}

#[test]
fn every_fuzzed_line_decodes_or_errors_without_panicking() {
    // Deterministic pseudo-random text: no randomness in the test, but no structure either.
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let alphabet: Vec<char> = vec![
        ' ', '\t', '"', '\\', '#', '=', '\r', 'a', 'Z', '0', '.', '_', '-', '\u{0}', '💡', 'é',
    ];
    for length in 0..96usize {
        for _ in 0..24 {
            let line: String = (0..length)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            let _ = tokenize(&line);
            let _ = decode_line(&line);
        }
    }

    // Structured but hostile lines: a valid verb with lying arity, quoting and escapes.
    for hostile in [
        "",
        "   ",
        "\r",
        "BEGIN",
        "BEGIN LIST",
        "BEGIN LIST VAR",
        "BEGIN LIST VAR su700 extra",
        "END LIST UPS",
        "UPS",
        "UPS su700",
        "UPS su700 \"unterminated",
        "VAR su700 ups.status",
        "VAR su700 ups.status \"a\\\"b\"",
        "ERR",
        "ERR ",
        "OK",
        "trailing\\",
        "\"\"\"\"",
        "a\"b\"c",
        "#",
        "=",
        "==",
        "BEGIN LIST VAR \"su 700\"",
    ] {
        let _ = decode_line(hostile);
        let _ = tokenize(hostile);
    }

    // A block far past every bound must be refused, not buffered.
    let long_block = "BEGIN LIST UPS\n".repeat(4_096);
    assert!(decode_response(&long_block).is_err());
    let long_line = "x".repeat(MAX_LINE_BYTES + 1);
    assert_eq!(
        decode_line(&long_line),
        Err(NutError::LineTooLong {
            len: MAX_LINE_BYTES + 1,
            limit: MAX_LINE_BYTES
        })
    );
}

#[test]
fn hostile_unit_names_never_reach_a_path_verbatim() {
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
        "quote\"inside",
        "back\\slash",
        "eq=uals",
        "💡💡💡",
        long.as_str(),
    ] {
        let mut reducer = UpsReducer::new("/ups");
        reducer.reduce(UpsInput::Discover {
            endpoints: vec![endpoint()],
        });
        reducer.reduce(UpsInput::Connected {
            endpoint: endpoint(),
        });
        reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line: NutLine::BeginList {
                kind: totem_adapter_ups::ListKind::Ups,
                ups: None,
            },
        });
        reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line: NutLine::Ups {
                name: hostile.to_string(),
                description: "d".to_string(),
            },
        });

        let paths: Vec<&String> = reducer.state().paths().keys().collect();
        assert!(
            paths.len() <= 1,
            "at most one path may exist for {hostile:?}, got {paths:?}"
        );
        for path in paths {
            assert!(path.starts_with("/ups/"), "prefix kept for {hostile:?}");
            let segment = path.trim_start_matches("/ups/");
            assert!(
                !segment.is_empty()
                    && segment
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'),
                "segment {segment:?} for name {hostile:?} must be a safe slug"
            );
            assert!(!path.contains(".."), "no traversal for {hostile:?}");
            assert!(!path.contains("//"), "no empty segment for {hostile:?}");
        }
    }
}

#[test]
fn hostile_endpoints_never_become_destinations() {
    let state = UpsState::new("/ups");
    for hostile in [
        "203.0.113.9",
        "198.51.100.7",
        "192.0.2.1",
        "192.168.7.42.7",
        "192.168.7",
        "192.168.7.256",
        "192.168.7.-1",
        "example.invalid",
        "",
        "169.254.1.1 ",
    ] {
        let candidate = UpsEndpoint::new(hostile, 3493);
        assert!(
            !candidate.is_local(),
            "{hostile:?} must not count as a local address"
        );
        let (next, effects) = reduce(
            &state,
            UpsInput::Discover {
                endpoints: vec![candidate.clone()],
            },
        );
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, UpsEffect::OpenConnection { .. })),
            "a discovery step for {hostile:?} must open no connection"
        );
        assert!(next.servers().is_empty(), "{hostile:?} must not be tracked");
    }
}

#[test]
fn lines_from_the_wire_reduce_to_the_same_state_as_direct_inputs() {
    let mut via_inputs = UpsReducer::new("/ups");
    let mut via_lines = UpsReducer::new("/ups");

    for reducer in [&mut via_inputs, &mut via_lines] {
        reducer.reduce(UpsInput::Discover {
            endpoints: vec![endpoint()],
        });
        reducer.reduce(UpsInput::Connected {
            endpoint: endpoint(),
        });
    }

    let transcript = "BEGIN LIST UPS\n\
                      UPS su700 \"APC Smart-UPS 700\"\n\
                      END LIST UPS\n\
                      BEGIN LIST VAR su700\n\
                      VAR su700 ups.status \"OB DISCHRG LB\"\n\
                      VAR su700 battery.charge \"18\"\n\
                      VAR su700 battery.runtime \"240\"\n\
                      END LIST VAR su700\n";
    for line in decode_response(transcript).expect("decodes") {
        via_lines.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line,
        });
    }

    let direct = [
        NutLine::BeginList {
            kind: totem_adapter_ups::ListKind::Ups,
            ups: None,
        },
        NutLine::Ups {
            name: "su700".to_string(),
            description: "APC Smart-UPS 700".to_string(),
        },
        NutLine::EndList {
            kind: totem_adapter_ups::ListKind::Ups,
            ups: None,
        },
        NutLine::BeginList {
            kind: totem_adapter_ups::ListKind::Var,
            ups: Some("su700".to_string()),
        },
        NutLine::Var {
            ups: "su700".to_string(),
            name: "ups.status".to_string(),
            value: "OB DISCHRG LB".to_string(),
        },
        NutLine::Var {
            ups: "su700".to_string(),
            name: "battery.charge".to_string(),
            value: "18".to_string(),
        },
        NutLine::Var {
            ups: "su700".to_string(),
            name: "battery.runtime".to_string(),
            value: "240".to_string(),
        },
        NutLine::EndList {
            kind: totem_adapter_ups::ListKind::Var,
            ups: Some("su700".to_string()),
        },
    ];
    for line in direct {
        via_inputs.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line,
        });
    }

    assert_eq!(via_lines.state(), via_inputs.state());
}

#[test]
fn replaying_a_recorded_session_is_deterministic() {
    let inputs = vec![
        UpsInput::Discover {
            endpoints: vec![endpoint()],
        },
        UpsInput::Connected {
            endpoint: endpoint(),
        },
        UpsInput::Line {
            endpoint: endpoint(),
            line: NutLine::BeginList {
                kind: totem_adapter_ups::ListKind::Ups,
                ups: None,
            },
        },
        UpsInput::Line {
            endpoint: endpoint(),
            line: NutLine::Ups {
                name: "su700".to_string(),
                description: "APC".to_string(),
            },
        },
        UpsInput::Line {
            endpoint: endpoint(),
            line: NutLine::EndList {
                kind: totem_adapter_ups::ListKind::Ups,
                ups: None,
            },
        },
        UpsInput::ConnectFailed {
            endpoint: endpoint(),
            reason: ConnectFailure::Transport,
        },
        UpsInput::PollTick,
        UpsInput::Forget {
            path: "/ups/su700".to_string(),
        },
    ];

    let mut first = UpsReducer::new("/ups");
    let mut second = UpsReducer::new("/ups");
    for input in inputs {
        let left = first.reduce(input.clone());
        let right = second.reduce(input);
        assert_eq!(left, right);
    }
    assert_eq!(first.state(), second.state());
}

#[test]
fn every_emitted_line_is_one_the_codec_would_encode() {
    let mut reducer = UpsReducer::new("/ups");
    reducer.reduce(UpsInput::Discover {
        endpoints: vec![endpoint()],
    });
    let mut effects = reducer.reduce(UpsInput::Connected {
        endpoint: endpoint(),
    });
    for line in
        decode_response("BEGIN LIST UPS\nUPS su700 \"APC\"\nEND LIST UPS\n").expect("decodes")
    {
        effects.extend(reducer.reduce(UpsInput::Line {
            endpoint: endpoint(),
            line,
        }));
    }
    effects.extend(reducer.reduce(UpsInput::PollTick));

    let mut checked = 0usize;
    for effect in &effects {
        if let UpsEffect::SendLine { command, line, .. } = effect {
            assert_eq!(
                line,
                &encode_command(command).expect("the reducer only emits encodable commands")
            );
            assert!(
                line.ends_with('\n'),
                "every command line is newline terminated"
            );
            checked += 1;
        }
    }
    assert!(checked >= 2, "the audit must see real outbound lines");
}

#[test]
fn mounted_state_helper_is_what_the_shell_would_hold() {
    let state = mounted_state();
    let id = totem_adapter_ups::UpsId::new(endpoint().key(), "su700");
    assert_eq!(state.path_for(&id), Some("/ups/su700"));
    let unit = state.unit(&id).expect("unit tracked");
    assert!(unit.mounted);
    assert_eq!(unit.endpoint, endpoint());
    assert_eq!(unit.description, "APC");

    // The three schemas the shell registers are exactly the ones the facts carry.
    assert_eq!(ups_status().as_str(), "ups.status@1");
    assert_eq!(battery().as_str(), "battery@1");
    assert_eq!(power().as_str(), "power@1");
}
