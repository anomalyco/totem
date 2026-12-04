//! Boundary audits for the UPS adapter's pure functional core and imperative shell.
//!
//! What every integration shares is checked for all of them by
//! `crates/totem-daemon/tests/integration_boundaries.rs`; the tests here pin what is particular
//! to this crate.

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
