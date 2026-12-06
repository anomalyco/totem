//! Boundary audits for the WiZ adapter's pure functional core and imperative shell.
//!
//! `src/codec.rs`, `src/net_policy.rs`, `src/discovery.rs` and `src/schemas.rs` turn an untrusted
//! datagram into Totem paths, schemas, facts and outbound commands, so they must be functions
//! from values to values and nothing else. `src/adapter.rs` is the only place effects happen, and
//! it must not hold a second copy of the WiZ model or encode a datagram itself.
//!
//! The tests are textual (so a later edit cannot quietly add an effect or a second encoder) and
//! behavioural (replay, determinism, clamping and hostile inputs).

use std::fs;
use std::path::PathBuf;

use totem_adapter_wiz::codec::{
    decode_datagram, encode_command, facts, intent_satisfied, normalize_mac, reduce,
    slugify_segment, unit_to_dimming, CommandIntent, Rgb, WizCodec, WizCommand, WizDatagram,
    WizEffect, WizFact, WizInput, WizKind, WizPilot, WizSchema, WizState, WizSystemConfig,
    CODE_NOT_FOUND, CODE_UNREACHABLE, CODE_UNSUPPORTED, MAX_DEVICES, MAX_DISCOVERY_PROBES,
    MAX_SLUG_CHARS,
};
use totem_adapter_wiz::net_policy::{
    WizEndpoint, MAX_COLOR_TEMP_KELVIN, MAX_DATAGRAM_BYTES, MIN_COLOR_TEMP_KELVIN, MIN_DIMMING,
};

const PURE_MODULES: &[&str] = &[
    "src/codec.rs",
    "src/discovery.rs",
    "src/net_policy.rs",
    "src/schemas.rs",
];

const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate",
    "std",
    "serde",
    "serde_json",
    "totem_adapter_sdk",
];

/// Tokens forbidden anywhere in a pure module, comments included.
const PURE_FORBIDDEN: &[&str] = &[
    "tokio",
    "parking_lot",
    "tracing",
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
    "OnceCell",
    "OnceLock",
    "Atomic",
    "static mut",
    "HashMap",
    "HashSet",
    "Instant",
    "SystemTime",
    "sleep",
    "async",
    "await",
    "unsafe",
    "println!",
    "eprintln!",
    "dbg!",
    "include!",
];

/// Tokens that would let the production code of the pure core abort the process.
const PURE_PANIC_FORBIDDEN: &[&str] = &[
    "unwrap(",
    "expect(",
    "panic!",
    "unreachable!",
    "todo!",
    "unimplemented!",
    "assert!",
    "assert_eq!",
];

/// Tokens that would mean the codec reached past the pure core into the bus.
const CODEC_BUS_FORBIDDEN: &[&str] = &[
    "totem_core",
    "SchemaName",
    "AdapterApp",
    "AdapterRuntime",
    "RequestContext",
    "ThingHandle",
    "mount_thing",
    "emit_typed",
];

/// Tokens that would mean the shell encodes or interprets a datagram itself.
const SHELL_FORBIDDEN: &[&str] = &[
    "WizCommand",
    "WizPilot",
    "WizSystemConfig",
    "encode_command",
    "serde_json",
    "json!",
    "\"setPilot\"",
    "\"getPilot\"",
    "moduleName",
    "BTreeMap",
    "BTreeSet",
    "slugify",
    "fn facts(",
    "fn rgb_to_hs",
];

const PURE_DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

/// Everything before the first `#[cfg(test)]` line.
fn production_region(source: &str) -> Vec<(usize, &str)> {
    source
        .lines()
        .enumerate()
        .take_while(|(_, line)| line.trim() != "#[cfg(test)]")
        .map(|(index, line)| (index + 1, line))
        .collect()
}

fn code_lines(source: &str) -> Vec<(usize, &str)> {
    production_region(source)
        .into_iter()
        .filter(|(_, line)| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("//")
        })
        .collect()
}

fn assert_absent(name: &str, lines: &[(usize, &str)], forbidden: &[&str]) {
    for (number, line) in lines {
        for needle in forbidden {
            assert!(
                !line.contains(needle),
                "{name}:{number} must not contain {needle:?}:\n    {}",
                line.trim()
            );
        }
    }
}

fn here() -> WizEndpoint {
    WizEndpoint::light("192.168.1.44")
}

fn system_config(module: &str) -> WizInput {
    WizInput::SystemConfigReply {
        endpoint: here(),
        config: WizSystemConfig {
            mac: "a8bb5006033d".to_string(),
            module_name: module.to_string(),
            fw_version: "1.30.0".to_string(),
        },
    }
}

fn pilot(state: bool) -> WizPilot {
    WizPilot {
        state,
        dimming: Some(80),
        temp: Some(3_000),
        color: None,
        scene_id: Some(0),
    }
}

fn pilot_input(state: bool) -> WizInput {
    WizInput::PilotReply {
        endpoint: here(),
        mac: None,
        pilot: pilot(state),
    }
}

#[test]
fn every_pure_module_imports_only_from_the_allowlist() {
    for module in PURE_MODULES {
        let source = read(module);
        for (number, line) in code_lines(&source) {
            let trimmed = line.trim();
            let Some(rest) = trimmed
                .strip_prefix("pub use ")
                .or_else(|| trimmed.strip_prefix("use "))
            else {
                continue;
            };
            assert!(
                PURE_ALLOWED_USE_ROOTS
                    .iter()
                    .any(|root| rest.starts_with(&format!("{root}::"))
                        || rest.starts_with(&format!("{root};"))),
                "{module}:{number} imports from outside the allowlist: {trimmed}"
            );
        }
    }
}

#[test]
fn pure_modules_hold_no_effects_and_cannot_abort() {
    for module in PURE_MODULES {
        let source = read(module);
        let everything: Vec<(usize, &str)> = source
            .lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line))
            .collect();
        assert_absent(module, &everything, PURE_FORBIDDEN);
    }
    for module in ["src/codec.rs", "src/net_policy.rs"] {
        assert_absent(module, &code_lines(&read(module)), PURE_PANIC_FORBIDDEN);
    }
    assert_absent(
        "src/codec.rs",
        &code_lines(&read("src/codec.rs")),
        CODEC_BUS_FORBIDDEN,
    );
}

#[test]
fn lib_denies_the_panicking_lints_on_the_pure_core_and_forbids_unsafe() {
    let lib = read("src/lib.rs");
    assert!(lib.contains("#![forbid(unsafe_code)]"));
    for module in ["pub mod codec;", "pub mod net_policy;"] {
        let at = lib
            .find(module)
            .unwrap_or_else(|| panic!("{module} is declared"));
        let before = &lib[..at];
        let attribute = &before[before.rfind("#[cfg_attr(").expect("a cfg_attr")..];
        for lint in PURE_DENIED_LINTS {
            assert!(attribute.contains(lint), "{module} must deny {lint}");
        }
    }
}

#[test]
fn the_shell_drives_the_codec_and_never_encodes_itself() {
    let shell = read("src/adapter.rs");
    assert_absent("src/adapter.rs", &code_lines(&shell), SHELL_FORBIDDEN);
    for needed in [
        "decode_datagram",
        "WizCodec",
        ".reduce(",
        "EgressRule",
        "egress_local_only",
    ] {
        assert!(shell.contains(needed), "the shell must use {needed}");
    }
}

#[test]
fn dependencies_hold_no_http_client_server_or_vault() {
    let manifest = read("Cargo.toml");
    let start = manifest.find("[dependencies]").expect("dependencies");
    let rest = &manifest[start..];
    let block = &rest[..rest[1..].find("\n[").map_or(rest.len(), |end| end + 1)];
    for forbidden in ["axum", "reqwest", "hyper", "totem-adapter-vault", "rand"] {
        assert!(
            !block.contains(forbidden),
            "{forbidden} must not be a dependency"
        );
    }
}

#[test]
fn no_source_file_names_a_personal_path() {
    let prefixes = [concat!("/", "Users", "/"), concat!("/", "home", "/")];
    for module in [
        "src/lib.rs",
        "src/adapter.rs",
        "src/codec.rs",
        "src/net_policy.rs",
        "src/discovery.rs",
        "src/schemas.rs",
    ] {
        let source = read(module);
        for prefix in prefixes {
            assert!(!source.contains(prefix), "{module} names a personal path");
        }
    }
}

#[test]
fn the_reducer_is_deterministic_and_replays_exactly() {
    let script = [
        WizInput::Enter {
            id: "porch".to_string(),
            endpoint: WizEndpoint::light("192.168.1.50"),
        },
        WizInput::Discover {
            endpoints: vec![
                WizEndpoint::light("255.255.255.255"),
                WizEndpoint::light("192.168.1.50"),
            ],
        },
        system_config("ESP01_SHRGB_03"),
        pilot_input(true),
        WizInput::TurnRequest {
            path: "/wiz/light-a8bb5006033d".to_string(),
            on: false,
        },
        WizInput::CommandReply {
            path: "/wiz/light-a8bb5006033d".to_string(),
            intent: CommandIntent::Switch { on: false },
            pilot: pilot(false),
        },
        WizInput::PollTick,
    ];
    let run = || {
        let mut codec = WizCodec::new("/wiz");
        let effects: Vec<Vec<WizEffect>> = script
            .iter()
            .cloned()
            .map(|input| codec.reduce(input))
            .collect();
        (codec.state().clone(), effects)
    };
    assert_eq!(run(), run());
}

#[test]
fn capabilities_follow_the_module_name() {
    for (module, kind, schemas) in [
        (
            "ESP01_SHRGB_03",
            WizKind::Color,
            vec![
                WizSchema::Switch,
                WizSchema::Brightness,
                WizSchema::Color,
                WizSchema::ColorTemp,
            ],
        ),
        (
            "ESP15_SHTW1_01",
            WizKind::TunableWhite,
            vec![
                WizSchema::Switch,
                WizSchema::Brightness,
                WizSchema::ColorTemp,
            ],
        ),
        (
            "ESP06_SHDW9_01",
            WizKind::DimmableWhite,
            vec![WizSchema::Switch, WizSchema::Brightness],
        ),
        ("ESP10_SOCKET_06", WizKind::Plug, vec![WizSchema::Switch]),
        ("ESP25_SHSW_01", WizKind::Plug, vec![WizSchema::Switch]),
        ("something new", WizKind::Color, WizKind::Color.schemas()),
    ] {
        assert_eq!(WizKind::from_module(module), kind, "{module}");
        let mut codec = WizCodec::new("/wiz");
        codec.reduce(system_config(module));
        let effects = codec.reduce(pilot_input(true));
        assert!(
            effects.contains(&WizEffect::MountThing {
                path: format!("/wiz/{}-a8bb5006033d", kind.path_word()),
                schemas: schemas.clone(),
            }),
            "{module}: {effects:?}"
        );
        // Only the facts the device's kind supports are published.
        for effect in &effects {
            if let WizEffect::EmitFact { fact, .. } = effect {
                let schema = match fact {
                    WizFact::Switch(_) => WizSchema::Switch,
                    WizFact::Brightness(_) => WizSchema::Brightness,
                    WizFact::Color(_) => WizSchema::Color,
                    WizFact::ColorTemp(_) => WizSchema::ColorTemp,
                };
                assert!(schemas.contains(&schema), "{module} published {fact:?}");
            }
        }
    }
}

#[test]
fn a_device_refuses_what_its_kind_cannot_do() {
    let mut codec = WizCodec::new("/wiz");
    codec.reduce(system_config("ESP15_SHTW1_01"));
    codec.reduce(pilot_input(true));
    let path = "/wiz/light-a8bb5006033d".to_string();
    let (_, effects) = reduce(
        codec.state(),
        WizInput::ColorRequest {
            path: path.clone(),
            hue: 0.0,
            saturation: 1.0,
        },
    );
    assert!(
        matches!(effects.as_slice(), [WizEffect::Rejected { code, .. }] if code == CODE_UNSUPPORTED)
    );
    let (_, effects) = reduce(
        codec.state(),
        WizInput::ColorTempRequest {
            path,
            kelvin: 4_000,
        },
    );
    assert!(matches!(
        effects.as_slice(),
        [WizEffect::SendCommand { .. }]
    ));
}

#[test]
fn request_values_are_clamped_before_they_reach_the_wire() {
    let wire = |intent: CommandIntent| {
        String::from_utf8(
            encode_command(&WizCommand::SetPilot(intent.set_pilot())).expect("encodes"),
        )
        .expect("utf8")
    };
    assert!(wire(CommandIntent::Brightness { level: 0.0 }).contains("\"state\":false"));
    assert!(!wire(CommandIntent::Brightness { level: 0.0 }).contains("dimming"));
    assert!(wire(CommandIntent::Brightness { level: 0.02 })
        .contains(&format!("\"dimming\":{MIN_DIMMING}")));
    assert!(wire(CommandIntent::Brightness { level: 40.0 }).contains("\"dimming\":100"));
    assert!(wire(CommandIntent::Brightness { level: f64::NAN }).contains("\"state\":true"));
    assert!(wire(CommandIntent::ColorTemp { kelvin: 0 })
        .contains(&format!("\"temp\":{MIN_COLOR_TEMP_KELVIN}")));
    assert!(wire(CommandIntent::ColorTemp { kelvin: u32::MAX })
        .contains(&format!("\"temp\":{MAX_COLOR_TEMP_KELVIN}")));
    let colour = wire(CommandIntent::Color {
        hue: f64::INFINITY,
        saturation: -3.0,
    });
    assert!(
        colour.contains("\"r\":255")
            && colour.contains("\"g\":255")
            && colour.contains("\"b\":255")
    );
    assert_eq!(unit_to_dimming(-0.5), None);
}

#[test]
fn hostile_datagrams_decode_or_error_without_panicking() {
    let oversized = vec![b' '; MAX_DATAGRAM_BYTES + 1];
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        oversized,
        b"\xff\xfe".to_vec(),
        b"null".to_vec(),
        br#"{"method":42}"#.to_vec(),
        br#"{"method":"getPilot","result":[]}"#.to_vec(),
        br#"{"method":"getPilot","result":{}}"#.to_vec(),
        br#"{"method":"getPilot","result":{"state":"yes"}}"#.to_vec(),
        br#"{"method":"getPilot","result":{"state":1,"dimming":-50,"temp":-1,"r":1e300,"g":2,"b":3}}"#.to_vec(),
        br#"{"method":"getSystemConfig","result":{"mac":"a8bb5006033d00000000","moduleName":"\u0000\u001b[31m"}}"#.to_vec(),
        br#"{"method":"setPilot","error":"nope"}"#.to_vec(),
        br#"{"method":"setPilot","result":{"success":"no"}}"#.to_vec(),
        format!(r#"{{"method":"getSystemConfig","result":{{"mac":"a8bb5006033d","moduleName":"{}"}}}}"#, "x".repeat(3_000)).into_bytes(),
    ];
    for bytes in cases {
        let _ = decode_datagram(&bytes);
    }
    let decoded = decode_datagram(
        br#"{"method":"getPilot","result":{"state":1,"dimming":-50,"temp":-1,"r":999,"g":2,"b":3}}"#,
    )
    .expect("decodes");
    let WizDatagram::Pilot { pilot, .. } = decoded else {
        panic!("a pilot");
    };
    assert_eq!(pilot.dimming, Some(0));
    assert_eq!(pilot.temp, None);
    assert_eq!(pilot.color, Some(Rgb::new(255, 2, 3)));
}

#[test]
fn device_identity_cannot_reach_outside_the_owned_prefix() {
    for hostile in [
        "../../etc",
        "a8:bb:50:06:03:3d/../x",
        "",
        "zzzzzzzzzzzz",
        "a8bb5006033d1",
    ] {
        assert_eq!(normalize_mac(hostile), None, "{hostile:?}");
    }
    assert_eq!(
        normalize_mac("A8-BB-50-06-03-3D").as_deref(),
        Some("a8bb5006033d")
    );
    assert!(slugify_segment(&"x/".repeat(500)).len() <= MAX_SLUG_CHARS);
    assert_eq!(slugify_segment("../.."), "device");
    // An entered id that is not already a slug is never listed.
    let state = WizState::new("/wiz");
    let (_, effects) = reduce(
        &state,
        WizInput::Enter {
            id: "../porch".to_string(),
            endpoint: here(),
        },
    );
    assert!(effects.is_empty());
}

#[test]
fn replies_from_public_addresses_are_ignored_and_never_become_targets() {
    let mut codec = WizCodec::new("/wiz");
    let effects = codec.reduce(WizInput::SystemConfigReply {
        endpoint: WizEndpoint::light("203.0.113.9"),
        config: WizSystemConfig {
            mac: "a8bb5006033d".to_string(),
            ..WizSystemConfig::default()
        },
    });
    assert!(effects.is_empty());
    assert!(codec.state().devices().is_empty());
    let (_, effects) = reduce(
        codec.state(),
        WizInput::Discover {
            endpoints: vec![
                WizEndpoint::light("8.8.8.8"),
                WizEndpoint::light("239.255.255.250"),
                WizEndpoint::new("192.168.1.9", 0),
            ],
        },
    );
    assert!(effects.is_empty());
}

#[test]
fn discovery_and_device_counts_are_bounded() {
    let endpoints: Vec<WizEndpoint> = (0..200u32)
        .map(|n| WizEndpoint::light(format!("10.0.{}.{}", n / 250, n % 250 + 1)))
        .collect();
    let (_, effects) = reduce(&WizState::new("/wiz"), WizInput::Discover { endpoints });
    assert_eq!(effects.len(), MAX_DISCOVERY_PROBES);

    let mut codec = WizCodec::new("/wiz");
    for n in 0..(MAX_DEVICES as u32 + 10) {
        codec.reduce(WizInput::SystemConfigReply {
            endpoint: WizEndpoint::light(format!("10.1.{}.{}", n / 250, n % 250 + 1)),
            config: WizSystemConfig {
                mac: format!("a8bb50{n:06x}"),
                ..WizSystemConfig::default()
            },
        });
    }
    assert_eq!(codec.state().devices().len(), MAX_DEVICES);
}

#[test]
fn an_unanswered_or_unknown_path_is_refused_with_a_code() {
    let mut codec = WizCodec::new("/wiz");
    codec.reduce(WizInput::Enter {
        id: "porch".to_string(),
        endpoint: here(),
    });
    for (path, code) in [
        ("/wiz/porch", CODE_UNREACHABLE),
        ("/wiz/nothing", CODE_NOT_FOUND),
    ] {
        let (_, effects) = reduce(
            codec.state(),
            WizInput::TurnRequest {
                path: path.to_string(),
                on: true,
            },
        );
        assert!(
            matches!(effects.as_slice(), [WizEffect::Rejected { code: got, .. }] if got == code)
        );
    }
}

#[test]
fn an_off_light_still_reports_the_brightness_it_is_set_to() {
    let published = facts(WizKind::Color, &pilot(false));
    assert!(published.iter().any(
        |fact| matches!(fact, WizFact::Brightness(state) if (state.level - 0.8).abs() < 1e-9)
    ));
    assert!(intent_satisfied(
        &pilot(false),
        &CommandIntent::Brightness { level: 0.0 }
    ));
    assert!(!intent_satisfied(
        &pilot(true),
        &CommandIntent::Brightness { level: 0.0 }
    ));
}

#[test]
fn colour_temperature_facts_stay_within_the_schema() {
    let mut hot = pilot(true);
    hot.temp = Some(50);
    let published = facts(WizKind::Color, &hot);
    assert!(published
        .iter()
        .any(|fact| matches!(fact, WizFact::ColorTemp(state) if state.kelvin == 1_000)));
}
