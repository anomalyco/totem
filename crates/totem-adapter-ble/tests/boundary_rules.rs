//! Boundary audits for the passive BLE Adapter's pure functional core and imperative shell.
//!
//! `src/adv.rs`, `src/hex.rs`, `src/bthome.rs`, `src/ruuvi.rs`, `src/switchbot.rs`,
//! `src/mibeacon.rs` and `src/pure_codec.rs` are the security and reasoning boundary: they turn
//! untrusted radio bytes into Totem paths, schemas and facts. They must therefore be functions
//! from values to values and nothing else. `src/adapter.rs` is the only place effects happen,
//! and it must not hold a second copy of the sensor model or decode an advertisement itself.
//!
//! These tests are textual (so a future edit cannot quietly reintroduce an effect or a second
//! decoder) plus behavioural (replay, determinism and adversarial input).

use std::fs;
use std::path::{Path, PathBuf};

use totem_adapter_ble::adv::{MacAddress, RawAdvertisement, MAX_ADV_PAYLOAD_LEN};
use totem_adapter_ble::pure_codec::{
    decode_advertisement, reduce, BleEffect, BleInput, BleReducer, BleSchema, BleState,
    SensorReading, MAX_DEVICES,
};

/// Every module that must be a pure function from values to values.
const PURE_MODULES: &[&str] = &[
    "src/adv.rs",
    "src/hex.rs",
    "src/bthome.rs",
    "src/ruuvi.rs",
    "src/switchbot.rs",
    "src/mibeacon.rs",
    "src/pure_codec.rs",
];

/// The complete set of `use` roots permitted in each pure module's production code.
const ALLOWED_USE_ROOTS: &[(&str, &[&str])] = &[
    ("src/adv.rs", &["std::fmt"]),
    ("src/hex.rs", &["crate::adv"]),
    ("src/bthome.rs", &["thiserror", "crate::adv"]),
    ("src/ruuvi.rs", &["thiserror", "crate::adv"]),
    ("src/switchbot.rs", &["thiserror", "crate::adv"]),
    ("src/mibeacon.rs", &["thiserror", "crate::adv"]),
    (
        "src/pure_codec.rs",
        &[
            "std::collections",
            "totem_adapter_sdk",
            "crate::adv",
            "crate::bthome",
            "crate::hex",
            "crate::mibeacon",
            "crate::ruuvi",
            "crate::schemas",
            "crate::switchbot",
        ],
    ),
];

/// The only `totem_adapter_sdk` items `src/pure_codec.rs` may name in a `use` line.
const PURE_SDK_IMPORTS: &[&str] = &["HumidityReading", "TemperatureReading"];

/// Tokens forbidden on **every** line of the pure modules, comments and doc comments included,
/// so a comment can never quietly advertise an effect the code is not allowed to have.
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

/// Tokens that would let a pure module abort the process.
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

/// Tokens that would mean `src/adapter.rs` decodes or interprets an advertisement itself
/// instead of delegating to the pure core.
const SHELL_FORBIDDEN: &[&str] = &[
    "decode_bthome",
    "decode_ruuvi",
    "decode_switchbot",
    "decode_mibeacon",
    "decode_object",
    "decode_mibeacon_object",
    "decode_advertisement",
    "readings_from_frame",
    "facts_from_readings",
    "dedup_token",
    "service_data_16",
    "manufacturer_data",
    "ad_elements",
    "local_name",
    "BthomeObject",
    "RuuviRawV2",
    "SwitchBotReading",
    "MibeaconObject",
    "from_le_bytes",
    "to_le_bytes",
    "from_be_bytes",
    "to_be_bytes",
];

/// Tokens that would mean `src/adapter.rs` keeps a second copy of the projection or builds a
/// path itself.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "json!",
    "BTreeMap",
    "BTreeSet",
    "serde_json",
    "slugify",
    "Schema::new",
];

/// Tokens that would mean `src/source.rs` decodes an advertisement instead of only delivering
/// one.
const SOURCE_FORBIDDEN: &[&str] = &[
    "decode_bthome",
    "decode_ruuvi",
    "decode_switchbot",
    "decode_mibeacon",
    "decode_advertisement",
    "readings_from_frame",
    "facts_from_readings",
    "service_data_16",
    "manufacturer_data",
    "ad_elements",
    "BthomeObject",
    "RuuviRawV2",
    "SwitchBotReading",
    "MibeaconObject",
];

/// The functions each pure module's production region must actually define.
const REQUIRED_FUNCTIONS: &[(&str, &[&str])] = &[
    (
        "src/adv.rs",
        &[
            "fn ad_elements",
            "fn service_data_16",
            "fn manufacturer_data",
            "fn local_name",
            "fn from_hex",
        ],
    ),
    ("src/hex.rs", &["fn encode_hex", "fn decode_hex"]),
    (
        "src/bthome.rs",
        &[
            "fn decode_bthome",
            "fn decode_bthome_service_data",
            "fn decode_object",
            "fn parse",
            "fn object_width",
        ],
    ),
    (
        "src/ruuvi.rs",
        &["fn decode_ruuvi", "fn decode_ruuvi_rawv2"],
    ),
    (
        "src/switchbot.rs",
        &["fn decode_switchbot", "fn decode_switchbot_service_data"],
    ),
    (
        "src/mibeacon.rs",
        &[
            "fn decode_mibeacon",
            "fn decode_mibeacon_service_data",
            "fn decode_mibeacon_object",
            "fn from_frame_control",
        ],
    ),
    (
        "src/pure_codec.rs",
        &[
            "fn reduce",
            "fn apply",
            "fn advertisement_step",
            "fn forget",
            "fn ensure_device_path",
            "fn ensure_capability_path",
            "fn unique_path",
            "fn decode_advertisement",
            "fn readings_from_frame",
            "fn facts_from_readings",
            "fn fact_from_reading",
            "fn dedup_token",
            "fn slugify_segment",
            "fn capability_segment",
            "fn advertisement_from_bus_payload",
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

/// How many module declarations must carry the denied lints: one per pure module.
const PURE_MODULE_COUNT: usize = 7;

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

fn allowed_roots_for(module: &str) -> &'static [&'static str] {
    ALLOWED_USE_ROOTS
        .iter()
        .find(|(name, _)| *name == module)
        .map(|(_, roots)| *roots)
        .unwrap_or_else(|| panic!("no allowed use roots declared for {module}"))
}

const MAC: MacAddress = MacAddress::new([0x54, 0x48, 0xE6, 0x8F, 0x80, 0xA5]);

/// One BTHome v2 advertisement carrying a 25.00 degree temperature and 50.55 percent humidity.
fn bthome_advertisement() -> RawAdvertisement {
    RawAdvertisement::new(
        MAC,
        Some(-60),
        vec![
            0x02, 0x01, 0x06, // flags
            0x0A, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09, 0x03, 0xBF, 0x13,
        ],
    )
}

#[test]
fn every_pure_module_imports_nothing_effectful() {
    for module in PURE_MODULES {
        let source = read(module);
        let allowed = allowed_roots_for(module);
        for (line, statement) in use_statements(&source) {
            assert!(
                root_allowed(&statement, allowed),
                "{module}:{line} imports {statement:?}, which is outside the allowed roots {allowed:?}"
            );
        }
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
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(module, &all_lines(&source), PURE_FORBIDDEN);
    }
}

#[test]
fn pure_modules_cannot_abort_the_process() {
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(
            module,
            &production_code_lines(&source),
            PURE_PANIC_FORBIDDEN,
        );
    }
}

#[test]
fn pure_codec_never_reaches_past_the_pure_core_into_the_bus() {
    let source = read("src/pure_codec.rs");
    assert_absent("src/pure_codec.rs", &all_lines(&source), PURE_BUS_FORBIDDEN);
}

#[test]
fn pure_modules_define_the_functions_the_audit_expects() {
    for (module, needles) in REQUIRED_FUNCTIONS {
        let source = read(module);
        for needle in *needles {
            assert!(source.contains(needle), "{module} must define `{needle}`");
        }
    }
}

#[test]
fn lib_denies_the_panicking_and_indexing_lints_on_every_pure_module() {
    let source = read("src/lib.rs");
    for lint in PURE_DENIED_LINTS {
        let count = source.matches(lint).count();
        assert!(
            count >= PURE_MODULE_COUNT,
            "src/lib.rs must deny {lint} on every pure module; found {count} occurrences"
        );
    }
    assert!(
        source.contains("#![forbid(unsafe_code)]"),
        "the crate must forbid unsafe code"
    );
}

#[test]
fn shell_does_not_decode_or_interpret_advertisements_itself() {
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
        "BleReducer::new",
        "shell.reduce(",
        "BleInput::Advertisement",
        "BleInput::Forget",
        "advertisement_from_json",
    ] {
        assert!(
            source.contains(needle),
            "src/adapter.rs must drive the pure core through `{needle}`"
        );
    }
}

#[test]
fn source_module_delivers_advertisements_without_decoding_them() {
    let source = read("src/source.rs");
    assert_absent(
        "src/source.rs",
        &production_code_lines(&source),
        SOURCE_FORBIDDEN,
    );
    assert!(
        source.contains("advertisement_from_bus_payload"),
        "src/source.rs must hand the payload conversion to the pure core"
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
                "{name} must not contain {needle:?}: a passive decoder has no credential"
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
fn every_fuzzed_advertisement_decodes_or_is_ignored_without_panicking() {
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
            let _ = decode_advertisement(&bytes);
        }
    }

    // Structured but hostile: a valid BTHome frame with every byte mutated in turn.
    let good = bthome_advertisement().payload;
    for index in 0..good.len() {
        for replacement in [0x00u8, 0x01, 0x7F, 0x80, 0xFF] {
            let mut frame = good.clone();
            if let Some(slot) = frame.get_mut(index) {
                *slot = replacement;
            }
            let _ = decode_advertisement(&frame);
        }
    }
    for truncate in 0..good.len() {
        let _ = decode_advertisement(&good[..truncate]);
    }

    // Oversized payloads are refused before any decoder runs.
    let oversized = vec![0u8; MAX_ADV_PAYLOAD_LEN.saturating_add(1)];
    let mut reducer = BleReducer::new("/ble", true);
    let effects = reducer.reduce(BleInput::Advertisement(RawAdvertisement::new(
        MAC, None, oversized,
    )));
    assert!(effects.is_empty());
    assert_eq!(reducer.state().dropped_oversized(), 1);
}

#[test]
fn hostile_local_names_never_reach_a_path_verbatim() {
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
        "\u{1F4A1}\u{1F4A1}",
        long.as_str(),
    ] {
        let mut payload = vec![0x02, 0x01, 0x06];
        let name = hostile.as_bytes();
        let length = name.len().saturating_add(1);
        if length > 0xFF {
            continue;
        }
        payload.push(length as u8);
        payload.push(0x09);
        payload.extend_from_slice(name);
        payload.extend_from_slice(&[0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09]);
        if payload.len() > MAX_ADV_PAYLOAD_LEN {
            continue;
        }

        let mut reducer = BleReducer::new("/ble", true);
        reducer.reduce(BleInput::Advertisement(RawAdvertisement::new(
            MAC, None, payload,
        )));
        let path = reducer
            .state()
            .path_for(&MAC)
            .unwrap_or_else(|| panic!("a path must exist for {hostile:?}"))
            .to_string();
        assert!(path.starts_with("/ble/"), "prefix kept for {hostile:?}");
        let segment = path.trim_start_matches("/ble/");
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
fn replaying_a_recorded_session_is_deterministic() {
    let inputs = vec![
        BleInput::Advertisement(bthome_advertisement()),
        BleInput::Advertisement(bthome_advertisement()),
        BleInput::Advertisement(RawAdvertisement::new(
            MacAddress::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
            None,
            vec![0x02, 0x01, 0x06, 0x05, 0x16, 0xD2, 0xFC, 0x40, 0x01, 0x64],
        )),
        BleInput::Forget {
            path: "/ble/ble-5448e68f80a5/temperature".to_string(),
        },
        BleInput::Advertisement(bthome_advertisement()),
    ];

    let mut first = BleReducer::new("/ble", true);
    let mut second = BleReducer::new("/ble", true);
    for input in inputs {
        let left = first.reduce(input.clone());
        let right = second.reduce(input);
        assert_eq!(left, right);
    }
    assert_eq!(first.state(), second.state());
}

#[test]
fn a_reducer_rebuilt_from_its_state_keeps_going_identically() {
    let mut reducer = BleReducer::new("/ble", true);
    reducer.reduce(BleInput::Advertisement(bthome_advertisement()));
    let snapshot: BleState = reducer.state().clone();

    let mut from_snapshot = BleReducer::new("/ble", true);
    from_snapshot.reduce(BleInput::Advertisement(bthome_advertisement()));
    assert_eq!(from_snapshot.state(), &snapshot);

    let next = BleInput::Advertisement(RawAdvertisement::new(
        MAC,
        None,
        vec![
            0x02, 0x01, 0x06, 0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0x10, 0x27,
        ],
    ));
    assert_eq!(reducer.reduce(next.clone()), from_snapshot.reduce(next));
}

#[test]
fn the_device_table_is_bounded() {
    let mut reducer = BleReducer::new("/ble", true);
    for index in 0..(MAX_DEVICES + 32) {
        let high = u8::try_from(index / 256).unwrap_or(0);
        let low = u8::try_from(index % 256).unwrap_or(0);
        let mac = MacAddress::new([
            0x02,
            high,
            low,
            low.wrapping_mul(3),
            low.wrapping_mul(7),
            low.wrapping_mul(11),
        ]);
        reducer.reduce(BleInput::Advertisement(RawAdvertisement::new(
            mac,
            None,
            vec![
                0x02, 0x01, 0x06, 0x07, 0x16, 0xD2, 0xFC, 0x40, 0x02, 0xC4, 0x09,
            ],
        )));
    }
    assert!(
        reducer.state().devices().len() <= MAX_DEVICES,
        "the device table must stay bounded"
    );
    assert!(reducer.state().dropped_unknown_devices() > 0);
}

#[test]
fn reduce_is_a_pure_function_of_state_and_input() {
    let state = BleReducer::new("/ble", true).state().clone();
    let (left, left_effects) = reduce(&state, BleInput::Advertisement(bthome_advertisement()));
    let (right, right_effects) = reduce(&state, BleInput::Advertisement(bthome_advertisement()));
    assert_eq!(left, right);
    assert_eq!(left_effects, right_effects);
    assert!(
        left_effects
            .iter()
            .any(|effect| matches!(effect, BleEffect::MountThing { .. })),
        "a first advertisement mounts its capability Things"
    );
    assert!(
        left_effects
            .iter()
            .any(|effect| matches!(effect, BleEffect::EmitFact { .. })),
        "a first advertisement publishes its facts"
    );
}

#[test]
fn unmapped_readings_never_become_facts() {
    use totem_adapter_ble::pure_codec::facts_from_readings;
    let readings = vec![
        SensorReading::Moisture { percent: 30.0 },
        SensorReading::Occupancy { occupied: true },
        SensorReading::Pm25 {
            micrograms_per_cubic_metre: 12,
        },
        SensorReading::Tvoc {
            micrograms_per_cubic_metre: 300,
        },
        SensorReading::BatteryVoltage { millivolts: 2977 },
        SensorReading::TxPower { dbm: 4 },
        SensorReading::MovementCounter { count: 66 },
        SensorReading::DeviceTypeId { id: 1 },
    ];
    assert!(
        facts_from_readings(&readings).is_empty(),
        "a reading with no canonical schema must produce no fact"
    );
}

#[test]
fn every_schema_this_adapter_emits_has_a_capability_segment() {
    for schema in BleSchema::ALL {
        let segment = totem_adapter_ble::pure_codec::capability_segment(schema, 0);
        assert!(!segment.is_empty());
        assert!(segment
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-'));
    }
    assert_eq!(
        totem_adapter_ble::pure_codec::capability_segment(BleSchema::Button, 0),
        "button"
    );
    assert_eq!(
        totem_adapter_ble::pure_codec::capability_segment(BleSchema::Button, 1),
        "button-2"
    );
}
