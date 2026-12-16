//! Boundary audits for the room-presence Adapter's pure functional core and imperative shell.
//!
//! `src/math.rs`, `src/config.rs`, `src/core.rs`, `src/schemas.rs` and `src/source.rs` are the
//! reasoning boundary: they turn untrusted advertisements and deployment configuration into
//! distances, room assignments, payloads and effects. They must therefore be functions from
//! values to values and nothing else. `src/adapter.rs` is the only place effects happen, and it
//! must not hold a second copy of the ranging or hysteresis model.
//!
//! The tests are textual (so a future edit cannot quietly reintroduce an effect or a second
//! model) plus behavioural (replay, hysteresis, expiry, bounds and adversarial input).

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use wrath_adapter_room_presence::config::{
    normalize_address, RoomPresenceConfig, ScannerConfig, TrackedDevice,
};
use wrath_adapter_room_presence::core::{
    RoomEffect, RoomInput, RoomObservation, RoomPresenceReducer,
};
use wrath_adapter_room_presence::math::{
    self, multilaterate, path_loss_distance_m, room_confidence, Point, RssiSmoothing,
};
use wrath_adapter_room_presence::schemas::{
    ble_advertisement, occupancy, occupancy_schema, presence_room, presence_room_schema,
    room_occupancy, room_occupancy_schema, room_presence_emitted_schema_names,
    room_presence_schemas, CanonicalOccupancyState,
};
use wrath_adapter_sdk::schemas::TypedSchema;

/// Every module that must be a pure function from values to values.
const PURE_MODULES: &[&str] = &[
    "src/config.rs",
    "src/core.rs",
    "src/math.rs",
    "src/schemas.rs",
    "src/source.rs",
];

/// The pure modules whose production code must also be free of process-aborting calls.
///
/// `src/schemas.rs` is excluded only because its static `SchemaName::parse(..).expect(..)` calls
/// are compile-time constants in a data module; it is still audited for every effect token.
const PANIC_FREE_MODULES: &[&str] = &[
    "src/config.rs",
    "src/core.rs",
    "src/math.rs",
    "src/source.rs",
];

/// The complete set of `use` roots permitted in each pure module's production code.
const ALLOWED_USE_ROOTS: &[(&str, &[&str])] = &[
    (
        "src/config.rs",
        &["std::collections", "thiserror", "crate::math"],
    ),
    (
        "src/core.rs",
        &[
            "std::collections",
            "wrath_adapter_sdk",
            "crate::config",
            "crate::math",
            "crate::schemas",
        ],
    ),
    ("src/math.rs", &[]),
    (
        "src/schemas.rs",
        &["serde", "serde_json", "wrath_adapter_sdk", "wrath_core"],
    ),
    (
        "src/source.rs",
        &["serde_json", "crate::config", "crate::core"],
    ),
];

/// Tokens forbidden on **every** line of the pure modules, comments and doc comments included.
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

/// Tokens that would mean the shell computes ranging or hysteresis itself.
const SHELL_FORBIDDEN: &[&str] = &[
    "path_loss_distance_m",
    "room_confidence",
    "multilaterate",
    "beats_by_margin",
    "differs_by_more_than",
    "RssiFilter",
    "normalize_address",
    "powf",
    "f64",
];

/// Tokens that would mean the shell keeps a second copy of the payload or path layout.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "json!",
    "BTreeMap",
    "BTreeSet",
    "serde_json",
    "Schema::new",
    "PresenceRoomPayload {",
    "RoomOccupancyPayload {",
    "OccupancyState {",
];

/// The functions each pure module's production region must actually define.
const REQUIRED_FUNCTIONS: &[(&str, &[&str])] = &[
    (
        "src/config.rs",
        &[
            "fn validate",
            "fn normalize_address",
            "fn is_valid_slug",
            "fn is_valid_source_id",
            "fn rooms",
        ],
    ),
    (
        "src/core.rs",
        &[
            "fn reduce",
            "fn apply_advertisement",
            "fn apply_tick",
            "fn evaluate_device",
            "fn expire_device",
            "fn refresh_rooms",
            "fn resolve_device",
            "fn room_analysis",
        ],
    ),
    (
        "src/math.rs",
        &[
            "fn path_loss_distance_m",
            "fn beats_by_margin",
            "fn room_confidence",
            "fn multilaterate",
            "fn round_to",
            "fn differs_by_more_than",
            "fn update",
        ],
    ),
    (
        "src/schemas.rs",
        &[
            "fn presence_room_schema",
            "fn room_occupancy_schema",
            "fn room_presence_schemas",
        ],
    ),
    ("src/source.rs", &["fn observation_from_bus_payload"]),
];

/// The clippy lints `src/lib.rs` must deny on every pure module that carries the deny block.
const PURE_DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

/// How many module declarations carry the denied lints.
const PURE_MODULE_COUNT: usize = 4;

/// Personal absolute path prefixes that must never appear in this public repository.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn all_lines(source: &str) -> Vec<(usize, &str)> {
    source
        .lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line))
        .collect()
}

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
        if let Some((start_line, buffer)) = current.as_mut() {
            buffer.push(' ');
            buffer.push_str(trimmed);
            if trimmed.contains(';') {
                out.push((*start_line, buffer.clone()));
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
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let source = fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            out.push((relative, source));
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

const ADDRESS: &str = "AA:BB:CC:DD:EE:01";

fn base_config() -> RoomPresenceConfig {
    RoomPresenceConfig {
        scanners: vec![
            ScannerConfig::new("scanner-kitchen", "kitchen").with_position_m(0.0, 0.0),
            ScannerConfig::new("scanner-hall", "hall").with_position_m(5.0, 0.0),
            ScannerConfig::new("scanner-office", "office").with_position_m(5.0, 5.0),
        ],
        devices: vec![TrackedDevice::new("phone").with_address(ADDRESS)],
        smoothing: RssiSmoothing::Ewma { alpha: 1.0 },
        stale_after_secs: 30,
        dwell_secs: 3,
        distance_margin_m: 0.8,
        max_distance_m: 100.0,
    }
}

fn observation(scanner: &str, rssi_dbm: i16, at_secs: u64) -> RoomObservation {
    RoomObservation {
        address: Some(normalize_address(ADDRESS).expect("valid fixture address")),
        irk_tag: None,
        scanner: scanner.to_string(),
        rssi_dbm,
        at_secs,
    }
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
fn pure_modules_contain_no_effects_anywhere() {
    for module in PURE_MODULES {
        let source = read(module);
        assert_absent(module, &all_lines(&source), PURE_FORBIDDEN);
    }
}

#[test]
fn pure_modules_cannot_abort_the_process() {
    for module in PANIC_FREE_MODULES {
        let source = read(module);
        assert_absent(
            module,
            &production_code_lines(&source),
            PURE_PANIC_FORBIDDEN,
        );
    }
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
fn shell_does_not_compute_ranging_or_hysteresis_itself() {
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
        "RoomPresenceReducer::new",
        "shell.reduce(",
        "RoomInput::Advertisement",
        "RoomInput::Tick",
        "RoomInput::Forget",
        "observation_from_bus_payload",
    ] {
        assert!(
            source.contains(needle),
            "src/adapter.rs must drive the pure core through `{needle}`"
        );
    }
}

#[test]
fn no_source_or_test_file_contains_a_personal_path_or_a_hard_coded_secret() {
    for (name, source) in rust_sources_in("src") {
        for prefix in PERSONAL_PATH_PREFIXES {
            assert!(
                !source.contains(prefix),
                "{name} must not contain a personal path prefix"
            );
        }
        for needle in [
            "password",
            "api_key",
            "Authorization",
            "Bearer ",
            "secret://",
        ] {
            assert!(
                !source.contains(needle),
                "{name} must not contain {needle:?}: a passive locator has no credential"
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
fn the_path_loss_model_matches_its_definition_at_the_reference_point() {
    let one_metre = path_loss_distance_m(-59.0, 0.0, -59.0, 2.0, 100.0).expect("finite");
    assert!((one_metre - 1.0).abs() < 1e-9);
    let ten_metres = path_loss_distance_m(-59.0, 0.0, -79.0, 2.0, 100.0).expect("finite");
    assert!((ten_metres - 10.0).abs() < 1e-9);
    let calibrated = path_loss_distance_m(-59.0, 6.0, -79.0, 2.0, 100.0).expect("finite");
    assert!(calibrated > ten_metres);
    assert_eq!(path_loss_distance_m(f64::NAN, 0.0, -60.0, 2.0, 100.0), None);
    assert_eq!(path_loss_distance_m(-59.0, 0.0, -60.0, 0.0, 100.0), None);
    assert_eq!(
        path_loss_distance_m(-59.0, 0.0, -60.0, 2.0, 100.0).map(|d| d <= 100.0),
        Some(true)
    );
}

#[test]
fn confidence_and_margin_are_bounded_and_monotonic() {
    for distance in [0.0, 1.0, 5.0, 50.0, 100.0] {
        for second in [None, Some(1.0), Some(10.0)] {
            for support in [0usize, 1, 3, 8] {
                let confidence = room_confidence(distance, second, support, 100.0, 0.8);
                assert!((0.0..=1.0).contains(&confidence));
            }
        }
    }
    assert!(math::beats_by_margin(1.0, 2.0, 0.8));
    assert!(!math::beats_by_margin(1.5, 2.0, 0.8));
    assert!(!math::beats_by_margin(f64::NAN, 2.0, 0.8));
}

#[test]
fn multilateration_places_a_point_and_refuses_degenerate_anchors() {
    let point = multilaterate(&[
        (Point::new(0.0, 0.0), 5.0),
        (Point::new(10.0, 0.0), 5.0),
        (Point::new(0.0, 10.0), 5.0),
    ])
    .expect("three non-collinear anchors");
    assert!((point.x_m - 5.0).abs() < 1e-6);
    assert!((point.y_m - 5.0).abs() < 1e-6);

    assert_eq!(multilaterate(&[(Point::new(0.0, 0.0), 1.0)]), None);
    // Three collinear anchors leave the normal equations singular.
    assert_eq!(
        multilaterate(&[
            (Point::new(0.0, 0.0), 1.0),
            (Point::new(1.0, 0.0), 1.0),
            (Point::new(2.0, 0.0), 1.0),
        ]),
        None
    );
}

#[test]
fn hysteresis_stops_two_close_rooms_from_ping_ponging() {
    let mut config = base_config();
    config.dwell_secs = 4;
    config.distance_margin_m = 1.0;
    let mut reducer = RoomPresenceReducer::new("/room-presence", config).expect("valid config");
    reducer.reduce(RoomInput::Advertisement(observation(
        "scanner-kitchen",
        -55,
        1,
    )));
    assert_eq!(
        reducer
            .state()
            .devices
            .get("phone")
            .and_then(|device| device.assigned_room().map(str::to_owned)),
        Some("kitchen".to_string())
    );

    // Alternate a slightly stronger hall and a slightly stronger kitchen for a minute. Neither
    // ever beats the other by the margin, so the assignment must not move once.
    for at_secs in 2..62u64 {
        let (scanner, rssi) = if at_secs % 2 == 0 {
            ("scanner-hall", -52)
        } else {
            ("scanner-kitchen", -53)
        };
        reducer.reduce(RoomInput::Advertisement(observation(
            scanner, rssi, at_secs,
        )));
    }
    assert_eq!(
        reducer
            .state()
            .devices
            .get("phone")
            .and_then(|device| device.assigned_room().map(str::to_owned)),
        Some("kitchen".to_string()),
        "alternating near-equal readings must not move the device"
    );
}

#[test]
fn a_clear_challenger_moves_only_after_the_dwell_and_updates_occupancy() {
    let mut reducer = RoomPresenceReducer::new("/room-presence", base_config()).expect("valid");
    reducer.reduce(RoomInput::Advertisement(observation(
        "scanner-kitchen",
        -55,
        1,
    )));
    let mut moved_at = None;
    for at_secs in 2..12u64 {
        reducer.reduce(RoomInput::Advertisement(observation(
            "scanner-kitchen",
            -90,
            at_secs,
        )));
        reducer.reduce(RoomInput::Advertisement(observation(
            "scanner-hall",
            -45,
            at_secs,
        )));
        if reducer
            .state()
            .devices
            .get("phone")
            .and_then(|device| device.assigned_room())
            == Some("hall")
        {
            moved_at = Some(at_secs);
            break;
        }
    }
    assert_eq!(moved_at, Some(5));
    assert!(
        !reducer
            .state()
            .rooms
            .get("kitchen")
            .expect("kitchen")
            .occupancy
            .occupied
    );
    assert!(
        reducer
            .state()
            .rooms
            .get("hall")
            .expect("hall")
            .occupancy
            .occupied
    );
}

#[test]
fn replaying_a_recorded_walk_is_deterministic() {
    let steps = [
        ("scanner-kitchen", -55, 1),
        ("scanner-hall", -75, 2),
        ("scanner-office", -85, 3),
        ("scanner-kitchen", -60, 4),
        ("scanner-hall", -50, 5),
        ("scanner-hall", -45, 6),
        ("scanner-office", -40, 7),
        ("scanner-office", -42, 8),
    ];

    let mut first = RoomPresenceReducer::new("/room-presence", base_config()).expect("valid");
    let mut second = RoomPresenceReducer::new("/room-presence", base_config()).expect("valid");
    for (scanner, rssi, at_secs) in steps {
        let input = RoomInput::Advertisement(observation(scanner, rssi, at_secs));
        assert_eq!(first.reduce(input.clone()), second.reduce(input));
    }
    assert_eq!(first.state(), second.state());
}

#[test]
fn a_stale_scanner_reading_never_counts_toward_a_fix() {
    let mut config = base_config();
    config.stale_after_secs = 5;
    config.dwell_secs = 0;
    let mut reducer = RoomPresenceReducer::new("/room-presence", config).expect("valid");
    reducer.reduce(RoomInput::Advertisement(observation(
        "scanner-kitchen",
        -55,
        1,
    )));
    // Hall is heard much later; kitchen is now older than the expiry window.
    reducer.reduce(RoomInput::Advertisement(observation(
        "scanner-hall",
        -45,
        10,
    )));
    assert_eq!(
        reducer
            .state()
            .devices
            .get("phone")
            .and_then(|device| device.assigned_room()),
        Some("hall")
    );
    // Let everything expire.
    reducer.reduce(RoomInput::Tick { at_secs: 20 });
    let device = reducer.state().devices.get("phone").expect("tracked");
    assert!(!device.located());
    assert_eq!(device.confidence, 0.0);
}

#[test]
fn random_advertisements_never_panic_and_the_device_table_is_bounded() {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut reducer = RoomPresenceReducer::new("/room-presence", base_config()).expect("valid");
    for _ in 0..2_000 {
        let value = next();
        let scanner = match value % 5 {
            0 => "scanner-kitchen",
            1 => "scanner-hall",
            2 => "scanner-office",
            3 => "unknown-scanner",
            _ => "scanner-kitchen",
        };
        let rssi = i16::try_from(value % 400).unwrap_or(0) - 200;
        let at_secs = (value >> 8) % 10_000;
        let address = if value % 7 == 0 {
            Some("112233445566".to_string())
        } else {
            normalize_address(ADDRESS)
        };
        reducer.reduce(RoomInput::Advertisement(RoomObservation {
            address,
            irk_tag: None,
            scanner: scanner.to_string(),
            rssi_dbm: rssi,
            at_secs,
        }));
    }
    assert!(reducer.state().devices.len() <= 64);
    assert!(reducer.state().rooms.len() <= 32);
}

#[test]
fn hostile_math_inputs_are_refused_without_panicking() {
    let hostile = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -1.0,
        0.0,
        1e308,
        -1e308,
    ];
    for value in hostile {
        let _ = path_loss_distance_m(value, value, value, value, value);
        let _ = room_confidence(value, Some(value), 1, value, value);
        let _ = multilaterate(&[
            (Point::new(value, value), value),
            (Point::new(1.0, value), 1.0),
            (Point::new(value, 1.0), 1.0),
        ]);
    }
}

#[test]
fn occupied_payload_is_byte_compatible_with_the_canonical_occupancy_schema() {
    let payload = CanonicalOccupancyState { occupied: true };
    let encoded = serde_json::to_value(&payload).expect("serializes");
    assert_eq!(encoded, json!({ "occupied": true }));
    assert_eq!(
        occupancy_schema().json_schema["properties"]["occupied"]["type"],
        json!("boolean")
    );
    assert_eq!(CanonicalOccupancyState::schema_name(), occupancy());
}

#[test]
fn every_emitted_schema_is_standard_and_registered() {
    let descriptors = room_presence_schemas();
    let names: Vec<String> = descriptors
        .iter()
        .map(|schema| schema.name.to_string())
        .collect();
    for expected in [
        "presence.room@1",
        "presence.room.occupancy@1",
        "occupancy@1",
    ] {
        assert!(names.iter().any(|name| name == expected), "{expected}");
    }
    for descriptor in descriptors {
        assert_eq!(
            descriptor.safety,
            wrath_core::SafetyClass::Standard,
            "{} must be Standard",
            descriptor.name
        );
    }
    assert_eq!(
        room_presence_emitted_schema_names(),
        vec![presence_room(), room_occupancy(), occupancy()]
    );
    assert_eq!(
        presence_room_schema().name,
        presence_room(),
        "the presence.room@1 descriptor must match its name"
    );
    assert_eq!(
        room_occupancy_schema().name,
        room_occupancy(),
        "the presence.room.occupancy@1 descriptor must match its name"
    );
    assert_eq!(ble_advertisement().as_str(), "ble.advertisement@1");
}

#[test]
fn addresses_are_normalized_and_hostile_identity_strings_are_refused() {
    assert_eq!(
        normalize_address("AA:BB:CC:DD:EE:01").as_deref(),
        Some("aabbccddee01")
    );
    assert_eq!(
        normalize_address("aa-bb-cc-dd-ee-01").as_deref(),
        Some("aabbccddee01")
    );
    for hostile in [
        "",
        "..",
        "aabbccddee0",
        "aabbccddee01ff",
        "zzzzzzzzzzzz",
        "aa:bb:cc:dd:ee:01/../../etc",
        "  ",
    ] {
        assert_eq!(normalize_address(hostile), None, "{hostile:?}");
    }
}

#[test]
fn an_effect_free_tick_never_emits_a_duplicate_room_payload() {
    let mut reducer = RoomPresenceReducer::new("/room-presence", base_config()).expect("valid");
    let first = reducer.reduce(RoomInput::Advertisement(observation(
        "scanner-kitchen",
        -55,
        1,
    )));
    assert!(first
        .iter()
        .any(|effect| matches!(effect, RoomEffect::MountThing { .. })));
    let second = reducer.reduce(RoomInput::Tick { at_secs: 2 });
    assert!(
        !second.iter().any(|effect| matches!(
            effect,
            RoomEffect::EmitPresence { .. } | RoomEffect::EmitRoomOccupancy { .. }
        )),
        "an unchanged fix must not republish: {second:?}"
    );
}
