//! One message name, one definition, across every integration the hub can start.
//!
//! The hub refuses a second registration of a schema name whose definition differs from the
//! first (`CoreError::SchemaConflict`), so two integrations that each ship their own
//! `energy.kwh@1` cannot run side by side: whichever starts second fails. Nothing per crate can
//! see that, because each crate is right on its own.
//!
//! This check builds, with each integration's own public constructors, every definition every
//! built-in integration registers (at the hub's default settings where a definition depends on
//! one), adds the hub's own built-in definitions, and fails when one name has two definitions.
//! A name shared on purpose is defined once, in `wrath_adapter_sdk::schemas`, and every
//! integration that uses it registers that one constructor.
//!
//! Two guards keep the walk complete:
//!
//! - every `crates/wrath-adapter-*` folder on disk has an entry in [`sources`], so a new
//!   integration fails here until it is walked;
//! - every schema name an integration's production code passes to `Schema::new` (read from the
//!   source, resolving a literal, a `const`, or a name function in the same crate) is one this
//!   check builds for that integration, so a new definition cannot hide behind a constructor
//!   the walk does not call.

use std::collections::{BTreeMap, BTreeSet};


use std::path::{Path, PathBuf};

use wrath_adapter_sdk::wrath_core::Schema;

/// One walked source: the crate folder it lives in, a label, and the definitions it registers.
struct Source {
    dir: &'static str,
    label: &'static str,
    schemas: Vec<Schema>,
}

fn source(dir: &'static str, label: &'static str, schemas: Vec<Schema>) -> Source {
    Source { dir, label, schemas }
}

fn ok<E: std::fmt::Debug>(result: Result<Vec<Schema>, E>, what: &str) -> Vec<Schema> {
    result.unwrap_or_else(|err| panic!("{what} could not build its schemas: {err:?}"))
}

fn one<E: std::fmt::Debug>(result: Result<Schema, E>, what: &str) -> Schema {
    result.unwrap_or_else(|err| panic!("{what} could not build a schema: {err:?}"))
}

/// Every definition every built-in integration registers at the hub's default settings.
fn sources() -> Vec<Source> {
    sources_with(wrath_daemon::config::DaemonSection::default().camera_event_history())
}

/// Every definition every built-in integration registers, by the integration's own
/// constructors, on a hub whose rule for keeping camera events is `history`.
#[allow(clippy::too_many_lines)]
fn sources_with(history: wrath_adapter_sdk::schemas::CameraEventHistory) -> Vec<Source> {
    use wrath_adapter_sdk::schemas as sdk;

    vec![
        source(
            "wrath-core",
            "the hub's own definitions",
            wrath_adapter_sdk::wrath_core::kernel::builtin_schemas(),
        ),
        source("wrath-adapter-sdk", "shared definitions", {
            let mut all = sdk::common_schemas();
            all.extend(sdk::shared_reading_schemas());
            all.push(sdk::detection_schema(history));
            all.push(sdk::doorbell_ring_schema(history));
            all.push(wrath_adapter_sdk::interpreter::manifest::adapter_ack_schema());
            all.push(wrath_adapter_sdk::interpreter::manifest::adapter_error_schema());
            all.push(wrath_adapter_sdk::names::name_schema());
            all
        }),
        source(
            "wrath-adapter-adaptive-lighting",
            "adaptive lighting",
            wrath_adapter_adaptive_lighting::schemas::all_schemas(),
        ),
        source(
            "wrath-adapter-aladdin",
            "Aladdin Connect",
            vec![sdk::cover_schema()],
        ),
        source(
            "wrath-adapter-alarm",
            "alarm",
            wrath_adapter_alarm::schemas::all_schemas(),
        ),
        source(
            "wrath-adapter-appletv",
            "Apple TV",
            ok(wrath_adapter_appletv::appletv_schemas(), "Apple TV"),
        ),
        source("wrath-adapter-backup", "backup", {
            use wrath_adapter_backup::schemas as s;
            vec![
                s::backup_create_request_schema(),
                s::backup_list_request_schema(),
                s::backup_verify_request_schema(),
                s::backup_restore_request_schema(),
                s::backup_status_schema(),
            ]
        }),
        source(
            "wrath-adapter-bambu",
            "Bambu",
            wrath_adapter_bambu::schemas::bambu_schemas(),
        ),
        source(
            "wrath-adapter-ble",
            "Bluetooth",
            wrath_adapter_ble::schemas::ble_schemas(),
        ),
        source("wrath-adapter-calendar", "calendar", {
            vec![
                one(wrath_adapter_calendar::calendar_event_schema(), "calendar"),
                one(wrath_adapter_calendar::calendar_feed_schema(), "calendar"),
            ]
        }),
        source("wrath-adapter-camera", "camera", {
            let mut all = wrath_adapter_camera::schemas::camera_schemas_with_history(history);
            all.push(wrath_adapter_camera::schemas::availability_schema());
            all
        }),
        source(
            "wrath-adapter-cast",
            "Cast",
            ok(wrath_adapter_cast::cast_schemas(), "Cast"),
        ),
        source(
            "wrath-adapter-clock",
            "clock",
            vec![wrath_adapter_clock::clock_tick_schema()],
        ),
        source(
            "wrath-adapter-config",
            "configuration",
            wrath_adapter_config::schemas::config_management_schemas(),
        ),
        source("wrath-adapter-diagnostics", "diagnostics", {
            use wrath_adapter_diagnostics::schemas as s;
            vec![
                s::device_health_schema(),
                s::system_health_schema(),
                s::diagnostics_export_request_schema(),
            ]
        }),
        source(
            "wrath-adapter-discovery",
            "device discovery",
            wrath_adapter_discovery::schemas::all_discovery_schemas(),
        ),
        source("wrath-adapter-energy", "energy", {
            use wrath_adapter_energy::schemas as s;
            vec![
                s::power_schema(),
                s::energy_schema(),
                s::energy_price_schema(),
                s::energy_summary_schema(),
                s::energy_summary_request_schema(),
            ]
        }),
        source("wrath-adapter-esphome", "ESPHome", {
            let mut all = sdk::common_schemas();
            all.extend(wrath_adapter_esphome::schemas::esphome_schemas());
            all
        }),
        source(
            "wrath-adapter-ev",
            "EV charger",
            wrath_adapter_ev::adapter::ev_schemas(),
        ),
        source("wrath-adapter-federation", "federation", Vec::new()),
        source("wrath-adapter-flow", "routines and scenes", {
            let mut all = wrath_adapter_flow::spec::flow_management_schemas();
            all.extend(wrath_adapter_flow::scene::scene_management_schemas());
            all.extend(wrath_adapter_flow::simulate::simulation_schemas());
            all
        }),
        source(
            "wrath-adapter-frigate",
            "Frigate",
            wrath_adapter_frigate::schemas::frigate_schemas_with_history(history),
        ),
        source(
            "wrath-adapter-govee",
            "Govee",
            wrath_adapter_govee::schemas::govee_schemas(),
        ),
        source(
            "wrath-adapter-ha-bridge",
            "Home Assistant bridge",
            wrath_adapter_ha_bridge::schemas::standard_schemas(),
        ),
        source(
            "wrath-adapter-health",
            "health",
            wrath_adapter_health::schemas::all_schemas(),
        ),
        source("wrath-adapter-helpers", "helpers", {
            let mut all = wrath_adapter_helpers::schemas::all_schemas();
            all.extend([
                sdk::switch_schema(),
                sdk::brightness_schema(),
                sdk::occupancy_schema(),
                wrath_adapter_helpers::names::name_schema(),
            ]);
            all
        }),
        source("wrath-adapter-homekit", "HomeKit bridge", Vec::new()),
        source("wrath-adapter-homekit-controller", "HomeKit devices", {
            use wrath_adapter_homekit_controller::projection as p;
            vec![
                sdk::switch_schema(),
                sdk::brightness_schema(),
                p::color_schema(),
                sdk::color_temp_schema(),
                sdk::temperature_schema(),
                sdk::humidity_schema(),
                p::motion_schema(),
                sdk::occupancy_schema(),
                p::contact_schema(),
                p::lock_schema(),
                sdk::cover_schema(),
                sdk::thermostat_schema(),
                p::fan_schema(),
                p::outlet_schema(),
                p::battery_schema(),
                p::blind_schema(),
                p::security_system_schema(),
                p::smoke_schema(),
                p::co_schema(),
                p::leak_schema(),
                p::illuminance_schema(),
                p::co2_schema(),
                p::air_quality_schema(),
                p::door_schema(),
                p::window_schema(),
                p::valve_schema(),
                p::air_purifier_schema(),
                p::humidifier_schema(),
                p::heater_cooler_schema(),
                p::button_schema(),
                sdk::doorbell_ring_schema(history),
                p::tv_schema(),
                p::media_player_schema(),
            ]
        }),
        source(
            "wrath-adapter-http",
            "HTTP",
            wrath_adapter_http::schemas::builtin_http_schemas(),
        ),
        source("wrath-adapter-hue", "Hue", wrath_adapter_hue::payloads::hue_schemas()),
        source(
            "wrath-adapter-hvac",
            "HVAC",
            wrath_adapter_hvac::adapter::hvac_schemas(),
        ),
        source("wrath-adapter-insteon", "Insteon", sdk::common_schemas()),
        source(
            "wrath-adapter-irrigation",
            "irrigation",
            wrath_adapter_irrigation::adapter::irrigation_schemas(),
        ),
        source(
            "wrath-adapter-lifx",
            "LIFX",
            wrath_adapter_lifx::schemas::lifx_schemas(),
        ),
        source("wrath-adapter-lutron", "Lutron", sdk::common_schemas()),
        source("wrath-adapter-matter", "Matter", {
            let mut all = wrath_adapter_matter::schemas::matter_schemas();
            all.extend(wrath_adapter_matter::native::native_matter_schemas());
            all
        }),
        source("wrath-adapter-media", "media", {
            vec![
                one(wrath_adapter_media::media_player_schema(), "media"),
                one(wrath_adapter_media::media_status_schema(), "media"),
            ]
        }),
        source(
            "wrath-adapter-meross",
            "Meross",
            wrath_adapter_meross::adapter::meross_schemas(),
        ),
        source(
            "wrath-adapter-mqtt",
            "MQTT",
            wrath_adapter_mqtt::schemas::all_mqtt_schemas(),
        ),
        source(
            "wrath-adapter-nest",
            "Nest",
            wrath_adapter_nest::adapter::nest_schemas_with_history(history),
        ),
        source("wrath-adapter-notify", "notifications", {
            use wrath_adapter_notify::schemas as s;
            vec![s::notify_send_request_schema(), s::notify_delivery_schema()]
        }),
        source(
            "wrath-adapter-powercalc",
            "power estimates",
            wrath_adapter_powercalc::schemas::all_schemas(),
        ),
        source("wrath-adapter-presence", "presence", {
            use wrath_adapter_presence::schemas as s;
            vec![
                s::presence_schema(),
                s::presence_signal_schema(),
                s::house_presence_schema(),
                sdk::occupancy_schema(),
            ]
        }),
        source(
            "wrath-adapter-recorder",
            "history",
            wrath_adapter_recorder::recorder_schemas(),
        ),
        source(
            "wrath-adapter-room-presence",
            "room presence",
            wrath_adapter_room_presence::schemas::room_presence_schemas(),
        ),
        source(
            "wrath-adapter-scheduler",
            "scheduler",
            wrath_adapter_scheduler::schemas::all_schemas(),
        ),
        source(
            "wrath-adapter-setup",
            "guided setup",
            wrath_adapter_setup::schemas::all_setup_schemas(),
        ),
        source("wrath-adapter-shelly", "Shelly", {
            use wrath_adapter_shelly::{shelly_schemas, ShellyFamily};
            let mut all = shelly_schemas(ShellyFamily::Switch);
            all.extend(shelly_schemas(ShellyFamily::Light));
            all.extend(shelly_schemas(ShellyFamily::Cover));
            all
        }),
        source(
            "wrath-adapter-solar",
            "solar",
            wrath_adapter_solar::adapter::solar_schemas(),
        ),
        source(
            "wrath-adapter-sonoff",
            "Sonoff",
            wrath_adapter_sonoff::adapter::sonoff_schemas(),
        ),
        source(
            "wrath-adapter-sonos",
            "Sonos",
            ok(wrath_adapter_sonos::sonos_schemas(), "Sonos"),
        ),
        source("wrath-adapter-state", "state store", Vec::new()),
        source("wrath-adapter-sun", "sunrise and sunset", {
            vec![
                sdk::sun_schema(),
                wrath_adapter_sun::host::sun_transition_schema(),
            ]
        }),
        source(
            "wrath-adapter-tplink",
            "TP-Link",
            wrath_adapter_tplink::adapter::tplink_schemas(),
        ),
        source(
            "wrath-adapter-tuya",
            "Tuya",
            wrath_adapter_tuya::adapter::tuya_schemas(),
        ),
        source(
            "wrath-adapter-tv",
            "TV",
            ok(wrath_adapter_tv::host_tv_schemas(), "TV"),
        ),
        source(
            "wrath-adapter-unifi",
            "UniFi Protect",
            wrath_adapter_unifi::schemas::unifi_schemas_with_history(history),
        ),
        source(
            "wrath-adapter-ups",
            "UPS",
            wrath_adapter_ups::schemas::ups_schemas(),
        ),
        source(
            "wrath-adapter-vacuum",
            "vacuum",
            wrath_adapter_vacuum::schemas::vacuum_schemas(),
        ),
        source("wrath-adapter-vault", "vault", Vec::new()),
        source(
            "wrath-adapter-voice",
            "voice",
            wrath_adapter_voice::schemas::voice_schemas(),
        ),
        source(
            "wrath-adapter-weather",
            "weather",
            vec![wrath_adapter_weather::host::weather_schema()],
        ),
        source(
            "wrath-adapter-wiz",
            "WiZ",
            wrath_adapter_wiz::schemas::wiz_schemas(),
        ),
        source(
            "wrath-adapter-wled",
            "WLED",
            wrath_adapter_wled::schemas::wled_schemas(),
        ),
        source("wrath-adapter-zigbee", "Zigbee", {
            let mut all = wrath_adapter_zigbee::schemas::zigbee_schemas();
            all.extend(wrath_adapter_zigbee::schemas::native_zigbee_schemas());
            all
        }),
        source(
            "wrath-adapter-zwave",
            "Z-Wave",
            wrath_adapter_zwave::schemas::zwave_schemas(),
        ),
    ]
}

/// Every name that has more than one definition, with who registers each one.
fn clashes(sources: &[Source]) -> Vec<String> {
    let mut by_name: BTreeMap<String, Vec<(String, Schema)>> = BTreeMap::new();
    for source in sources {
        for schema in &source.schemas {
            by_name
                .entry(schema.name.to_string())
                .or_default()
                .push((format!("{} ({})", source.label, source.dir), schema.clone()));
        }
    }
    let mut out = Vec::new();
    for (name, defs) in by_name {
        let mut distinct: Vec<(Schema, BTreeSet<String>)> = Vec::new();
        for (who, schema) in defs {
            match distinct.iter_mut().find(|(known, _)| *known == schema) {
                Some((_, owners)) => {
                    owners.insert(who);
                }
                None => distinct.push((schema, BTreeSet::from([who]))),
            }
        }
        if distinct.len() > 1 {
            let owners: Vec<String> = distinct
                .iter()
                .map(|(_, owners)| owners.iter().cloned().collect::<Vec<_>>().join(", "))
                .collect();
            out.push(format!(
                "`{name}` has {} definitions: [{}]",
                distinct.len(),
                owners.join("] vs [")
            ));
        }
    }
    out
}

/// Names that still have more than one definition, each waiting on a change to what an
/// integration sends, not only to how it is described. Every entry must still clash: when one
/// is fixed the check fails until its entry is removed, so this list only shrinks.
const NOT_YET_SHARED: &[(&str, &str)] = &[];

#[test]
fn every_schema_name_has_one_definition() {
    let found = clashes(&sources());
    let waiting: BTreeSet<&str> = NOT_YET_SHARED.iter().map(|(name, _)| *name).collect();
    let new: Vec<&String> = found
        .iter()
        .filter(|line| !waiting.iter().any(|name| line.starts_with(&format!("`{name}`"))))
        .collect();
    assert!(
        new.is_empty(),
        "these integrations cannot all run on one hub, because the hub refuses a second, \
         different definition of a name. Define a shared name once in \
         wrath_adapter_sdk::schemas and register that; give names that mean different things \
         different names:\n{}",
        new.iter().map(|line| line.as_str()).collect::<Vec<_>>().join("\n")
    );
    let fixed: Vec<&str> = waiting
        .iter()
        .filter(|name| !found.iter().any(|line| line.starts_with(&format!("`{name}`"))))
        .copied()
        .collect();
    assert!(
        fixed.is_empty(),
        "these names have one definition now; remove them from NOT_YET_SHARED: {fixed:?}"
    );
}

/// Whether camera events are kept is one hub-wide rule, so under either answer every
/// integration that reports them registers the same definition.
#[test]
fn every_schema_name_has_one_definition_whichever_way_camera_events_are_kept() {
    use wrath_adapter_sdk::schemas::CameraEventHistory;
    for history in [CameraEventHistory::LiveOnly, CameraEventHistory::Kept] {
        let found = clashes(&sources_with(history));
        assert!(found.is_empty(), "{history:?}:\n{}", found.join("\n"));
    }
}

#[test]
fn the_check_sees_two_definitions_of_one_name() {
    use wrath_adapter_sdk::schemas as sdk;
    let mut other = sdk::energy_kwh_schema();
    other.description = "Accumulated active energy in kilowatt-hours".to_string();
    let two = [
        source("a", "first", vec![sdk::energy_kwh_schema()]),
        source("b", "second", vec![other]),
    ];
    let found = clashes(&two);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("`energy.kwh@1` has 2 definitions"), "{found:?}");

    let same = [
        source("a", "first", vec![sdk::energy_kwh_schema()]),
        source("b", "second", vec![sdk::energy_kwh_schema()]),
    ];
    assert!(clashes(&same).is_empty());
}

// ---------------------------------------------------------------------------
// The walk is complete
// ---------------------------------------------------------------------------

/// Definitions an integration builds where no public constructor can reach them, and why the
/// name cannot clash. A name listed here is still checked against every other source.
const BUILT_IN_PLACE: &[(&str, &str, &str)] = &[
    (
        "wrath-adapter-vault",
        "vault.",
        "the vault's own notices, built inside its run loop; the vault. prefix is its own",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// `source` with comments removed and every `#[cfg(test)]` item dropped; strings stay.
fn production(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        let rest = &source[i..];
        if rest.starts_with("//") {
            i += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            i += rest.find("*/").map_or(rest.len(), |end| end + 2);
        } else if let Some(raw) = rest.strip_prefix("r#\"") {
            let end = raw.find("\"#").map_or(rest.len(), |end| end + 5);
            out.push_str(&rest[..end]);
            i += end;
        } else if rest.starts_with('"') {
            let mut j = 1;
            while j < rest.len() && rest.as_bytes()[j] != b'"' {
                j += if rest.as_bytes()[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(rest.len());
            out.push_str(&rest[..end]);
            i += end;
        } else if rest.starts_with("'\"'") {
            out.push_str("'\"'");
            i += 3;
        } else if let Some(item) = rest.strip_prefix("#[cfg(test)]") {
            i += skip_item(item) + "#[cfg(test)]".len();
        } else {
            let c = rest.chars().next().expect("a character");
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// Length of the item at the start of `rest`: up to its matching `}`, or its `;`.
fn skip_item(rest: &str) -> usize {
    let mut depth = 0usize;
    for (at, c) in rest.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at + 1;
                }
            }
            ';' if depth == 0 => return at + 1,
            _ => {}
        }
    }
    rest.len()
}

fn is_schema_name(text: &str) -> bool {
    let Some((base, version)) = text.split_once('@') else { return false };
    !base.is_empty()
        && base.starts_with(|c: char| c.is_ascii_lowercase())
        && base.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.'))
        && !version.is_empty()
        && version.chars().all(|c| c.is_ascii_digit())
}

fn string_literals(code: &str) -> Vec<String> {
    code.split('"').skip(1).step_by(2).map(str::to_string).collect()
}

fn identifiers(code: &str) -> Vec<&str> {
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        .collect()
}

/// The text inside the parentheses that open at `open`.
fn parenthesised(code: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (at, c) in code[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &code[open + 1..open + at];
                }
            }
            _ => {}
        }
    }
    &code[open + 1..]
}

/// The first argument of a call whose arguments are `args`.
fn first_argument(args: &str) -> &str {
    let mut depth = 0i32;
    for (at, c) in args.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return &args[..at],
            _ => {}
        }
    }
    args
}

/// What one integration's production code says about names: its `&str` constants and the
/// bodies of its functions, by name.
struct Code {
    text: String,
    consts: BTreeMap<String, String>,
    functions: BTreeMap<String, String>,
}

impl Code {
    fn read(dir: &Path) -> Self {
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files);
        let text: String = files
            .iter()
            .map(|file| production(&std::fs::read_to_string(file).expect("readable source")))
            .collect::<Vec<_>>()
            .join("\n");
        let mut consts = BTreeMap::new();
        for piece in text.split("const ").skip(1) {
            let Some((name, rest)) = piece.split_once(':') else { continue };
            let name = name.trim();
            let Some((kind, value)) = rest.split_once('=') else { continue };
            if kind.trim() == "&str" {
                if let Some(literal) = string_literals(value.split(';').next().unwrap_or("")).first() {
                    consts.insert(name.to_string(), literal.clone());
                }
            }
        }
        let mut functions = BTreeMap::new();
        for (at, _) in text.match_indices("fn ") {
            let rest = &text[at + 3..];
            let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let Some(open) = rest.find('{') else { continue };
            if rest[..open].contains(';') {
                continue;
            }
            let body_len = skip_item(&rest[open..]);
            functions.entry(name).or_insert_with(|| rest[open..open + body_len].to_string());
        }
        Self { text, consts, functions }
    }

    /// The schema name `expression` stands for, when the source says it plainly.
    fn resolve(&self, expression: &str, depth: usize) -> Option<String> {
        if let Some(literal) = string_literals(expression).into_iter().find(|l| is_schema_name(l)) {
            return Some(literal);
        }
        let words = identifiers(expression);
        if let Some(value) = words.iter().find_map(|word| self.consts.get(*word)) {
            return is_schema_name(value).then(|| value.clone());
        }
        if depth == 0 {
            return None;
        }
        let called = words.iter().rev().find(|word| {
            self.functions.contains_key(**word)
                && expression.contains(&format!("{word}("))
                && !matches!(**word, "parse" | "new" | "expect" | "clone" | "to_string")
        })?;
        self.resolve(&self.functions[*called], depth - 1)
    }

    /// Every schema name this code passes to `Schema::new` that the source resolves.
    fn built_names(&self) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for (at, _) in self.text.match_indices("Schema::new(") {
            let open = at + "Schema::new".len();
            let argument = first_argument(parenthesised(&self.text, open));
            if let Some(name) = self.resolve(argument, 3) {
                names.insert(name);
            }
        }
        names
    }
}

#[test]
fn zigbee_walk_includes_both_z2m_and_native_schemas() {
    let sources = sources();
    let zigbee = sources
        .iter()
        .find(|source| source.dir == "wrath-adapter-zigbee")
        .expect("Zigbee source");
    let walked: BTreeSet<String> = zigbee
        .schemas
        .iter()
        .map(|schema| schema.name.to_string())
        .collect();
    for expected in wrath_adapter_zigbee::schemas::zigbee_schemas()
        .into_iter()
        .chain(wrath_adapter_zigbee::schemas::native_zigbee_schemas())
    {
        assert!(
            walked.contains(expected.name.as_str()),
            "Zigbee walk is missing `{}`",
            expected.name
        );
    }
}

#[test]
fn every_integration_folder_is_walked() {
    let walked: BTreeSet<&str> = sources().iter().map(|source| source.dir).collect();
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(workspace_root().join("crates")).expect("crates folder") {
        let name = entry.expect("entry").file_name().to_string_lossy().to_string();
        if name.starts_with("wrath-adapter-") && !walked.contains(name.as_str()) {
            missing.push(name);
        }
    }
    missing.sort();
    assert!(
        missing.is_empty(),
        "add these integrations to sources() in this file, with the definitions they register: \
         {missing:?}"
    );
}

#[test]
fn every_definition_an_integration_builds_is_walked() {
    let root = workspace_root();
    let sources = sources();
    let mut walked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for source in &sources {
        walked
            .entry(source.dir)
            .or_default()
            .extend(source.schemas.iter().map(|schema| schema.name.to_string()));
    }
    let mut missing = Vec::new();
    for (dir, names) in &walked {
        if !dir.starts_with("wrath-adapter-") {
            continue;
        }
        for name in Code::read(&root.join("crates").join(dir)).built_names() {
            let in_place = BUILT_IN_PLACE
                .iter()
                .any(|(owner, prefix, _)| owner == dir && name.starts_with(prefix));
            if !names.contains(&name) && !in_place {
                missing.push(format!("{dir} builds `{name}`"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "these definitions are built where this check cannot see them: call their constructor \
         in sources(), or make one public:\n{}",
        missing.join("\n")
    );
}

#[test]
fn the_reader_resolves_names_the_way_integrations_write_them() {
    let code = Code {
        text: String::new(),
        consts: BTreeMap::from([("TAG".to_string(), "power.watts@1".to_string())]),
        functions: BTreeMap::from([
            ("name".to_string(), "{ SchemaName::parse(\"lock@1\").expect(\"valid\") }".to_string()),
            ("tagged".to_string(), "{ SchemaName::parse(TAG) }".to_string()),
        ]),
    };
    assert_eq!(code.resolve("SchemaName::parse(\"cover@1\").unwrap()", 3).as_deref(), Some("cover@1"));
    assert_eq!(code.resolve("name()", 3).as_deref(), Some("lock@1"));
    assert_eq!(code.resolve("schemas::tagged()?", 3).as_deref(), Some("power.watts@1"));
    assert_eq!(code.resolve("TAG", 3).as_deref(), Some("power.watts@1"));
    assert_eq!(code.resolve("target.mapping.schema.clone()", 3), None);
    assert_eq!(
        production("let a = 1; // \"x@1\"\n#[cfg(test)]\nmod tests { fn t() { \"y@1\"; } }\nlet b = \"http://z\";"),
        "let a = 1; \n\nlet b = \"http://z\";"
    );
}
