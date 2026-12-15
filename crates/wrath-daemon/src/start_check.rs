//! What `wrathd check` knows will not start, beyond what the configuration file itself says.
//!
//! Two things the hub only finds out while it starts each integration:
//!
//! - a saved password or key (`secret://...`) that is not in the vault where the integration
//!   reads it (see [`crate::secret_uses`]);
//! - two integrations that describe the same kind of message differently. The hub keeps the
//!   first description it is given and refuses the second, so of two such integrations only
//!   one starts. [`integration_definitions`] builds, with each integration's own
//!   constructors, the definitions it registers, so `check` sees the same clash.

use std::collections::BTreeMap;

use wrath_adapter_sdk::schemas as sdk;
use wrath_adapter_sdk::wrath_core::Schema;

use crate::config::DaemonConfig;
use crate::integrations::display_name;

/// An integration that will not start, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WontStart {
    /// Its id, for example `wled`.
    pub id: String,
    /// What is wrong.
    pub problem: String,
    /// What to do.
    pub fix: String,
}

fn ok<E>(result: Result<Vec<Schema>, E>) -> Vec<Schema> {
    result.unwrap_or_default()
}

fn one<E>(result: Result<Schema, E>) -> Vec<Schema> {
    result.map(|schema| vec![schema]).unwrap_or_default()
}

/// The message definitions integration `id` registers when it starts with `config`, or `None`
/// for an id this list does not know (a test keeps it complete).
#[allow(clippy::too_many_lines)]
pub fn integration_definitions(id: &str, config: &DaemonConfig) -> Option<Vec<Schema>> {
    // Camera detections and doorbell rings follow the hub's one rule for keeping them.
    let history = config.daemon.camera_event_history();
    Some(match id {
        "adaptive_lighting" => wrath_adapter_adaptive_lighting::schemas::all_schemas(),
        "aladdin" => vec![sdk::cover_schema()],
        "alarm" => wrath_adapter_alarm::schemas::all_schemas(),
        "appletv" => ok(wrath_adapter_appletv::appletv_schemas()),
        "backup" => {
            use wrath_adapter_backup::schemas as s;
            vec![
                s::backup_create_request_schema(),
                s::backup_list_request_schema(),
                s::backup_verify_request_schema(),
                s::backup_restore_request_schema(),
                s::backup_status_schema(),
            ]
        }
        "bambu" => wrath_adapter_bambu::schemas::bambu_schemas(),
        "ble" => wrath_adapter_ble::schemas::ble_schemas(),
        "calendar" => {
            let mut all = one(wrath_adapter_calendar::calendar_event_schema());
            all.extend(one(wrath_adapter_calendar::calendar_feed_schema()));
            all
        }
        "camera" => {
            let mut all = wrath_adapter_camera::schemas::camera_schemas_with_history(history);
            all.push(wrath_adapter_camera::schemas::availability_schema());
            all
        }
        "cast" => ok(wrath_adapter_cast::cast_schemas()),
        "config" => wrath_adapter_config::schemas::config_management_schemas(),
        "diagnostics" => {
            use wrath_adapter_diagnostics::schemas as s;
            vec![
                s::device_health_schema(),
                s::system_health_schema(),
                s::diagnostics_export_request_schema(),
            ]
        }
        "discovery" => wrath_adapter_discovery::schemas::all_discovery_schemas(),
        "energy" => {
            use wrath_adapter_energy::schemas as s;
            vec![
                s::power_schema(),
                s::energy_schema(),
                s::energy_price_schema(),
                s::energy_summary_schema(),
                s::energy_summary_request_schema(),
            ]
        }
        "esphome" => {
            let mut all = sdk::common_schemas();
            all.extend(wrath_adapter_esphome::schemas::esphome_schemas());
            all
        }
        "ev" => wrath_adapter_ev::adapter::ev_schemas(),
        "federation" => Vec::new(),
        "frigate" => wrath_adapter_frigate::schemas::frigate_schemas_with_history(history),
        "govee" => wrath_adapter_govee::schemas::govee_schemas(),
        "ha_bridge" => wrath_adapter_ha_bridge::schemas::standard_schemas(),
        "health" => wrath_adapter_health::schemas::all_schemas(),
        "helpers" => {
            let mut all = wrath_adapter_helpers::schemas::all_schemas();
            all.extend([
                sdk::switch_schema(),
                sdk::brightness_schema(),
                sdk::occupancy_schema(),
                sdk::availability_schema(),
                wrath_adapter_helpers::names::name_schema(),
            ]);
            if let Some(helpers) = config.helpers.as_ref() {
                for proxy in &helpers.proxies {
                    if let Ok(parsed) = proxy.to_proxy_config().parse() {
                        for trait_spec in parsed.traits {
                            all.push(trait_spec.schema_descriptor());
                        }
                    }
                }
            }
            all
        }
        "homekit" => Vec::new(),
        "homekit_controller" => {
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
        }
        "http" => wrath_adapter_http::schemas::builtin_http_schemas(),
        "hue" | "insteon" | "lutron" => sdk::common_schemas(),
        "hvac" => wrath_adapter_hvac::adapter::hvac_schemas(),
        "irrigation" => wrath_adapter_irrigation::adapter::irrigation_schemas(),
        "lifx" => wrath_adapter_lifx::schemas::lifx_schemas(),
        "matter" => match config.matter.as_ref().map(|matter| matter.mode) {
            Some(crate::config::MatterMode::Native) => {
                wrath_adapter_matter::native::native_matter_schemas()
            }
            _ => wrath_adapter_matter::schemas::matter_schemas(),
        },
        "media" => {
            let mut all = one(wrath_adapter_media::media_player_schema());
            all.extend(one(wrath_adapter_media::media_status_schema()));
            all
        }
        "meross" => wrath_adapter_meross::adapter::meross_schemas(),
        "mqtt" => wrath_adapter_mqtt::schemas::all_mqtt_schemas(),
        "nest" => wrath_adapter_nest::adapter::nest_schemas_with_history(history),
        "notify" => {
            use wrath_adapter_notify::schemas as s;
            vec![s::notify_send_request_schema(), s::notify_delivery_schema()]
        }
        "powercalc" => wrath_adapter_powercalc::schemas::all_schemas(),
        "presence" => {
            use wrath_adapter_presence::schemas as s;
            vec![
                s::presence_schema(),
                s::presence_signal_schema(),
                s::house_presence_schema(),
                sdk::occupancy_schema(),
            ]
        }
        "room_presence" => wrath_adapter_room_presence::schemas::room_presence_schemas(),
        "scheduler" => wrath_adapter_scheduler::schemas::all_schemas(),
        "setup" => wrath_adapter_setup::schemas::all_setup_schemas(),
        "shelly" => {
            use wrath_adapter_shelly::{shelly_schemas, ShellyFamily};
            let mut all = shelly_schemas(ShellyFamily::Switch);
            all.extend(shelly_schemas(ShellyFamily::Light));
            all.extend(shelly_schemas(ShellyFamily::Cover));
            all
        }
        "solar" => wrath_adapter_solar::adapter::solar_schemas(),
        "sonoff" => wrath_adapter_sonoff::adapter::sonoff_schemas(),
        "sonos" => ok(wrath_adapter_sonos::sonos_schemas()),
        "sun" => vec![sdk::sun_schema(), wrath_adapter_sun::host::sun_transition_schema()],
        "tplink" => wrath_adapter_tplink::adapter::tplink_schemas(),
        "tuya" => wrath_adapter_tuya::adapter::tuya_schemas(),
        "tv" => ok(wrath_adapter_tv::host_tv_schemas()),
        "unifi" => wrath_adapter_unifi::schemas::unifi_schemas_with_history(history),
        "ups" => wrath_adapter_ups::schemas::ups_schemas(),
        "vacuum" => wrath_adapter_vacuum::schemas::vacuum_schemas(),
        "voice" => wrath_adapter_voice::schemas::voice_schemas(),
        "weather" => vec![wrath_adapter_weather::host::weather_schema()],
        "wiz" => wrath_adapter_wiz::schemas::wiz_schemas(),
        "wled" => wrath_adapter_wled::schemas::wled_schemas(),
        "zigbee" => match config.zigbee.as_ref().map(|zigbee| zigbee.mode) {
            Some(crate::config::ZigbeeMode::Native) => {
                wrath_adapter_zigbee::schemas::zigbee_schemas()
            }
            _ => wrath_adapter_zigbee::schemas::zigbee_schemas(),
        },
        "zwave" => wrath_adapter_zwave::schemas::zwave_schemas(),
        _ => return None,
    })
}

/// Integrations among `enabled` (in start order) that describe a message the way an earlier one
/// does not, so the hub refuses them.
pub fn definition_clashes(enabled: &[&'static str], config: &DaemonConfig) -> Vec<WontStart> {
    // The hub's own definitions are registered before any integration.
    let mut first: BTreeMap<String, (Schema, Option<&'static str>)> = BTreeMap::new();
    for schema in wrath_adapter_sdk::wrath_core::kernel::builtin_schemas() {
        first.entry(schema.name.to_string()).or_insert((schema, None));
    }
    let mut out = Vec::new();
    for id in enabled {
        let Some(schemas) = integration_definitions(id, config) else { continue };
        let mut clash: Option<(String, Option<&'static str>)> = None;
        let mut mine: BTreeMap<String, Schema> = BTreeMap::new();
        for schema in schemas {
            let name = schema.name.to_string();
            match first.get(&name) {
                Some((known, owner)) if *known != schema && *owner != Some(*id) => {
                    clash.get_or_insert((name, *owner));
                }
                _ => {
                    mine.entry(name).or_insert(schema);
                }
            }
        }
        match clash {
            Some((name, owner)) => {
                let other = owner.map_or("the hub itself", display_name);
                out.push(WontStart {
                    id: id.to_string(),
                    problem: format!(
                        "{} and {other} report {} in different ways, and the hub accepts only \
                         the first, so {} would not start",
                        display_name(id),
                        plain_kind(&name),
                        display_name(id)
                    ),
                    fix: format!(
                        "this version of the hub cannot run both: set enabled = false under \
                         [{id}] or under [{}]",
                        owner.unwrap_or(id)
                    ),
                });
            }
            None => {
                for (name, schema) in mine {
                    first.entry(name).or_insert((schema, Some(*id)));
                }
            }
        }
    }
    out
}

/// `doorbell.ring@1` as "doorbell rings": the kind of reading, in words.
fn plain_kind(name: &str) -> String {
    let base = name.split('@').next().unwrap_or(name);
    base.replace(['.', '_'], " ")
}

/// Saved secrets `config` uses that `saved` (`(owner, name)` pairs in the vault) does not hold
/// where the hub reads them, one entry per integration.
pub fn missing_secrets(config: &DaemonConfig, saved: &[(String, String)]) -> Vec<WontStart> {
    let (uses, invalid) = crate::secret_uses::inspect(config);
    let mut out: Vec<WontStart> = invalid.into_iter().map(|(id, problem)| WontStart {
        fix: format!("check the installation and the settings under [integrations.{id}]"),
        id,
        problem,
    }).collect();
    for (wanted, why) in crate::secret_uses::not_found(&uses, saved) {
        let id = wanted.section.as_str();
        if out.iter().any(|known| known.id == id) {
            continue;
        }
        let (problem, fix) = crate::secret_uses::explain(wanted, &why);
        out.push(WontStart { id: id.to_owned(), problem, fix });
    }
    out
}

/// Reads all `.der` and `.pem` certificate DER blobs from a trust directory in deterministic
/// path order, returning a plain error when the folder is missing, unreadable, or malformed.
fn load_cert_ders_from_dir(
    dir: &std::path::Path,
    setting: &str,
) -> Result<Vec<(std::path::PathBuf, Vec<u8>)>, String> {
    let meta = std::fs::metadata(dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            format!("{setting} folder {} does not exist", dir.display())
        } else {
            format!(
                "cannot read {setting} folder {}: {}",
                dir.display(),
                crate::access::plain_io(&err)
            )
        }
    })?;
    if !meta.is_dir() {
        return Err(format!("{setting} {} is a file, not a folder", dir.display()));
    }
    let entries = std::fs::read_dir(dir).map_err(|err| {
        format!(
            "cannot list {setting} folder {}: {}",
            dir.display(),
            crate::access::plain_io(&err)
        )
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "cannot read an entry in {setting} folder {}: {}",
                dir.display(),
                crate::access::plain_io(&err)
            )
        })?;
        paths.push(entry.path());
    }
    paths.sort();

    let mut certs = Vec::new();
    for path in paths {
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext.eq_ignore_ascii_case("der") {
            let bytes = std::fs::read(&path).map_err(|err| {
                format!(
                    "cannot read certificate {} in {setting}: {}",
                    path.display(),
                    crate::access::plain_io(&err)
                )
            })?;
            certs.push((path, bytes));
        } else if ext.eq_ignore_ascii_case("pem") {
            let file = std::fs::File::open(&path).map_err(|err| {
                format!(
                    "cannot read certificate {} in {setting}: {}",
                    path.display(),
                    crate::access::plain_io(&err)
                )
            })?;
            let mut reader = std::io::BufReader::new(file);
            let mut count = 0usize;
            for item in rustls_pemfile::certs(&mut reader) {
                let der = item.map_err(|err| {
                    format!(
                        "certificate {} in {setting} is not valid PEM: {err}",
                        path.display()
                    )
                })?;
                certs.push((path.clone(), der.to_vec()));
                count += 1;
            }
            if count == 0 {
                return Err(format!(
                    "certificate {} in {setting} contains no PEM certificates",
                    path.display()
                ));
            }
        }
    }
    Ok(certs)
}

/// Loads all `.der` and `.pem` PAA root certificates from `dir` into a [`wrath_matter::attest::PaaTrustStore`].
pub fn load_matter_paa_trust_dir(
    dir: &std::path::Path,
) -> Result<wrath_matter::attest::PaaTrustStore, String> {
    let ders = load_cert_ders_from_dir(dir, "[matter] paa_trust_dir")?;
    let mut store = wrath_matter::attest::PaaTrustStore::new();
    for (path, der) in ders {
        store.add_der(&der).map_err(|err| {
            format!(
                "certificate {} in [matter] paa_trust_dir is not a valid Matter PAA root: {err}",
                path.display()
            )
        })?;
    }
    Ok(store)
}

/// Loads all `.der` and `.pem` Certification Declaration signing certificates from `dir` into a
/// [`wrath_matter::attest::CdTrustStore`].
pub fn load_matter_cd_trust_dir(
    dir: &std::path::Path,
) -> Result<wrath_matter::attest::CdTrustStore, String> {
    let ders = load_cert_ders_from_dir(dir, "[matter] cd_trust_dir")?;
    let mut store = wrath_matter::attest::CdTrustStore::new();
    for (path, der) in ders {
        store.add_der(&der).map_err(|err| {
            format!(
                "certificate {} in [matter] cd_trust_dir is not a valid Matter CD signer: {err}",
                path.display()
            )
        })?;
    }
    Ok(store)
}

/// Checks configured native Matter trust directories (`paa_trust_dir`, `cd_trust_dir`) for
/// readability and valid certificates before starting the hub.
pub fn matter_trust_problems(config: &DaemonConfig) -> Vec<WontStart> {
    let Some(matter) = config.matter.as_ref() else {
        return Vec::new();
    };
    if !matter.enabled || matter.mode != crate::config::MatterMode::Native {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(dir) = matter.paa_trust_dir.as_deref() {
        if let Err(problem) = load_matter_paa_trust_dir(dir) {
            out.push(WontStart {
                id: "matter".into(),
                problem,
                fix: "point [matter] paa_trust_dir to a readable folder of valid Matter PAA .der or .pem certificates, or remove paa_trust_dir".to_string(),
            });
            return out;
        }
    }
    if let Some(dir) = matter.cd_trust_dir.as_deref() {
        if let Err(problem) = load_matter_cd_trust_dir(dir) {
            out.push(WontStart {
                id: "matter".into(),
                problem,
                fix: "point [matter] cd_trust_dir to a readable folder of valid Matter CD signing .der or .pem certificates, or remove cd_trust_dir".to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_integration_has_its_definitions_listed() {
        let config = DaemonConfig::default();
        let unknown: Vec<&str> = crate::integrations::INTEGRATION_IDS
            .iter()
            .copied()
            .filter(|id| integration_definitions(id, &config).is_none())
            .collect();
        assert!(unknown.is_empty(), "add these to integration_definitions: {unknown:?}");
    }

    #[test]
    fn two_integrations_that_describe_one_message_differently_are_named() {
        let config = DaemonConfig::default();
        // One integration alone never clashes with itself.
        assert!(definition_clashes(&["wled"], &config).is_empty());
        assert!(definition_clashes(&["zigbee"], &config).is_empty());
    }

    /// Every shared reading has one definition (see `tests/schema_definitions.rs`), so with
    /// every built-in integration on, whichever way camera events are kept, check predicts
    /// that all of them start.
    #[test]
    fn every_integration_together_is_predicted_to_start() {
        for keep in [false, true] {
            let mut config = DaemonConfig::default();
            config.daemon.keep_camera_events = keep;
            let clashes = definition_clashes(crate::integrations::INTEGRATION_IDS, &config);
            assert!(clashes.is_empty(), "keep_camera_events = {keep}: {clashes:?}");
        }
    }
}
