//! The hub's own definition of every trait a plugin may name.
//!
//! A plugin never registers a schema: it names standard traits in `[profiles]`, and the hub
//! registers, as root, once a plugin is installed and again before each plugin starts (so before
//! any plugin mounts a Thing), the one shared definition of each
//! (`wrath_adapter_sdk::schemas`, the same constructors the built-in integrations use, so the
//! hub's one-definition rule holds). Whether a trait is `SafetyClass::Critical` is decided here,
//! by the hub, never by a plugin: `lock@1`, `cover@1`, `valve@1` and `security_system@1` are
//! Critical, and `blind@1` is one of the hub's protected kinds, so a family member's change to
//! any of them waits for an approval.

use wrath_adapter_sdk::schemas as sdk;
use wrath_core::{CoreError, EventBus, Schema};
use wrath_plugin_host::traits::ALL_TRAITS;

/// The traits the engine publishes for every plugin's Things, whatever their profile.
pub const HOST_TRAITS: &[&str] = &["availability", "name"];

/// The hub's descriptor for the trait `name` (`switch`, `lock`, `availability`, ...).
pub fn descriptor(name: &str) -> Option<Schema> {
    Some(match name {
        "switch" => sdk::switch_schema(),
        "brightness" => sdk::brightness_schema(),
        "color" => sdk::color_schema(),
        "color_temp" => sdk::color_temp_schema(),
        "fan" => sdk::fan_schema(),
        "blind" => sdk::blind_schema(),
        "cover" => sdk::cover_schema(),
        "lock" => sdk::lock_schema(),
        "valve" => sdk::valve_schema(),
        "thermostat" => sdk::thermostat_schema(),
        "security_system" => sdk::security_system_schema(),
        "media_player" => sdk::media_player_schema(),
        "temperature" => sdk::temperature_schema(),
        "humidity" => sdk::humidity_schema(),
        "occupancy" => sdk::occupancy_schema(),
        "motion" => sdk::motion_schema(),
        "contact" => sdk::contact_schema(),
        "illuminance" => sdk::illuminance_schema(),
        "leak" => sdk::leak_schema(),
        "smoke" => sdk::smoke_schema(),
        "co" => sdk::co_schema(),
        "power" => sdk::power_schema(),
        "energy" => sdk::energy_schema(),
        "energy_price" => sdk::energy_price_schema(),
        "battery" => sdk::battery_schema(),
        "number" => wrath_adapter_esphome::schemas::number_schema(),
        "select" => wrath_adapter_esphome::schemas::select_schema(),
        "button" => sdk::button_schema(),
        "availability" => sdk::availability_schema(),
        "name" => wrath_adapter_sdk::names::name_schema(),
        _ => return None,
    })
}

/// Every definition a plugin's Things may use: the standard and extended traits, the host's
/// own, and the answer a refused request carries.
pub fn hub_schemas() -> Vec<Schema> {
    let mut all: Vec<Schema> = ALL_TRAITS
        .iter()
        .map(|spec| spec.name)
        .chain(HOST_TRAITS.iter().copied())
        .filter_map(descriptor)
        .collect();
    all.push(sdk::adapter_error_schema());
    all
}

/// Registers [`hub_schemas`] on `bus` as root. The same definitions the built-in integrations
/// register, so registering them again changes nothing.
pub fn register(bus: &EventBus) -> Result<(), CoreError> {
    for schema in hub_schemas() {
        bus.schemas().register(schema)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_core::SafetyClass;
    use wrath_plugin_host::traits::standard_trait;

    #[test]
    fn the_descriptor_table_and_all_traits_match() {
        for spec in ALL_TRAITS {
            let schema =
                descriptor(spec.name).unwrap_or_else(|| panic!("no descriptor for {}", spec.name));
            assert_eq!(schema.name.as_str(), format!("{}@1", spec.name));
        }
        for name in HOST_TRAITS {
            assert!(descriptor(name).is_some(), "{name}");
        }
        assert!(
            !descriptor("button").unwrap().retained,
            "button@1 must be non-retained"
        );
        assert!(descriptor("number").unwrap().retained);
        assert!(descriptor("select").unwrap().retained);
        for schema in hub_schemas() {
            let family = schema.name.family().to_string();
            assert!(
                standard_trait(&family).is_some()
                    || HOST_TRAITS.contains(&family.as_str())
                    || family == "adapter.error",
                "{family} is not a supported plugin trait"
            );
        }
    }

    #[test]
    fn every_critical_trait_is_critical_and_actuates() {
        for name in ["lock", "cover", "valve", "security_system"] {
            let schema = descriptor(name).unwrap();
            assert_eq!(schema.safety, SafetyClass::Critical, "{name}");
            assert!(
                standard_trait(name).unwrap().actuates,
                "{name} must keep confirm on"
            );
        }
        for schema in hub_schemas()
            .iter()
            .filter(|s| s.safety == SafetyClass::Critical)
        {
            let spec = standard_trait(schema.name.family())
                .expect("a Critical schema is a standard trait");
            assert!(
                spec.actuates && spec.accepts_requests,
                "{} is Critical but does not actuate",
                schema.name
            );
        }
        assert!(
            sdk::PROTECTED_DEVICE_KINDS.contains(&"blind"),
            "a blind waits for an approval as a protected kind"
        );
        for name in HOST_TRAITS {
            assert_eq!(descriptor(name).unwrap().safety, SafetyClass::Standard);
        }
    }

    #[test]
    fn registering_twice_changes_nothing() {
        let bus = EventBus::new("plugins-schemas".to_string());
        register(&bus).unwrap();
        register(&bus).unwrap();
        let lock = bus.schemas().get(&sdk::lock()).unwrap();
        assert_eq!(lock.safety, SafetyClass::Critical);
        assert!(!bus.schemas().get(&sdk::button()).unwrap().retained);
        assert!(bus
            .schemas()
            .get(&wrath_adapter_esphome::schemas::number())
            .is_some());
        assert!(bus
            .schemas()
            .get(&wrath_adapter_esphome::schemas::select())
            .is_some());
    }
}
