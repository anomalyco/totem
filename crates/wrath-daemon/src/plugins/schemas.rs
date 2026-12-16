//! Plugins name capabilities. The hub registers the same descriptors as built-in adapters.

use wrath_adapter_sdk::schemas as sdk;
use wrath_core::{CoreError, EventBus, Schema};
use wrath_plugin_host::traits::ALL_TRAITS;

/// The traits the engine publishes for every plugin's Things, whatever their profile.
pub const HOST_TRAITS: &[&str] = &["availability", "name"];

/// The hub's descriptor for the trait `name` (`switch`, `lock`, `availability`, ...).
pub fn descriptor(name: &str) -> Option<Schema> {
    if name == "name" {
        return Some(wrath_adapter_sdk::names::name_schema());
    }
    if name == sdk::traits::AVAILABILITY.name {
        return Some(sdk::traits::AVAILABILITY.to_schema());
    }
    wrath_plugin_host::traits::standard_trait(name)
        .map(|spec| spec.to_schema())
        .or_else(|| {
            wrath_plugin_host::traits::service_schemas()
                .into_iter()
                .find(|schema| schema.name.family() == name)
        })
}

/// Every definition a plugin's Things may use: the standard and extended traits, the host's
/// own, and the answer a refused request carries.
pub fn hub_schemas() -> Vec<Schema> {
    let mut all: Vec<Schema> = ALL_TRAITS
        .iter()
        .map(|spec| spec.to_schema())
        .chain(HOST_TRAITS.iter().copied().filter_map(descriptor))
        .collect();
    all.extend(wrath_plugin_host::traits::service_schemas());
    all.push(sdk::adapter_error_schema());
    all.push(wrath_adapter_sdk::adapter_ack_schema());
    for s in &mut all {
        if s.name.family() == "presence" {
            *s = wrath_adapter_presence::schemas::presence_schema();
        }
    }
    all
}

/// Registers [`hub_schemas`] on `bus` as root. The same definitions the built-in integrations
/// register, so registering them again changes nothing.
pub fn register(bus: &EventBus) -> Result<(), CoreError> {
    register_history(bus, Default::default())
}

pub(crate) fn register_history(
    bus: &EventBus,
    history: sdk::CameraEventHistory,
) -> Result<(), CoreError> {
    for mut schema in hub_schemas() {
        match schema.name.family() {
            "detection" => schema = sdk::detection_schema(history),
            "doorbell.ring" => schema = sdk::doorbell_ring_schema(history),
            _ => {}
        }
        bus.schemas().register(schema)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_core::{ProfileTrait, SafetyClass};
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
                    || matches!(family.as_str(), "adapter.error" | "adapter.ack")
                    || descriptor(&family).is_some(),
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
                standard_trait(name).unwrap().actuates(),
                "{name} must keep confirm on"
            );
        }
        for schema in hub_schemas()
            .iter()
            .filter(|s| s.safety == SafetyClass::Critical)
        {
            if matches!(schema.name.family(), "printer3d" | "media.announce") {
                continue;
            }
            let spec = standard_trait(schema.name.family())
                .expect("a Critical schema is a standard trait");
            assert!(
                spec.actuates() && spec.accepts_requests(),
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
    fn services_share_the_other_integrations_descriptors() {
        let bus = EventBus::new("service-schemas");
        bus.schemas()
            .register(wrath_adapter_alarm::notify_send_request_schema())
            .unwrap();
        bus.schemas().register(sdk::media_player_schema()).unwrap();
        register(&bus).unwrap();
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
