//! Device capabilities shared by clients, adapters and the hub.
#![forbid(unsafe_code)]

mod fields;
#[cfg(test)]
mod payload_tests;
mod payloads;
mod values;
pub use fields::*;
pub use payloads::*;
pub use values::*;

#[cfg(feature = "schema")]
mod catalog;
#[cfg(feature = "schema")]
pub use catalog::*;

#[cfg(all(test, feature = "schema"))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashSet;
    use wrath_core::SafetyClass;

    #[test]
    fn catalog_round_trips_and_enforces_critical_writes() {
        let mut names = HashSet::new();
        for spec in ALL_TRAITS {
            assert!(names.insert(spec.name));
            assert_eq!(lookup(spec.name).unwrap().id, spec.id);
            let schema = spec.id.spec().to_schema();
            assert_eq!(schema, spec.to_schema());
            assert_eq!(schema.name.family(), spec.name);
            assert_eq!(schema.retention(), spec.retention);
            assert_eq!(
                spec.hap_write_policy() == HapSafetyRequirement::TimedWriteRequired,
                schema.safety == SafetyClass::Critical
            );
            for key in spec.summary_fields {
                assert!(spec.field(key).is_some(), "{}.{key}", spec.name);
            }
        }
        assert_eq!(STATELESS_PROFILES, ["button"]);
    }

    #[test]
    fn thermostat_keeps_adapter_modes_and_device_setpoint_limits() {
        use thermostat_fields::*;
        let schema = THERMOSTAT.to_schema();
        let properties = &schema.json_schema["properties"];
        for key in [MODE, HVAC_ACTION] {
            assert_eq!(properties[key], json!({"type": "string"}));
        }
        for mode in ["fan_only", "dry", "heat_cool"] {
            assert_eq!(
                THERMOSTAT.read_str(&json!({"mode": mode}), MODE),
                Some(mode)
            );
        }
        for field in [TARGET, HEAT, COOL, CURRENT] {
            assert_eq!(properties[field.canonical], json!({"type": "number"}));
            assert_eq!(field.bounds(), None);
            assert_eq!(field.step(), None);
            for key in field.aliases {
                let mut payload = json!({(*key):20.5});
                assert_eq!(THERMOSTAT.read_f64(&payload, field.canonical), Some(20.5));
                payload[field.canonical] = json!(22.);
                assert_eq!(THERMOSTAT.read_f64(&payload, field.canonical), Some(22.));
            }
        }
        let payload = json!({"mode":"cool","target_mode":"heat"});
        assert_eq!(THERMOSTAT.read_str(&payload, MODE), Some("cool"));
        assert_eq!(
            CONTACT.read_bool(&json!({"contact":true,"open":false}), "open"),
            Some(false)
        );
    }
}
