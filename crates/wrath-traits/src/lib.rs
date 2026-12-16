//! Device capabilities shared by clients, adapters and the hub.
#![forbid(unsafe_code)]

#[cfg(not(feature = "schema"))]
mod fields;
#[cfg(not(feature = "schema"))]
pub use fields::*;

#[cfg(feature = "schema")]
pub use wrath_core::schema::traits::*;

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
    fn thermostat_schema_and_every_alias_use_one_domain() {
        use thermostat_fields::*;
        let schema = THERMOSTAT.to_schema();
        for (field, bounds) in [
            (TARGET, TARGET_BOUNDS),
            (HEAT, RANGE_BOUNDS),
            (COOL, RANGE_BOUNDS),
        ] {
            let prop = &schema.json_schema["properties"][field.canonical];
            assert_eq!(prop["minimum"], bounds.min);
            assert_eq!(prop["maximum"], bounds.max);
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
