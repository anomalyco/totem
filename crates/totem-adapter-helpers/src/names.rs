//! The name a person gave a helper, published so the hub shows it exactly as it was typed.
//!
//! A helper's path is made from its name (`Guest mode` lives at `/helpers/guest-mode`), and a
//! name made back up from a path can only guess the capitals (`Guest Mode`). So every input
//! helper publishes its configured name as a retained `name@1` Fact, `{ "name": "Guest mode" }`,
//! once at start; the hub's device list shows that name instead of one made from the path.
//!
//! The definition is the hub's one shared definition of `name@1` ([`totem_adapter_sdk::names`]).

pub use totem_adapter_sdk::names::{name, name_payload, name_schema, publish, NAME_SCHEMA};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use totem_adapter_sdk::totem_core::SafetyClass;

    #[test]
    fn the_name_is_carried_exactly_as_given() {
        assert_eq!(name_payload("Guest mode"), json!({ "name": "Guest mode" }));
        assert_eq!(name().as_str(), NAME_SCHEMA);
        let schema = name_schema();
        assert!(schema.retained, "a late subscriber must still see the name");
        assert_eq!(schema.safety, SafetyClass::Standard);
    }
}
