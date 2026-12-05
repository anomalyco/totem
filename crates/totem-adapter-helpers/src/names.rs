//! The name a person gave a helper, published so the hub shows it exactly as it was typed.
//!
//! A helper's path is made from its name (`Guest mode` lives at `/helpers/guest-mode`), and a
//! name made back up from a path can only guess the capitals (`Guest Mode`). So every input
//! helper publishes its configured name as a retained `name@1` Fact, `{ "name": "Guest mode" }`,
//! once at start; the hub's device list shows that name instead of one made from the path.

use serde_json::{json, Value};
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{SdkResult, ThingHandle};

/// Schema of the name Fact.
pub const NAME_SCHEMA: &str = "name@1";

/// The `name@1` schema name.
pub fn name() -> SchemaName {
    SchemaName::parse(NAME_SCHEMA).expect("static name@1 schema is valid")
}

/// The `name@1` descriptor: one retained, standard Fact carrying the name as given.
pub fn name_schema() -> Schema {
    Schema::new(
        name(),
        json!({
            "type": "object",
            "required": ["name"],
            "additionalProperties": false,
            "properties": {
                "name": { "type": "string", "minLength": 1, "maxLength": crate::config::MAX_NAME_LEN }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("The name a person gave a device, shown exactly as it was typed")
}

/// The `name@1` payload for `name`.
pub fn name_payload(name: &str) -> Value {
    json!({ "name": name })
}

/// Publishes `name` for `thing`.
///
/// # Errors
///
/// Returns the error the bus reported.
pub fn publish(thing: &ThingHandle, name: &str) -> SdkResult<()> {
    thing.emit(self::name(), name_payload(name)).map(|_id| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_carried_exactly_as_given() {
        assert_eq!(name_payload("Guest mode"), json!({ "name": "Guest mode" }));
        assert_eq!(name().as_str(), NAME_SCHEMA);
        let schema = name_schema();
        assert!(schema.retained, "a late subscriber must still see the name");
        assert_eq!(schema.safety, SafetyClass::Standard);
    }
}
