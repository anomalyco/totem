//! Versioned Totem Schema helpers used by `totem-adapter-http`.

use totem_adapter_sdk::totem_core::{Schema, SchemaName};

pub fn clock_tick() -> SchemaName {
    SchemaName::parse("clock.tick@1").expect("static schema valid")
}

pub fn availability() -> SchemaName {
    SchemaName::parse("availability@1").expect("static schema valid")
}

pub fn builtin_http_schemas() -> Vec<Schema> {
    vec![
        totem_adapter_sdk::schemas::clock_tick_schema(),
        totem_adapter_sdk::schemas::availability_schema(),
    ]
}
