//! Versioned Wrath Schema helpers used by `wrath-adapter-http`.

use wrath_adapter_sdk::wrath_core::{Schema, SchemaName};

pub fn clock_tick() -> SchemaName {
    SchemaName::parse("clock.tick@1").expect("static schema valid")
}

pub fn availability() -> SchemaName {
    SchemaName::parse("availability@1").expect("static schema valid")
}

pub fn builtin_http_schemas() -> Vec<Schema> {
    vec![
        wrath_adapter_sdk::schemas::clock_tick_schema(),
        wrath_adapter_sdk::schemas::availability_schema(),
    ]
}
