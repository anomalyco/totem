//! Versioned Totem Schema helpers used by `totem-adapter-http`.

use serde_json::json;
use totem_adapter_sdk::totem_core::{Schema, SchemaName};

pub fn clock_tick() -> SchemaName {
    SchemaName::parse("clock.tick@1").expect("static schema valid")
}

pub fn availability() -> SchemaName {
    SchemaName::parse("availability@1").expect("static schema valid")
}

pub fn builtin_http_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            clock_tick(),
            json!({ "type": "object" }),
        )
        .with_description("Periodic tick emitted by a clock adapter to trigger scheduled reads"),
        Schema::new(
            availability(),
            json!({ "type": "object", "required": ["status"] }),
        )
        .with_retained(true)
        .with_description("Adapter-owned source availability state (up, down, stale)"),
    ]
}
