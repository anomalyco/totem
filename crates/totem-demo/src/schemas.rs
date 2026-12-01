//! Versioned schemas registered by the simulated Totem demo adapters.
//!
//! Notice how every domain (lighting, locks, climate, vehicles, banking, weather,
//! security keypads, flows) is expressed purely as versioned `Schema` descriptors
//! without any special cases in `totem-core` (Principle 6).

use serde_json::json;
use totem_core::{CoreError, SafetyClass, Schema, SchemaName, SchemaRegistry};

pub fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static demo schema name is valid")
}

pub fn register_demo_schemas(registry: &SchemaRegistry) -> Result<(), CoreError> {
    let defs = vec![
        Schema::new(
            schema("switch@1"),
            json!({
                "type": "object",
                "properties": {
                    "on": { "type": "boolean", "title": "Power State" },
                    "power_w": { "type": "number", "title": "Power Draw (W)" }
                },
                "required": ["on"]
            }),
        )
        .with_retained(true)
        .with_description("Binary on/off state and instantaneous power draw"),
        Schema::new(
            schema("switch.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "on": { "type": "boolean", "title": "Target Power State" }
                },
                "required": ["on"]
            }),
        )
        .with_description("Request to toggle a switchable Thing on or off"),
        Schema::new(
            schema("brightness@1"),
            json!({
                "type": "object",
                "properties": {
                    "level": { "type": "integer", "minimum": 0, "maximum": 100, "title": "Brightness (%)" }
                },
                "required": ["level"]
            }),
        )
        .with_retained(true)
        .with_description("Dimming level percentage from 0 to 100"),
        Schema::new(
            schema("brightness.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "level": { "type": "integer", "minimum": 0, "maximum": 100, "title": "Target Brightness (%)" }
                },
                "required": ["level"]
            }),
        )
        .with_description("Request to set brightness percentage"),
        Schema::new(
            schema("lock@1"),
            json!({
                "type": "object",
                "properties": {
                    "locked": { "type": "boolean", "title": "Locked" },
                    "method": { "type": "string", "title": "Last Actuation Method" }
                },
                "required": ["locked"]
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Critical)
        .with_description("Physical security lock state (SafetyClass::Critical)"),
        Schema::new(
            schema("lock.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "locked": { "type": "boolean", "title": "Target Lock State" },
                    "reason": { "type": "string", "title": "Reason" }
                },
                "required": ["locked"]
            }),
        )
        .with_safety(SafetyClass::Critical)
        .with_description("Request to lock or unlock a SafetyClass::Critical Thing"),
        Schema::new(
            schema("motion@1"),
            json!({
                "type": "object",
                "properties": {
                    "detected": { "type": "boolean", "title": "Motion Detected" },
                    "lux": { "type": "number", "title": "Ambient Lux" },
                    "zone": { "type": "string", "title": "Zone" }
                },
                "required": ["detected"]
            }),
        )
        .with_retained(true)
        .with_description("Presence and ambient illuminance observation"),
        Schema::new(
            schema("temperature@1"),
            json!({
                "type": "object",
                "properties": {
                    "current_c": { "type": "number", "title": "Current Temperature (C)" },
                    "humidity_pct": { "type": "integer", "title": "Relative Humidity (%)" }
                },
                "required": ["current_c"]
            }),
        )
        .with_retained(true)
        .with_description("Ambient temperature and humidity telemetry"),
        Schema::new(
            schema("thermostat@1"),
            json!({
                "type": "object",
                "properties": {
                    "target_c": { "type": "number", "minimum": 14, "maximum": 30, "title": "Target Setpoint (C)" },
                    "mode": { "type": "string", "enum": ["heat", "cool", "auto", "off"], "title": "Climate Mode" },
                    "active": { "type": "boolean", "title": "Actively Conditioning" }
                },
                "required": ["target_c", "mode"]
            }),
        )
        .with_retained(true)
        .with_description("Climate setpoint and operating mode"),
        Schema::new(
            schema("thermostat.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "target_c": { "type": "number", "minimum": 14, "maximum": 30, "title": "Target Setpoint (C)" },
                    "mode": { "type": "string", "enum": ["heat", "cool", "auto", "off"], "title": "Climate Mode" }
                },
                "required": ["target_c", "mode"]
            }),
        )
        .with_description("Request to adjust climate target temperature or mode"),
        Schema::new(
            schema("battery@1"),
            json!({
                "type": "object",
                "properties": {
                    "soc_pct": { "type": "integer", "minimum": 0, "maximum": 100, "title": "State of Charge (%)" },
                    "range_km": { "type": "integer", "title": "Estimated Range (km)" },
                    "charging": { "type": "boolean", "title": "Charging" },
                    "power_kw": { "type": "number", "title": "Charge Power (kW)" }
                },
                "required": ["soc_pct", "range_km"]
            }),
        )
        .with_retained(true)
        .with_description("Vehicle battery state of charge and range telemetry"),
        Schema::new(
            schema("transaction@1"),
            json!({
                "type": "object",
                "properties": {
                    "merchant": { "type": "string", "title": "Merchant" },
                    "amount_usd": { "type": "number", "title": "Amount (USD)" },
                    "balance_usd": { "type": "number", "title": "Account Balance (USD)" },
                    "category": { "type": "string", "title": "Category" },
                    "source": { "type": "string", "title": "Acquisition Mode" }
                },
                "required": ["merchant", "amount_usd", "balance_usd"]
            }),
        )
        .with_retained(true)
        .with_description("Financial account transaction pulled via clock-driven poller Adapter"),
        Schema::new(
            schema("weather@1"),
            json!({
                "type": "object",
                "properties": {
                    "temp_c": { "type": "number", "title": "Outside Temperature (C)" },
                    "condition": { "type": "string", "title": "Condition" },
                    "wind_kph": { "type": "number", "title": "Wind Speed (km/h)" },
                    "uv_index": { "type": "integer", "title": "UV Index" },
                    "source": { "type": "string", "title": "Acquisition Mode" }
                },
                "required": ["temp_c", "condition"]
            }),
        )
        .with_retained(true)
        .with_description("Local weather snapshot pulled via clock-driven poller Adapter"),
        Schema::new(
            schema("clock.tick@1"),
            json!({
                "type": "object",
                "properties": {
                    "seq": { "type": "integer", "title": "Tick Sequence" }
                },
                "required": ["seq"]
            }),
        )
        .with_description("Periodic clock tick driving pull-based poller Adapters (Principle 5)"),
        Schema::new(
            schema("calendar.invite@1"),
            json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string", "title": "Invite Title" },
                    "source": { "type": "string", "title": "External Feed" }
                },
                "required": ["title"]
            }),
        )
        .with_description("External untrusted calendar webhook event carrying ExternalUntrusted provenance"),
        Schema::new(
            schema("agent.intent@1"),
            json!({
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "title": "Human Intent" },
                    "target_path": { "type": "string", "title": "Target Path" },
                    "action": { "type": "string", "title": "Requested Action" }
                },
                "required": ["prompt"]
            }),
        )
        .with_description("Direct human intent directed to an autonomous AI agent principal"),
        Schema::new(
            schema("pin.entry@1"),
            json!({
                "type": "object",
                "properties": {
                    "pin": { "type": "string", "title": "One-Time PIN" },
                    "zone": { "type": "string", "title": "Entry Zone" },
                    "note": { "type": "string", "title": "Privacy Note" }
                },
                "required": ["pin"]
            }),
        )
        .with_ephemeral(true)
        .with_safety(SafetyClass::Critical)
        .with_description("Ephemeral secret PIN entry — hard-excluded from Storage and Agent subscribers (Invariant 11)"),
        Schema::new(
            schema("loop.ping@1"),
            json!({
                "type": "object",
                "properties": {
                    "step": { "type": "integer" },
                    "from": { "type": "string" }
                }
            }),
        )
        .with_description("Cyclic ping request used to demonstrate deterministic LoopDetected enforcement"),
        Schema::new(
            schema("loop.hop@1"),
            json!({
                "type": "object",
                "properties": {
                    "step": { "type": "integer" },
                    "node": { "type": "string" },
                    "remaining_hops": { "type": "integer" }
                }
            }),
        )
        .with_description("Acknowledgement emitted before forwarding a cyclic Flow ping"),
    ];

    for def in defs {
        registry.register(def)?;
    }
    Ok(())
}
