//! Versioned Totem Schemas and typed payloads for power, energy and tariff summaries.
//!
//! Declaring these once keeps every Flow and Adapter on stable, versioned payloads
//! instead of ad-hoc JSON. Every Schema here is `SafetyClass::Standard`; tariffs and
//! money only ever *describe* observed energy, they never actuate hardware.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Canonical schema name for `power@1`.
pub fn power() -> SchemaName {
    SchemaName::parse("power@1").expect("static schema valid")
}

/// Canonical schema name for `energy@1`.
pub fn energy() -> SchemaName {
    SchemaName::parse("energy@1").expect("static schema valid")
}

/// Canonical schema name for `energy.summary@1`.
pub fn energy_summary() -> SchemaName {
    SchemaName::parse("energy.summary@1").expect("static schema valid")
}

/// Canonical schema name for `energy.summary.request@1`.
pub fn energy_summary_request() -> SchemaName {
    SchemaName::parse("energy.summary.request@1").expect("static schema valid")
}

fn role_schema() -> serde_json::Value {
    json!({
        "type": "string",
        "enum": [
            "grid_import",
            "grid_export",
            "grid_net",
            "solar",
            "battery_charge",
            "battery_discharge",
            "battery_net",
            "ev_charger"
        ]
    })
}

fn default_true() -> bool {
    true
}

/// Electrical role a power or energy reading plays in an energy system.
///
/// `GridNet` and `BatteryNet` are signed: a positive reading means import (grid) or
/// charge (battery), a negative reading means export or discharge. Every other role is
/// unsigned and must never be negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnergyRole {
    /// Energy taken from the grid.
    GridImport,
    /// Energy delivered to the grid.
    GridExport,
    /// Signed grid power: `> 0` import, `< 0` export.
    GridNet,
    /// Photovoltaic generation.
    Solar,
    /// Energy stored into a battery.
    BatteryCharge,
    /// Energy drawn from a battery.
    BatteryDischarge,
    /// Signed battery power: `> 0` charge, `< 0` discharge.
    BatteryNet,
    /// Energy delivered to an electric vehicle charger.
    EvCharger,
}

impl EnergyRole {
    /// Returns `true` for roles whose readings may be negative.
    pub fn is_signed(self) -> bool {
        matches!(self, Self::GridNet | Self::BatteryNet)
    }

    /// Returns the stable snake-case spelling used on the bus.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GridImport => "grid_import",
            Self::GridExport => "grid_export",
            Self::GridNet => "grid_net",
            Self::Solar => "solar",
            Self::BatteryCharge => "battery_charge",
            Self::BatteryDischarge => "battery_discharge",
            Self::BatteryNet => "battery_net",
            Self::EvCharger => "ev_charger",
        }
    }
}

/// Descriptor for `power@1` (retained, `SafetyClass::Standard`).
pub fn power_schema() -> Schema {
    Schema::new(
        power(),
        json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" },
                "role": (role_schema()),
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Instantaneous electrical power reading in watts, with an optional energy role",
    )
}

/// Descriptor for `energy@1` (retained, `SafetyClass::Standard`).
pub fn energy_schema() -> Schema {
    Schema::new(
        energy(),
        json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 },
                "cumulative": { "type": "boolean", "default": true },
                "role": (role_schema()),
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Metered energy in kilowatt-hours, read as a monotonic counter or as a delta")
}

/// Descriptor for `energy.summary@1` (retained, `SafetyClass::Standard`).
pub fn energy_summary_schema() -> Schema {
    Schema::new(
        energy_summary(),
        json!({
            "type": "object",
            "required": [
                "window_start",
                "updated_at",
                "grid_import_kwh",
                "grid_export_kwh",
                "solar_kwh",
                "battery_charge_kwh",
                "battery_discharge_kwh",
                "ev_charge_kwh",
                "net_grid_kwh",
                "self_consumed_solar_kwh",
                "self_consumption_ratio",
                "import_cost",
                "export_credit",
                "net_cost",
                "currency",
                "active_tariff_tier",
                "active_import_rate_per_kwh",
                "active_export_rate_per_kwh",
                "tier_breakdown",
                "sources"
            ],
            "properties": {
                "window_start": { "type": "string", "format": "date-time" },
                "updated_at": { "type": "string", "format": "date-time" },
                "grid_import_kwh": { "type": "number" },
                "grid_export_kwh": { "type": "number" },
                "solar_kwh": { "type": "number" },
                "battery_charge_kwh": { "type": "number" },
                "battery_discharge_kwh": { "type": "number" },
                "ev_charge_kwh": { "type": "number" },
                "net_grid_kwh": { "type": "number" },
                "self_consumed_solar_kwh": { "type": "number" },
                "self_consumption_ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "import_cost": { "type": "number" },
                "export_credit": { "type": "number" },
                "net_cost": { "type": "number" },
                "currency": { "type": "string" },
                "active_tariff_tier": { "type": "string" },
                "active_import_rate_per_kwh": { "type": "number" },
                "active_export_rate_per_kwh": { "type": "number" },
                "tier_breakdown": { "type": "object" },
                "sources": { "type": "object" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Aggregated energy, cost and time-of-use tariff summary for the tracked window",
    )
}

/// Descriptor for `energy.summary.request@1` (retained, `SafetyClass::Standard`).
pub fn energy_summary_request_schema() -> Schema {
    Schema::new(
        energy_summary_request(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "include_sources": { "type": "boolean", "default": true }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Query for the current energy summary; optionally omits per-source totals")
}

/// Payload for `power@1`.
///
/// `role` lets an unbound source declare its own role; a Path binding always wins.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerReading {
    pub watts: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<EnergyRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
}

impl TypedSchema for PowerReading {
    fn schema_name() -> SchemaName {
        power()
    }

    fn schema_descriptor() -> Schema {
        power_schema()
    }
}

/// Payload for `energy@1`.
///
/// With `cumulative == true` the first accepted sample for a source only establishes
/// the counter baseline; later samples contribute their increase, and a lower reading
/// is treated as a counter reset that contributes the new absolute reading. With
/// `cumulative == false` every sample contributes its own delta directly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnergyReading {
    pub kwh: f64,
    #[serde(default = "default_true")]
    pub cumulative: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<EnergyRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
}

impl TypedSchema for EnergyReading {
    fn schema_name() -> SchemaName {
        energy()
    }

    fn schema_descriptor() -> Schema {
        energy_schema()
    }
}

/// Per-tier energy and money totals keyed by tariff tier name in `energy.summary@1`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TierTotals {
    /// Grid import energy priced at this tier.
    pub import_kwh: f64,
    /// Grid export energy priced at this tier.
    pub export_kwh: f64,
    /// Import cost accrued at this tier.
    pub import_cost: f64,
    /// Export credit accrued at this tier.
    pub export_credit: f64,
}

impl TierTotals {
    /// Adds import energy and its exact cost at this tier.
    pub fn add_import(&mut self, kwh: f64, cost: f64) {
        self.import_kwh += kwh;
        self.import_cost += cost;
    }

    /// Adds export energy and its exact credit at this tier.
    pub fn add_export(&mut self, kwh: f64, credit: f64) {
        self.export_kwh += kwh;
        self.export_credit += credit;
    }
}

/// Per-source totals reported in `energy.summary@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceTotals {
    pub role: EnergyRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_watts: Option<f64>,
    #[serde(default)]
    pub kwh_in: f64,
    #[serde(default)]
    pub kwh_out: f64,
    #[serde(default)]
    pub samples: u64,
}

/// Payload for `energy.summary@1`: the whole tracked window in one immutable Fact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnergySummary {
    pub window_start: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub grid_import_kwh: f64,
    pub grid_export_kwh: f64,
    pub solar_kwh: f64,
    pub battery_charge_kwh: f64,
    pub battery_discharge_kwh: f64,
    pub ev_charge_kwh: f64,
    pub net_grid_kwh: f64,
    pub self_consumed_solar_kwh: f64,
    pub self_consumption_ratio: f64,
    pub import_cost: f64,
    pub export_credit: f64,
    pub net_cost: f64,
    pub currency: String,
    pub active_tariff_tier: String,
    pub active_import_rate_per_kwh: f64,
    pub active_export_rate_per_kwh: f64,
    pub tier_breakdown: BTreeMap<String, TierTotals>,
    pub sources: BTreeMap<String, SourceTotals>,
}

impl TypedSchema for EnergySummary {
    fn schema_name() -> SchemaName {
        energy_summary()
    }

    fn schema_descriptor() -> Schema {
        energy_summary_schema()
    }
}

/// Payload for `energy.summary.request@1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnergySummaryRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_sources: Option<bool>,
}

impl EnergySummaryRequest {
    /// Returns the effective `include_sources` flag (defaults to `true`).
    pub fn include_sources(&self) -> bool {
        self.include_sources.unwrap_or(true)
    }
}

impl TypedSchema for EnergySummaryRequest {
    fn schema_name() -> SchemaName {
        energy_summary_request()
    }

    fn schema_descriptor() -> Schema {
        energy_summary_request_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_request_defaults_include_sources() {
        let empty: EnergySummaryRequest = serde_json::from_value(json!({})).unwrap();
        assert!(empty.include_sources());
        let lean: EnergySummaryRequest =
            serde_json::from_value(json!({ "include_sources": false })).unwrap();
        assert!(!lean.include_sources());
        assert!(serde_json::from_value::<EnergySummaryRequest>(json!({ "other": 1 })).is_err());
    }

    #[test]
    fn energy_readings_default_to_cumulative() {
        let reading: EnergyReading = serde_json::from_value(json!({ "kwh": 1.5 })).unwrap();
        assert!(reading.cumulative);
        assert!(reading.role.is_none());
        assert!(reading.timestamp.is_none());
    }

    #[test]
    fn role_names_are_snake_case() {
        let encoded = serde_json::to_value(EnergyRole::BatteryDischarge).unwrap();
        assert_eq!(encoded, json!("battery_discharge"));
        assert_eq!(EnergyRole::EvCharger.as_str(), "ev_charger");
        assert!(EnergyRole::GridNet.is_signed());
        assert!(EnergyRole::BatteryNet.is_signed());
        assert!(!EnergyRole::Solar.is_signed());
    }
}
