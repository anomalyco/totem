//! Insteon device categories, thermostat mode codecs, and discovered Thing records.

use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::schemas;
pub use wrath_adapter_sdk::traits::ThermostatMode;
use wrath_adapter_sdk::traits::{thermostat_fields as field, SetpointError, ThermostatSetpointC};
use wrath_adapter_sdk::wrath_core::{Path, SchemaName};
use wrath_adapter_sdk::{SdkError, SdkResult, ThingHandle};

use crate::protocol::InsteonAddress;

/// Insteon Device Category (`devcat`) values supported by this Adapter.
pub const DEVCAT_DIMMER: u8 = 0x01;
pub const DEVCAT_SWITCH: u8 = 0x02;
pub const DEVCAT_THERMOSTAT: u8 = 0x05;

/// Normalized Insteon device category mapped to Wrath schemas and Thing paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceCategory {
    /// Dimmable lighting control (`devcat 0x01`): `switch@1` + `brightness@1`.
    Dimmer,
    /// Switched / On-Off relay or plug-in module (`devcat 0x02`): `switch@1`.
    Switch,
    /// Climate thermostat (`devcat 0x05`): `temperature@1` + `humidity@1` + `thermostat@1`.
    Thermostat,
}

impl DeviceCategory {
    /// Maps an Insteon `devcat` byte to a supported [`DeviceCategory`].
    pub const fn from_devcat(devcat: u8) -> Option<Self> {
        match devcat {
            DEVCAT_DIMMER => Some(Self::Dimmer),
            DEVCAT_SWITCH => Some(Self::Switch),
            DEVCAT_THERMOSTAT => Some(Self::Thermostat),
            _ => None,
        }
    }

    /// Returns the path segment used under the adapter's `owned_prefix`.
    pub const fn path_segment(self) -> &'static str {
        match self {
            Self::Dimmer => "dimmer",
            Self::Switch => "switch",
            Self::Thermostat => "thermostat",
        }
    }

    /// Returns the Wrath schemas emitted by Things of this category.
    pub fn schemas_emitted(self) -> Vec<SchemaName> {
        match self {
            Self::Dimmer => vec![schemas::switch(), schemas::brightness()],
            Self::Switch => vec![schemas::switch()],
            Self::Thermostat => vec![
                schemas::temperature(),
                schemas::humidity(),
                schemas::thermostat(),
            ],
        }
    }

    /// Returns the Wrath schemas accepted for Requests by Things of this category.
    pub fn schemas_accepted(self) -> Vec<SchemaName> {
        match self {
            Self::Dimmer => vec![schemas::switch(), schemas::brightness()],
            Self::Switch => vec![schemas::switch()],
            Self::Thermostat => vec![schemas::thermostat()],
        }
    }

    /// Builds the mounted Thing path under `owned_prefix` for `address`.
    pub fn thing_path(self, owned_prefix: &str, address: InsteonAddress) -> String {
        let prefix = owned_prefix.trim_end_matches('/');
        format!("{prefix}/{}/{address}", self.path_segment())
    }
}

/// Parse the entire batch before a mode change can reach the modem.
#[derive(Debug)]
pub(crate) struct ThermostatWrite {
    pub mode: Option<ThermostatMode>,
    pub target: Option<ThermostatSetpointC>,
    pub heat: Option<ThermostatSetpointC>,
    pub cool: Option<ThermostatSetpointC>,
}

impl ThermostatWrite {
    pub fn parse(payload: &serde_json::Value) -> SdkResult<Self> {
        if !payload.is_object() {
            return Err(SdkError::handler(
                "invalid_thermostat",
                "expected a thermostat object",
            ));
        }
        let mut mode = None;
        for key in [field::MODE, field::TARGET_MODE] {
            let Some(raw) = payload.get(key).filter(|v| !v.is_null()) else {
                continue;
            };
            let parsed = raw
                .as_str()
                .and_then(ThermostatMode::parse)
                .ok_or_else(|| {
                    SdkError::handler(
                        "invalid_thermostat_mode",
                        "expected off, heat, cool or auto",
                    )
                })?;
            if mode.is_some_and(|previous| previous != parsed) {
                return Err(SdkError::handler(
                    "invalid_thermostat_mode",
                    "conflicting modes",
                ));
            }
            mode = Some(parsed);
        }
        let setpoint = |spec| {
            ThermostatSetpointC::read(payload, spec).map_err(|error| {
                let reason = match error {
                    SetpointError::Conflict => "conflicting values",
                    SetpointError::NotNumber => "expected a number",
                    SetpointError::OutOfRange => "outside the allowed temperature range",
                };
                SdkError::handler(
                    "invalid_thermostat_setpoint",
                    format!("invalid {}: {reason}", spec.canonical),
                )
            })
        };
        Ok(Self {
            mode,
            target: setpoint(field::TARGET)?,
            heat: setpoint(field::HEAT)?,
            cool: setpoint(field::COOL)?,
        })
    }
}

/// Insteon thermostat control byte for command 0x6B.
pub const fn mode_control_byte(mode: ThermostatMode) -> u8 {
    match mode {
        ThermostatMode::Off => 0x09,
        ThermostatMode::Heat => 0x04,
        ThermostatMode::Cool => 0x05,
        ThermostatMode::Auto => 0x06,
    }
}

/// Decode a mode from either a control echo or a status report.
pub const fn mode_from_wire(byte: u8) -> Option<ThermostatMode> {
    match byte & 0x0F {
        0x00 | 0x09 => Some(ThermostatMode::Off),
        0x01 | 0x04 => Some(ThermostatMode::Heat),
        0x02 | 0x05 => Some(ThermostatMode::Cool),
        0x03 | 0x06 => Some(ThermostatMode::Auto),
        _ => None,
    }
}

pub(crate) const fn mode_name(mode: ThermostatMode) -> &'static str {
    match mode {
        ThermostatMode::Off => "off",
        ThermostatMode::Heat => "heat",
        ThermostatMode::Cool => "cool",
        ThermostatMode::Auto => "auto",
    }
}

/// Decodes a thermostat HVAC action byte into a normalized string.
pub const fn hvac_action_from_wire(byte: u8) -> &'static str {
    match byte & 0x03 {
        0x01 => "cooling",
        0x02 => "heating",
        _ => "idle",
    }
}

/// Metadata returned by `0x60` Get IM Info for the connected 2413S Serial PLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModemInfo {
    pub address: InsteonAddress,
    pub devcat: u8,
    pub subcat: u8,
    pub firmware: u8,
}

/// Summary of one discovered ALDB device mounted as a Wrath Thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDeviceInfo {
    pub address: InsteonAddress,
    pub devcat: u8,
    pub subcat: u8,
    pub firmware: u8,
    pub category: DeviceCategory,
    pub path: String,
}

/// Devices mounted at startup, from a matching catalog or the live ALDB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverySummary {
    pub modem: ModemInfo,
    pub devices: Vec<DiscoveredDeviceInfo>,
}

/// Live runtime state tracked per discovered Insteon Thing.
#[derive(Debug, Clone)]
pub(crate) struct ManagedDevice {
    pub address: InsteonAddress,
    pub devcat: u8,
    pub subcat: u8,
    pub firmware: u8,
    pub category: DeviceCategory,
    pub path: Path,
    pub thing: ThingHandle,
    pub last_level: Option<u8>,
    /// Router position, ALL-Link group, and command of the last local press.
    pub last_broadcast: Option<(u64, u8, u8)>,
    pub thermostat_mode: Option<ThermostatMode>,
    pub target_celsius: Option<f64>,
    pub heat_setpoint_celsius: Option<f64>,
    pub cool_setpoint_celsius: Option<f64>,
    pub current_celsius: Option<f64>,
    pub hvac_action: Option<String>,
}

impl ManagedDevice {
    pub fn info(&self) -> DiscoveredDeviceInfo {
        DiscoveredDeviceInfo {
            address: self.address,
            devcat: self.devcat,
            subcat: self.subcat,
            firmware: self.firmware,
            category: self.category,
            path: self.path.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thermostat_controls_and_status_bytes_select_the_same_modes() {
        for (mode, status, control) in [
            (ThermostatMode::Off, 0, 0x09),
            (ThermostatMode::Heat, 1, 0x04),
            (ThermostatMode::Cool, 2, 0x05),
            (ThermostatMode::Auto, 3, 0x06),
        ] {
            assert_eq!(mode_control_byte(mode), control);
            assert_eq!(ThermostatMode::parse(mode_name(mode)), Some(mode));
            assert_eq!(mode_from_wire(status), Some(mode));
            assert_eq!(mode_from_wire(control), Some(mode));
        }
        assert_eq!(mode_from_wire(0x07), None);
        assert_eq!(mode_from_wire(0x08), None);
    }

    #[test]
    fn thermostat_writes_parse_all_fields_before_rounding() {
        use crate::protocol::{celsius_to_insteon_half_f, insteon_half_f_to_celsius};
        use serde_json::json;

        let write = ThermostatWrite::parse(&json!({
            "mode": "heat_cool", "heat_celsius": 5, "cool_setpoint_celsius": 35
        }))
        .unwrap();
        assert_eq!(write.mode, Some(ThermostatMode::Auto));
        for point in [write.heat.unwrap(), write.cool.unwrap()] {
            let raw = celsius_to_insteon_half_f(point.as_f64());
            assert_eq!(insteon_half_f_to_celsius(raw), point.as_f64());
        }
        for bad in [
            json!({"mode": "heat", "target_celsius": 4.99}),
            json!({"heat_setpoint_celsius": 20, "cool_setpoint_celsius": 35.01}),
            json!({"target_celsius": 20, "target_temp": 20.01}),
            json!({"mode": "heat", "target_mode": "cool"}),
            json!({"mode": "fan"}),
        ] {
            assert!(ThermostatWrite::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn equipment_state_ignores_unrelated_bits() {
        for extra in [0, 0x04] {
            assert_eq!(hvac_action_from_wire(extra), "idle");
            assert_eq!(hvac_action_from_wire(extra | 1), "cooling");
            assert_eq!(hvac_action_from_wire(extra | 2), "heating");
        }
    }
}
