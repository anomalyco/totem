//! Insteon device categories, thermostat mode codecs, and discovered Thing records.

use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::{SdkError, SdkResult, ThingHandle};
use wrath_adapter_sdk::wrath_core::{Path, SchemaName};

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

/// Insteon thermostat operating mode (`cmd1 = 0x6B` control bytes and status bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermostatMode {
    Off,
    Heat,
    Cool,
    Auto,
}

impl ThermostatMode {
    /// Parses a normalized Wrath `thermostat@1` mode string.
    pub fn parse(raw: &str) -> SdkResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "heat" => Ok(Self::Heat),
            "cool" => Ok(Self::Cool),
            "auto" => Ok(Self::Auto),
            other => Err(SdkError::handler(
                "invalid_thermostat_mode",
                format!("unsupported thermostat mode '{other}' (expected off|heat|cool|auto)"),
            )),
        }
    }

    /// Returns the `cmd2` byte for an Insteon `cmd1 = 0x6B` Thermostat Control command.
    pub const fn to_control_cmd2(self) -> u8 {
        match self {
            Self::Off => 0x09,
            Self::Heat => 0x04,
            Self::Cool => 0x05,
            Self::Auto => 0x06,
        }
    }

    /// Decodes a mode byte from either `0x6B` control echoes or status reports (`0x00..=0x03`).
    pub const fn from_wire_byte(byte: u8) -> Option<Self> {
        match byte & 0x0F {
            0x00 | 0x09 => Some(Self::Off),
            0x01 | 0x04 => Some(Self::Heat),
            0x02 | 0x05 => Some(Self::Cool),
            0x03 | 0x06 => Some(Self::Auto),
            _ => None,
        }
    }

    /// Returns the canonical lowercase Wrath mode string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Heat => "heat",
            Self::Cool => "cool",
            Self::Auto => "auto",
        }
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

/// Summary returned once startup Get IM Info + ALDB discovery finishes.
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
            assert_eq!(mode.to_control_cmd2(), control);
            assert_eq!(ThermostatMode::from_wire_byte(status), Some(mode));
            assert_eq!(ThermostatMode::from_wire_byte(control), Some(mode));
        }
        assert_eq!(ThermostatMode::from_wire_byte(0x07), None);
        assert_eq!(ThermostatMode::from_wire_byte(0x08), None);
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
