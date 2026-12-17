//! Clean-room Insteon 2413S Serial PLM Adapter built on `wrath-adapter-sdk`.
//!
//! Features:
//! - Binary `0x02`-framed [`InsteonPlmCodec`] (`0x60`, `0x69`/`0x6A`, `0x57`, `0x62`, `0x50`, `0x51`)
//!   with automatic resynchronization on malformed/truncated serial bytes.
//! - Half-duplex [`InsteonPlmSession`] built over `wrath_adapter_sdk::SerialFrameClient`
//!   with `0x06` ACK / `0x15` NAK retry and `0x50` Direct ACK/NAK correlation.
//! - Automatic ALDB discovery and Thing mounting for Dimmers (`devcat 0x01`),
//!   Switches / On-Off Modules (`devcat 0x02`), and Thermostats (`devcat 0x05`).
//! - Immediate physical paddle press Fact emission on unsolicited `0x50` messages.
//! - Real OS serial port access via [`SerialPortTransport`] (`tokio-serial`, 19200 8N1) and
//!   [`InsteonAdapter::open_serial`] for a physical 2413S PLM.

pub mod adapter;
mod catalog;
pub mod device;
pub mod plm;
pub mod protocol;
pub mod serial_port;

pub use adapter::{InsteonAdapter, InsteonConfig};
pub use device::{
    DeviceCategory, DiscoveredDeviceInfo, DiscoverySummary, ModemInfo, ThermostatMode,
    DEVCAT_DIMMER, DEVCAT_SWITCH, DEVCAT_THERMOSTAT,
};
pub use plm::{
    InsteonPlmSession, PlmSessionConfig, Positioned, ThermostatStatusReply,
    UnsolicitedInsteonMessage, WalkOutcome,
};
pub use protocol::{
    brightness_to_insteon, celsius_to_insteon_half_f, compute_i2cs_checksum,
    insteon_half_f_to_celsius, insteon_to_brightness, AllLinkRecord, ExtendedMessage,
    InsteonAddress, InsteonPlmCodec, MessageFlags, MessageType, PlmFrame, StandardMessage,
    PLM_ACK, PLM_NAK, STX,
};
pub use serial_port::{SerialPortConfig, SerialPortTransport, DEFAULT_PLM_BAUD_RATE};
