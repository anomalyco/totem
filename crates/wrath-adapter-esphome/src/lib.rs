//! `wrath-adapter-esphome`: clean-room ESPHome Native API Adapter.
//!
//! Speaks the ESPHome Native API directly over TCP port 6053, in either plaintext
//! or `Noise_NNpsk0_25519_ChaChaPoly_SHA256` mode, and projects nodes into Wrath:
//!
//! - every ESPHome protocol entity becomes a Wrath Thing under the Adapter's owned prefix
//!   (`/esphome/light/<id>`, `/esphome/switch/<id>`, `/esphome/sensor/<id>`,
//!   `/esphome/binary_sensor/<id>`, `/esphome/climate/<id>`, `/esphome/cover/<id>`,
//!   `/esphome/button/<id>`, `/esphome/fan/<id>`, `/esphome/lock/<id>`, `/esphome/valve/<id>`,
//!   `/esphome/number/<id>`, `/esphome/select/<id>`, `/esphome/text_sensor/<id>`,
//!   `/esphome/siren/<id>`), plus `/esphome/node` for retained node metadata;
//! - pushed states become normalized Wrath `Fact` Events (`switch@1`, `brightness@1`,
//!   `color_temp@1`, `temperature@1`, `humidity@1`, `power@1`, `energy@1`, `occupancy@1`, `cover@1`,
//!   `thermostat@1`, `color@1`, `fan@1`, `lock@1`, `valve@1`, plus the generic `sensor@1`,
//!   `binary_sensor@1`, `button.press@1`, `number@1`, `select@1`, `text_sensor@1`);
//! - Wrath `Request` Events become ESPHome command frames and are answered with a
//!   correlated `Response`;
//! - `cover@1`, `lock@1` and `valve@1` are
//!   [`wrath_adapter_sdk::wrath_core::SafetyClass::Critical`]; their Things accept only that
//!   schema, and lock and valve commands are answered only with the device's own report.
//!
//! # Modules
//! - [`proto`]: minimal Protobuf wire codec and the ESPHome message codecs.
//! - [`framing`]: plaintext varint framing, Noise transport, and TCP/duplex connectors
//!   with strict size caps and `EgressPolicy` SSRF validation.
//! - [`schemas`]: normalized non-standard Schemas (`sensor@1`, `binary_sensor@1`,
//!   `button.press@1`, `esphome.node_info@1`) and Path segment sanitisation.
//! - [`adapter`]: [`EsphomeConfig`] and [`build_esphome_adapter`].
//! - [`mock`]: deterministic in-memory node for integration tests.
//! - [`convert`]: pure unit conversions (HS and RGB, Kelvin and mireds, number clamping,
//!   select options, fan speed levels).
//! - [`mdns`]: pure `_esphomelib._tcp.local.` advertisement parser producing typed,
//!   local-address-only [`DiscoveredEsphomeNode`] records for multi-node wiring.
//!
//! ```no_run
//! use wrath_adapter_esphome::{
//!     build_esphome_adapter, EsphomeConfig, TcpEsphomeConnector,
//! };
//! use wrath_adapter_sdk::http::EgressPolicy;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let connector = TcpEsphomeConnector::new(
//!     "192.0.2.10",
//!     EgressPolicy::local_only(["192.0.2.0/24"]),
//! );
//! let app = build_esphome_adapter(EsphomeConfig::default(), connector)?;
//! let _ = app;
//! # Ok(())
//! # }
//! ```

pub mod adapter;
pub mod convert;
pub mod framing;
pub mod mdns;
pub mod mock;
pub mod proto;
pub mod schemas;

pub use adapter::{
    build_esphome_adapter, EsphomeConfig, DEFAULT_MAX_ENTITIES, ESPHOME_API_MAJOR,
    ESPHOME_API_MINOR,
};
pub use framing::{
    DuplexEsphomeConnector, EsphomeConnector, FrameTransport, NoiseHandshake, NoisePsk, NoiseRole,
    NoiseTransport, PlaintextTransport, TcpEsphomeConnector, DEFAULT_MAX_FRAME_BYTES,
    MAX_NOISE_HANDSHAKE_FRAME_BYTES,
};
pub use mdns::{ApiEncryption, DiscoveredEsphomeNode, EsphomeMdnsAdvert, MdnsError, TxtRecords};
pub use schemas::{
    binary_sensor, binary_sensor_schema, button_press, button_press_schema, node_info,
    node_info_schema, number, number_schema, sanitize_path_segment, select, select_schema, sensor,
    sensor_schema, text_sensor, text_sensor_schema, BinarySensorReading, ButtonPress, ColorState,
    FanState, LockState, NodeInfo, NumberValue, SelectOption, SensorReading, TextSensorReading,
    ValveState,
};

/// Default TCP port of the ESPHome Native API.
pub const DEFAULT_ESPHOME_PORT: u16 = 6053;
