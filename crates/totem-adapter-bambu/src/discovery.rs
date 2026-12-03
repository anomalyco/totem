//! Discovery fingerprints for Bambu Lab LAN-mode printers.
//!
//! Everything here is a hint for `totem-adapter-discovery`, not a guarantee. A discovered
//! candidate still has to be confirmed on its own MQTT broker, because the fingerprint identifies
//! "a printer is here", not "this adapter can read it".
//!
//! # What a printer advertises
//!
//! - **SSDP**: Bambu printers answer an SSDP search for the device type
//!   `urn:bambulab-com:device:3dprinter:1`. The response carries a `Location` URL that serves a
//!   device description, but the serial and the LAN access code are not in it.
//! - **mDNS**: newer firmware advertises a `_bambu._tcp` service, and the printer's own MQTT
//!   broker may also be visible as `_mqtt._tcp`. Neither is present on every model, so a host
//!   must treat both as a bonus.
//! - **Ports**: the printer's MQTT broker listens on `8883` with TLS, its file service on `990`
//!   and its camera stream on `6000`. Port presence only narrows the candidate list.
//!
//! # Confirmation
//!
//! The only proof is a report on `device/{serial}/report`. The serial is required to form the
//! topic, and it is not discoverable from SSDP or mDNS with any consistency, so a host should
//! collect it (usually printed on the machine) before building the adapter.

/// Stable adapter id used by discovery and diagnostics.
pub const ADAPTER_ID: &str = "bambu";

/// mDNS service types worth probing for a printer or its broker.
///
/// Both are hints: the printer's broker is only reachable with the LAN access code, and a stock
/// MQTT broker on the same network is not necessarily attached to a printer.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_bambu._tcp.local", "_mqtt._tcp.local"];

/// SSDP search targets. A Bambu printer answers the device-type search below.
pub const SSDP_SEARCH_TARGETS: &[&str] = &["urn:bambulab-com:device:3dprinter:1"];

/// Default TCP port of the printer's MQTT-over-TLS broker.
pub const DEFAULT_MQTT_TLS_PORT: u16 = 8883;

/// Default TCP port of the printer's file service.
pub const DEFAULT_FTPS_PORT: u16 = 990;

/// Default TCP port of the printer's camera stream.
pub const DEFAULT_CAMERA_PORT: u16 = 6000;

/// Fixed MQTT user name a LAN-mode printer expects.
///
/// The password is the printer's LAN access code; it is never a constant and never belongs in
/// this repository.
pub const MQTT_USERNAME: &str = "bblp";

/// Topic suffix, under `device/{serial}/`, that carries reports.
pub const REPORT_TOPIC_SUFFIX: &str = "report";

/// Topic suffix, under `device/{serial}/`, that accepts requests.
pub const REQUEST_TOPIC_SUFFIX: &str = "request";

/// Topic suffix that confirms a candidate: a report proves the serial and access code.
pub const CONFIRMATION_TOPIC_SUFFIX: &str = "report";

/// Whether a discovered candidate must be confirmed over MQTT before an adapter is built.
pub const REQUIRES_MQTT_CONFIRMATION: bool = true;
