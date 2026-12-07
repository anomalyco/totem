//! Declarative discovery facts for `totem-adapter-wiz`.
//!
//! WiZ lights do not reliably advertise mDNS/DNS-SD or SSDP. The authoritative discovery
//! mechanism is the protocol itself: a `getSystemConfig` question broadcast to UDP port 38899,
//! which every light answers. That is what [`crate::WizAdapter`] does on every discovery interval.
//!
//! This module therefore ships **no** mDNS or SSDP rule (declaring one that cannot match would
//! make the wiring step believe passive discovery covers WiZ when it does not), only the LAN
//! fingerprint as data.

use serde::{Deserialize, Serialize};

use crate::codec::{encode_command, CodecError, WizCommand};
pub use crate::net_policy::{WIZ_BROADCAST_HOST, WIZ_PORT};

/// Adapter id the discovery catalog should attribute a WiZ match to.
pub const WIZ_ADAPTER_ID: &str = "totem-adapter-wiz";
/// Human-readable name shown for a matched candidate.
pub const WIZ_DISPLAY_NAME: &str = "WiZ Light";
/// The `method` of the discovery question.
pub const WIZ_DISCOVERY_METHOD: &str = "getSystemConfig";

/// The LAN fingerprint of the WiZ local protocol, as plain data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WizLanFingerprint {
    /// Address the discovery question is broadcast to.
    pub broadcast_host: String,
    /// UDP port every light listens on.
    pub port: u16,
    /// The `method` of the discovery question.
    pub discovery_method: String,
}

/// The LAN fingerprint the wiring step can attribute a WiZ device to.
#[must_use]
pub fn wiz_lan_fingerprint() -> WizLanFingerprint {
    WizLanFingerprint {
        broadcast_host: WIZ_BROADCAST_HOST.to_string(),
        port: WIZ_PORT,
        discovery_method: WIZ_DISCOVERY_METHOD.to_string(),
    }
}

/// The exact bytes of the discovery question.
///
/// # Errors
///
/// [`CodecError`] if the fixed document cannot be serialised, which is a bug.
pub fn wiz_discovery_payload() -> Result<Vec<u8>, CodecError> {
    encode_command(&WizCommand::GetSystemConfig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fingerprint_names_the_documented_port_and_question() {
        let fingerprint = wiz_lan_fingerprint();
        assert_eq!(fingerprint.port, 38_899);
        assert_eq!(fingerprint.broadcast_host, "255.255.255.255");
        let payload = String::from_utf8(wiz_discovery_payload().expect("encodes")).expect("utf8");
        assert!(payload.contains("\"method\":\"getSystemConfig\""));
    }
}
