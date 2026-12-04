//! Clean-room JSON wire protocol for Totem bus-to-bus federation.
//!
//! Frames travel over any bidirectional message-oriented [`crate::transport::PeerTransport`]
//! (default: outbound WebSocket from LAN edge node to Hub).

use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::{BusId, Event, GrantEpoch, Path, PrincipalId};

use crate::error::FederationError;

/// Current federation wire protocol version.
pub const FEDERATION_PROTOCOL_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

/// Wire frame exchanged between two federated Totem buses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FederationFrame {
    /// Opening handshake sent by the connecting peer (Edge) after transport establishment.
    Hello {
        protocol_version: u32,
        bus_id: BusId,
        /// Optional mount prefix requested on the Hub (informational; Hub's GrantTable is authoritative).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_mount: Option<Path>,
        /// Indicates whether the peer will replay retained Thing states immediately after Welcome.
        #[serde(default = "default_true")]
        resync_retained: bool,
    },
    /// Handshake acknowledgement sent by the accepting peer (Hub) after verifying
    /// the peer's `StreamCapabilityToken` and live `GrantEpoch`.
    Welcome {
        protocol_version: u32,
        bus_id: BusId,
        principal: PrincipalId,
        grant_epoch: GrantEpoch,
        /// Effective local mount prefix on the Hub, if configured.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mount_prefix: Option<Path>,
    },
    /// Carries a Totem Event (`Fact`, `Request`, `Response`, or `Rejection`) across buses.
    Event { event: Box<Event> },
    /// Signals that an initial or post-reconnect retained state resync burst has finished.
    ResyncComplete { bus_id: BusId, replayed: u64 },
    /// Transport-level liveness probe.
    Ping { seq: u64 },
    /// Response to a liveness probe.
    Pong { seq: u64 },
    /// Protocol or policy error notice (non-fatal errors keep the link open; fatal errors terminate it).
    Error {
        code: String,
        message: String,
        #[serde(default)]
        fatal: bool,
    },
}

impl FederationFrame {
    /// Wraps an [`Event`] in a [`FederationFrame::Event`].
    pub fn event(event: Event) -> Self {
        Self::Event {
            event: Box::new(event),
        }
    }

    /// Encodes a frame as UTF-8 JSON text for WebSocket or stream transmission.
    pub fn encode_text(&self) -> Result<String, FederationError> {
        serde_json::to_string(self)
            .map_err(|e| FederationError::Wire(format!("failed to serialize frame: {e}")))
    }

    /// Decodes a UTF-8 JSON frame received from a peer transport.
    pub fn decode_text(raw: &str) -> Result<Self, FederationError> {
        serde_json::from_str(raw)
            .map_err(|e| FederationError::Wire(format!("failed to deserialize frame: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use totem_adapter_sdk::totem_core::{Origin, SchemaName, ThingId};

    #[test]
    fn wire_frame_round_trip() {
        let ev = Event::fact(
            ThingId::mint(),
            Path::new("/edge/node-1/sensor-a").unwrap(),
            SchemaName::parse("reading@1").unwrap(),
            json!({ "value": 21.5 }),
            PrincipalId::new("/peers/node-1").unwrap(),
            Origin::Adapter,
        );
        let frames = vec![
            FederationFrame::Hello {
                protocol_version: FEDERATION_PROTOCOL_VERSION,
                bus_id: BusId::new("edge-1"),
                requested_mount: Some(Path::new("/edge/node-1").unwrap()),
                resync_retained: true,
            },
            FederationFrame::Welcome {
                protocol_version: FEDERATION_PROTOCOL_VERSION,
                bus_id: BusId::new("hub-1"),
                principal: PrincipalId::new("/peers/node-1").unwrap(),
                grant_epoch: GrantEpoch(3),
                mount_prefix: Some(Path::new("/edge/node-1").unwrap()),
            },
            FederationFrame::event(ev),
            FederationFrame::ResyncComplete {
                bus_id: BusId::new("edge-1"),
                replayed: 4,
            },
            FederationFrame::Ping { seq: 7 },
            FederationFrame::Pong { seq: 7 },
            FederationFrame::Error {
                code: "denied".to_string(),
                message: "outside mounted subtree".to_string(),
                fatal: false,
            },
        ];

        for frame in frames {
            let encoded = frame.encode_text().unwrap();
            let decoded = FederationFrame::decode_text(&encoded).unwrap();
            assert_eq!(frame, decoded);
        }
    }
}
