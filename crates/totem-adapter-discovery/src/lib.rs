//! `totem-adapter-discovery`: Clean-room passive LAN auto-discovery adapter (mDNS/DNS-SD + SSDP/UPnP)
//! with declarative catalog matching for built-in and third-party Totem adapters.

pub mod adapter;
pub mod catalog;
pub mod listener;
pub mod mdns;
pub mod schemas;
pub mod ssdp;

pub use adapter::{
    compute_fingerprint, DiscoveryAdapter, DiscoveryAdapterConfig, DEFAULT_MAX_ACTIVE_CANDIDATES,
    DEFAULT_MAX_CANDIDATES_PER_SOURCE_IP, DEFAULT_MAX_TTL_SECS,
};
pub use catalog::{CatalogRule, DiscoveryCatalog};
pub use listener::{
    DiscoveryListener, DiscoveryObservation, MockDiscoveryListener, RawCandidate, UdpMdnsListener,
    UdpSsdpListener, MDNS_MULTICAST_V4, MDNS_PORT, SSDP_MULTICAST_V4, SSDP_PORT,
};
pub use mdns::{encode_mdns_response, parse_mdns_packet, MdnsParseError, MdnsServiceRecord};
pub use schemas::{
    CatalogMatch, DiscoveryFoundPayload, DiscoveryLostPayload, DiscoveryTransport, LostReason,
};
pub use ssdp::{parse_ssdp_packet, SsdpMessage, SsdpNotificationKind, SsdpParseError};
