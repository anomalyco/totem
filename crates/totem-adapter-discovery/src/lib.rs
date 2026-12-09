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
    active_browse_backoff, DiscoveryListener, DiscoveryObservation, MockDiscoveryListener,
    RawCandidate, UdpMdnsListener, UdpSsdpListener, ACTIVE_BROWSE_INITIAL_INTERVAL,
    ACTIVE_BROWSE_MAX_INTERVAL, MDNS_MULTICAST_V4, MDNS_PORT, MDNS_RECV_BUFFER_BYTES,
    SSDP_MULTICAST_V4, SSDP_PORT, SSDP_RECV_BUFFER_BYTES,
};
pub use mdns::{
    encode_mdns_ptr_query, encode_mdns_response, parse_mdns_packet, MdnsParseError,
    MdnsServiceRecord, DEFAULT_MDNS_BROWSE_SERVICES,
};
pub use schemas::{
    CatalogMatch, DiscoveryFoundPayload, DiscoveryLostPayload, DiscoveryTransport, LostReason,
};
pub use ssdp::{
    encode_ssdp_msearch, parse_ssdp_packet, SsdpMessage, SsdpNotificationKind, SsdpParseError,
};
