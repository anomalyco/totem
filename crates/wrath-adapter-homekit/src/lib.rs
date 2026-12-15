//! `wrath-adapter-homekit`: Clean-room Apple HomeKit HAP-IP Bridge Adapter.
//!
//! Exposes any Wrath Thing dynamically to Apple Home (iOS / macOS) strictly as
//! a Wrath `Adapter` consuming ONLY `wrath-core`'s public API:
//! - Clean-room HAP TLV8 codec with >255-byte fragmentation & reassembly ([`tlv8`])
//! - Clean-room RFC 5054 3072-bit SRP-6a + HKDF-SHA512 + ChaCha20-Poly1305 ([`crypto`])
//! - Pair-Setup (M1–M6), Pair-Verify (M1–M4), and `/pairings` management ([`pairing`])
//! - Adapter-owned [`PairingStore`] with zero secrets in `wrath-core` ([`store`])
//! - Encrypted HAP session framing ([`session`])
//! - mDNS `_hap._tcp` TXT builder + pluggable [`Advertiser`] trait ([`mdns`])
//! - Dynamic Wrath Thing <-> HAP Bridge Mapper with extensible [`ProjectionRegistry`] ([`mapper`])
//! - HAP HTTP/1.1 + `EVENT/1.0` server & [`HomeKitBridgeAdapter`] ([`http`], [`server`], [`adapter`])
//! - `X-HM://` setup payload encode/decode, setup code and setup hash helpers ([`setup_uri`])
//! - Simulated Apple Home controller client for E2E verification ([`client`])

pub mod adapter;
pub mod adaptive_lighting;
pub mod client;
pub mod crypto;
pub mod http;
pub mod labels;
pub mod mapper;
pub mod mdns;
pub mod pairing;
pub mod parity;
pub mod server;
pub mod session;
pub mod setup_uri;
pub mod store;
pub mod tlv8;
pub mod vault_slot;

pub use adapter::HomeKitBridgeAdapter;
pub use client::{ClientError, ControllerIdentity, HapControllerClient};
pub use mapper::{
    characteristic_metadata, hap_uuid, reconcile_brightness_percent, service_attributes,
    BridgeMapper, BridgeMetadata, BrightnessUnit, CharacteristicMetadata, CharacteristicRule,
    HapFormat, HapStatus, HapUnit, PendingAidWrite, ProjectionRegistry, SchemaProjectionRule,
    ServiceAttributes, ServiceLinkGroup, BRIDGE_ROOT_AID, MAX_BRIDGED_AID, MIN_BRIDGED_AID,
};
pub use mdns::{
    bind_hap_listener, AdvertisedAddressScope, Advertiser, AdvertiserError, BridgeMode,
    HapServiceAdvertisement, InMemoryAdvertiser,
    MdnsSdAdvertiser, MockAdvertiser, UdpMdnsAdvertiser, HAP_CATEGORY_BRIDGE,
    HAP_CATEGORY_CAMERA, HAP_CATEGORY_DOORBELL, HAP_CATEGORY_OTHER, HAP_CATEGORY_TELEVISION,
    HAP_MDNS_SERVICE_TYPE,
};
pub use server::{map_rejection_to_hap_status, HomeKitBridgeConfig};
pub use setup_uri::{
    decode_uri, format_setup_code, parse_setup_code, setup_hash, SetupPayload, SetupUriError,
};
pub use store::{
    generate_pairing_id, validate_setup_code, BridgeIdentity, FilePairingStore,
    InMemoryPairingStore, PairedController, PairingStore, PairingStoreError, VaultPairingStore,
};
pub use vault_slot::{
    MigrationOutcome, SlotName, VaultClock, VaultSlot, VaultSlotError,
    BRIDGE_PAIRINGS_SECRET_NAME, CONTROLLER_PAIRINGS_SECRET_NAME, HOMEKIT_RADIO_PROTOCOL,
};
pub use tlv8::{PairingMethod, PairingPermissions, TlvError, TlvErrorCode, TlvItem, TlvList, TlvTag};
