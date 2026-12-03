//! `totem-adapter-aladdin`: a clean-room cloud garage door adapter for Totem.
//!
//! The adapter is a pure function, not a task. [`AladdinCodec`] turns a door-list response into
//! `cover@1` deltas and a `cover@1` request into the HTTP request that performs it. It holds
//! no credential, opens no socket, reads no clock and takes no lock, so a recorded response
//! replays to exactly the same deltas as a live one.
//!
//! # Split of responsibility
//!
//! - **The codec** ([`codec`], always compiled) describes work as values: an
//!   [`HttpSpec`](totem_adapter_sdk::pure::HttpSpec) to perform and
//!   [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s to apply.
//! - **The host** (`host`, feature `host`) supplies everything a value cannot: its identity,
//!   its owned prefix, its egress allowlist, the vault handle it authenticates with, the clock
//!   it polls on, and the single event loop that folds each response back into state.
//!
//! # Safety
//!
//! `cover@1` is [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical),
//! so an unpinned path-glob grant on a door is downgraded to `Ask` by the core and an open or
//! close suspends until a human approves it. A tainted LLM request is a separate matter: the core
//! denies it before the adapter ever sees it only when a matching grant carries the
//! `deny_tainted_llm` constraint. A door id that is not one safe path segment is
//! never turned into a key, and a key the adapter does not own is never turned into a request.
//!
//! # Example
//!
//! ```
//! use totem_adapter_aladdin::AladdinCodec;
//! use totem_adapter_sdk::pure::PollAdapter;
//!
//! let codec = AladdinCodec::new();
//! let body = br#"{"doors":[{"id":"bay-1","state":"closed"}]}"#;
//!
//! // No network, no clock, no credential: bytes in, deltas out.
//! let (_, deltas) = codec.decode_poll(&(), 200, body)?;
//! assert_eq!(deltas.len(), 1);
//! assert_eq!(deltas[0].key().as_str(), "doors/bay-1");
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]

pub mod codec;

#[cfg(feature = "host")]
pub mod host;

pub use codec::{
    cover_request_to_action, door_status_to_cover, validate_door_id, AladdinApiMode, AladdinCodec,
    CloudDoorCommandRequest, CloudDoorListResponse, CloudDoorStatus, CoverPayload,
    GenieDevice, GenieDeviceDoor, GenieDeviceListResponse, GenieDoor, GenieDoorCommandRequest,
    GenieDoorListResponse, COVER_SCHEMA_TAG, GENIE_DEVICES_PATH, LEGACY_DOORS_PATH,
};

#[cfg(feature = "host")]
pub use host::{
    build_aladdin_adapter, build_aladdin_adapter_with_broker, build_aladdin_interpreter,
    build_aladdin_interpreter_with_mode, AladdinConfig, DEFAULT_CLOUD_HOST_PATTERN,
    GENIE_API_HOST_PATTERN, GENIE_TOKEN_HOST_PATTERN,
};
