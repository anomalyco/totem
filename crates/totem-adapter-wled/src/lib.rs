//! `totem-adapter-wled`: a clean-room local adapter for WLED addressable LED controllers.
//!
//! The adapter is a pure function, not a task. [`WledCodec`] turns one WLED state document
//! into [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s and one bus command into the
//! HTTP request that performs it. It holds no credential, opens no socket, reads no clock and
//! takes no lock, so a recorded `/json/state` document replays to exactly the same deltas as a
//! live one.
//!
//! # Split of responsibility
//!
//! - **The codec** ([`codec`], always compiled) describes work as values: an
//!   [`HttpSpec`](totem_adapter_sdk::pure::HttpSpec) for the host to perform and deltas for
//!   the host to apply. It builds every key and path from fixed literals plus a parsed numeric
//!   segment index, so no device-supplied string ever reaches a key, a URL or a retained
//!   payload.
//! - **The schemas** ([`schemas`], feature `host`) declare the five versioned payloads this
//!   adapter speaks, two of which (`color@1`, `wled.effect@1`) Totem does not ship canonically.
//! - **The host** ([`host`], feature `host`) supplies everything a value cannot: the adapter's
//!   identity, the prefix it owns, the strictly local egress rule it may use, the HTTP client
//!   and WebSocket transport, the reconnect policy and the single place state is folded.
//!
//! # Totem mapping
//!
//! One strip is one Thing with every control a strip has. Its segments are Things of their own,
//! with the same controls and a name of their own (the strip's name and the segment's number),
//! only while the strip reports two or more segments. Every schema a Thing reports is a request
//! it accepts.
//!
//! | Schema | `strip` | `seg/<id>` |
//! | --- | --- | --- |
//! | `switch@1` | master `on` | segment `on` |
//! | `brightness@1` | master `bri` (`0..=255` <-> `0.0..=1.0`) | segment `bri` |
//! | `color@1` | primary `col` of the main segment | segment `col[0]` |
//! | `color_temp@1` | `cct` of the main segment | segment `cct` |
//! | `wled.effect@1` | `fx` / `pal` of the main segment, and master `ps` | segment `fx` / `pal` |
//!
//! # Safety class
//!
//! A WLED controller drives addressable LEDs: it is a light, not a lock, cover, valve or
//! alarm, so every schema this adapter emits is
//! [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard) and no
//! thing it mounts is [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical).
//! What the core does with that classification is narrow and specific: it is what makes the
//! core downgrade an unpinned path-glob `Allow` on a newly mounted thing to `Ask`. Denying a
//! tainted LLM request is a separate mechanism - the core denies such a request only when a
//! matching grant carries the `deny_tainted_llm` constraint, whatever the safety class of the
//! schema.
//!
//! # Discovery
//!
//! WLED announces itself over mDNS/DNS-SD as `_wled._tcp` (inferred: the WLED mDNS page could
//! not be fetched during development, and the same service type is already assumed by
//! `totem-adapter-discovery`'s catalog test). A controller also answers SSDP `M-SEARCH` with a
//! `SERVER:` header naming its firmware, which is a weaker signal; the mDNS service type is the
//! fingerprint a discovery rule should use.
//!
//! # Example
//!
//! ```
//! use totem_adapter_wled::{WledCodec, WledState};
//! use totem_adapter_sdk::pure::ThingDelta;
//!
//! let codec = WledCodec::new();
//! // One flat state document; every field this codec does not own is ignored.
//! let body = br#"{
//!     "on": true, "bri": 128, "mainseg": 0,
//!     "seg": [{ "id": 0, "on": true, "bri": 255, "col": [[255, 160, 0]], "cct": 127, "fx": 0, "pal": 0 }]
//! }"#;
//!
//! // No network, no clock, no credential: bytes in, deltas out.
//! let (next, deltas) = codec.decode_state(&WledState::default(), 200, body)?;
//!
//! // One segment: the strip is the only Thing, with every control.
//! let mut upserted: Vec<(&str, &str)> = deltas
//!     .iter()
//!     .filter_map(|delta| match delta {
//!         ThingDelta::Upsert { key, schemas, .. } => Some((key.as_str(), schemas[0].as_str())),
//!         _ => None,
//!     })
//!     .collect();
//! upserted.sort_unstable();
//! assert_eq!(
//!     upserted,
//!     vec![
//!         ("strip", "brightness@1"),
//!         ("strip", "color@1"),
//!         ("strip", "color_temp@1"),
//!         ("strip", "switch@1"),
//!         ("strip", "wled.effect@1"),
//!     ]
//! );
//!
//! assert_eq!(next.segments, vec![0]);
//! assert_eq!(next.main_segment, Some(0));
//! assert!(next.synced);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]

pub mod codec;
#[cfg(feature = "host")]
pub mod schemas;

#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "host")]
pub mod transport;

pub use codec::{
    build_key, command_schema_tag, parse_key, WledAspect, WledCodec, WledCommand, WledKey,
    WledState, WledTarget, TARGET_SCHEMA_TAGS, BRIGHTNESS_SCHEMA_TAG, COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG,
    DEFAULT_CCT_MAX_KELVIN, DEFAULT_CCT_MIN_KELVIN, EFFECTS_PATH, EFFECT_SCHEMA_TAG, INFO_PATH,
    MAX_EFFECT_INDEX, MAX_FRAME_BYTES, MAX_LIST_BYTES, MAX_LIST_ENTRIES, MAX_PALETTE_INDEX,
    MAX_PRESET_INDEX, MAX_SEGMENT_INDEX, MAX_STATE_BYTES, PALETTES_PATH, STATE_FIXTURE, STATE_PATH,
    SWITCH_SCHEMA_TAG,
};

#[cfg(feature = "host")]
pub use schemas::{
    accepted_schema_names, color, color_schema, emitted_schema_names, wled_effect,
    wled_effect_schema, wled_schemas,
};

#[cfg(feature = "host")]
pub use host::{
    build_wled_adapter, WledConfig, WledShared, DEFAULT_ADAPTER_NAME, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_DEVICE_CIDRS, DEFAULT_IDLE_TIMEOUT, DEFAULT_INITIAL_BACKOFF, DEFAULT_MAX_BACKOFF,
    DEFAULT_OWNED_PREFIX, DEFAULT_POLL_INTERVAL, DEFAULT_REQUEST_TIMEOUT, MAX_RESPONSE_BYTES,
};

#[cfg(feature = "host")]
pub use transport::{
    redact_url, ws_url_from_base, TungsteniteFrameSource, WledFrameSource, WledFrameStream,
    DEFAULT_MAX_WS_FRAME_BYTES, WLED_WS_PATH,
};
