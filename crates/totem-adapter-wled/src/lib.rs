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
//! | Thing key | Schema | WLED source |
//! | --- | --- | --- |
//! | `strip` | `switch@1` | master `on` |
//! | `strip/brightness` | `brightness@1` | master `bri` (`0..=255` <-> `0.0..=1.0`) |
//! | `strip/color` | `color@1` | primary `col` of the main segment |
//! | `strip/color_temp` | `color_temp@1` | `cct` of the main segment |
//! | `strip/effect` | `wled.effect@1` | `fx` / `pal` of the main segment |
//! | `strip/preset` | `wled.effect@1` | master `ps` |
//! | `seg/<id>` | `switch@1` | segment `on` |
//! | `seg/<id>/brightness` | `brightness@1` | segment `bri` |
//! | `seg/<id>/color` | `color@1` | segment `col[0]` |
//! | `seg/<id>/color_temp` | `color_temp@1` | segment `cct` |
//! | `seg/<id>/effect` | `wled.effect@1` | segment `fx` / `pal` |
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
//! let mut upserted: Vec<&str> = deltas
//!     .iter()
//!     .filter(|delta| matches!(delta, ThingDelta::Upsert { .. }))
//!     .map(|delta| delta.key().as_str())
//!     .collect();
//! upserted.sort_unstable();
//! assert_eq!(
//!     upserted,
//!     vec![
//!         "seg/0",
//!         "seg/0/brightness",
//!         "seg/0/color",
//!         "seg/0/color_temp",
//!         "seg/0/effect",
//!         "strip",
//!         "strip/brightness",
//!         "strip/color",
//!         "strip/color_temp",
//!         "strip/effect",
//!     ]
//! );
//!
//! // Readings this document does not report are removed rather than left stale.
//! let removed: Vec<&str> = deltas
//!     .iter()
//!     .filter(|delta| matches!(delta, ThingDelta::Remove { .. }))
//!     .map(|delta| delta.key().as_str())
//!     .collect();
//! assert_eq!(removed, vec!["strip/preset"]);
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
    WledState, WledTarget, BRIGHTNESS_SCHEMA_TAG, COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG,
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
