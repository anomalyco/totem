//! `totem-adapter-hue`: Clean-room Philips Hue CLIP v2 local HTTPS/SSE Adapter for Totem.
//!
//! Built directly on [`totem_adapter_sdk`] (`AdapterApp`, `ThingHandle`, `HttpClient`,
//! standard `switch@1` / `brightness@1` / `color_temp@1` schemas) strictly over
//! `totem-core`'s public Adapter API.
//!
//! # Capabilities
//! - Initial resource discovery via `GET /clip/v2/resource/{device,room,light}`
//!   authenticated with `hue-application-key` (declared as a local-only or opaque secret).
//! - Nested Thing mounting: rooms mount at `<prefix>/rooms/<room>` with member lights
//!   nested at `<prefix>/rooms/<room>/<light>`, and unassigned lights at `<prefix>/lights/<light>`.
//! - Live push updates via `GET /eventstream/clip/v2` (`text/event-stream`), converting
//!   CLIP v2 `update`, `add`, and `delete` frames into normalized `switch@1`, `brightness@1`,
//!   and `color_temp@1` Fact Events.
//! - Bidirectional outbound control handling `switch@1`, `brightness@1`, and `color_temp@1`
//!   Requests via `PUT /clip/v2/resource/light/<id>` (and `grouped_light/<id>` for rooms),
//!   emitting causally linked Facts and correlated Responses.
//! - Link-button pairing (`POST /api`) that polls the local bridge under a hard deadline,
//!   honours shutdown, and returns [`HueCredentials`] whose `Debug` output redacts both keys.
//! - Colour: CLIP v2 `color.xy` and `color.gamut` read as `color@1` hue and saturation, and
//!   `color@1` requests sent as an `xy` clamped into the light's gamut
//!   ([`color`] holds the parsed `CieXy`, `ColorGamut`, `HueSaturation` and `Mirek` types).
//! - Sensors and remotes: `motion`, `contact`, `temperature`, `light_level`, `device_power` and
//!   `button` services mounted as one Thing per device under `<prefix>/sensors/<device>`,
//!   publishing the standard `motion@1`, `contact@1`, `temperature@1`, `illuminance@1`,
//!   `battery@1` and `button@1` schemas ([`readings`] parses each block).
//! - Zones: CLIP v2 zones mounted at `<prefix>/zones/<zone>` with their UTF-8 `name@1`.
//! - Scenes: room scenes mounted at `<prefix>/rooms/<room>/scenes/<scene>`, zone scenes at
//!   `<prefix>/zones/<zone>/scenes/<scene>` (with `"<Zone>: <Scene>"` display names), and
//!   ungrouped scenes at `<prefix>/scenes/<scene>` as `switch@1`; switching
//!   one on recalls it with `PUT /clip/v2/resource/scene/<id>`.
//! - Transport: [`transport`] refuses an unpinned `https` LAN bridge and cleartext `http` to the
//!   LAN unless explicitly opted into; TLS verification is never turned off.
//!
//! # Pure functional core + imperative shell
//!
//! The crate is split in two so the Hue model can be reasoned about, replayed and audited
//! without a bridge, a socket or a clock:
//!
//! - [`pure_codec`] is the **pure functional core**. It owns every piece of Hue state
//!   projection and every outbound CLIP v2 command encoding as a total, deterministic
//!   `(HueState, HueInput) -> (HueState, Vec<HueEffect>)` algebra with no I/O, no async, no
//!   clock, no locks and no randomness. `tests/hue_boundary_rules.rs` enforces that
//!   mechanically.
//! - [`adapter`] is the **imperative shell**. It performs effects only: HTTPS discovery, the
//!   SSE session, Thing mounting, Fact emission and outbound `PUT`s. It holds no second copy
//!   of the Hue model — just the reducer, the HTTP client and the bridge base URL; runtime
//!   `ThingHandle`s are resolved from the [`AdapterRuntime`](totem_adapter_sdk::AdapterRuntime)
//!   by path.
//!
//! [`clip`] (pure wire types and unit conversions) and [`pairing`] (the link-button flow) are
//! unchanged supporting modules.

pub mod adapter;
mod bridge_http;
pub mod clip;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod color;
pub mod pairing;
pub mod path_store;
pub mod payloads;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod readings;
pub mod transport;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod pure_codec;

pub use crate::adapter::{
    HueAdapter, HueAdapterConfig, HueSecretMode, DEFAULT_LOCAL_CIDRS, HUE_APP_KEY_HEADER,
};
pub use crate::pairing::{
    is_canonical_hue_bridge_id, is_valid_hue_bridge_id, is_valid_spki_pin,
    normalize_hue_bridge_id, pair_hue_bridge, pair_hue_bridge_with_shutdown,
    spki_pin_from_cert_der, validate_spki_pin, HueCredentials, HuePairingConfig,
    DEFAULT_PAIRING_DEVICETYPE, DEFAULT_PAIRING_POLL_INTERVAL, DEFAULT_PAIRING_TIMEOUT,
    HUE_ERR_LINK_BUTTON_NOT_PRESSED, MIN_PAIRING_POLL_INTERVAL,
};
