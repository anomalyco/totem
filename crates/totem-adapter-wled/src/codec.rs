//! The pure WLED codec.
//!
//! Everything in this module is a function from values to values:
//!
//! ```text
//!   state:    (state, status, bytes)      -> (state, [ThingDelta])
//!   frame:    (state, text frame)         -> (state, [ThingDelta])
//!   info:     (state, status, bytes)      -> (state, [ThingDelta])
//!   lists:    (state, status, bytes)      -> state
//!   command:  (state, key, schema, cmd)   -> HttpSpec
//!   reply:    (state, key, status, bytes) -> (state, [ThingDelta], payload)
//! ```
//!
//! There is no request, no runtime, no credential, no clock and no lock here. The host
//! performs the [`HttpSpec`] this codec describes and applies the deltas that come back, so a
//! recorded `/json/state` document replays to exactly the same deltas as a live one.
//!
//! # Wire format
//!
//! A poll is `GET /json/state`, which answers with one flat JSON object carrying the master
//! strip fields (`on`, `bri`, `ps`, `mainseg`, ...) plus a `seg` array with one object per
//! segment (`id`, `on`, `bri`, `col`, `cct`, `fx`, `pal`, ...). A command is
//! `POST /json/state` with a *partial* state object - the device merges it and answers with
//! the resulting state document. The device also pushes the same state document over a
//! WebSocket at `/ws` whenever anything changes.
//!
//! # What was verified and what was inferred
//!
//! Checked against the public WLED JSON API documentation
//! (<https://kno.wled.ge/interfaces/json-api/>):
//!
//! - `GET /json/state` answers with `on`, `bri`, `transition`, `ps`, `pl`, `nl`, `udpn`,
//!   `lor`, `mainseg` and `seg`; a segment carries `id`, `start`, `stop`, `len`, `grp`, `spc`,
//!   `of`, `on`, `frz`, `bri`, `cct`, `col`, `fx`, `sx`, `ix`, `pal`, `sel`, `rev`, `mi`;
//! - `bri` is `0..=255` on both the master and a segment, `col` is an array of up to three
//!   `[r, g, b]` triples whose first element is the primary colour, `cct` is `0..=255` with
//!   `0` the warmest white, and `fx` / `pal` are effect and palette indices;
//! - `POST /json/state` accepts a partial state object and answers with the new state;
//! - `GET /json/info`, `GET /json/effects` and `GET /json/palettes` exist and describe the
//!   device, its effect list and its palette list.
//!
//! Inferred, or chosen by this adapter rather than dictated by the device:
//!
//! - the mDNS service type `_wled._tcp` (the same type `totem-adapter-discovery`'s catalog
//!   test already assumes); the WLED mDNS page could not be fetched during development, so
//!   this is treated as unverified;
//! - the WebSocket at `/ws` is treated as **push only**: every command travels over HTTP, so
//!   the codec never produces a frame;
//! - the Kelvin range `cct` maps onto is a property of the strip's LED configuration, not of
//!   the JSON API, so this adapter declares its own bounds
//!   ([`DEFAULT_CCT_MIN_KELVIN`]..=[`DEFAULT_CCT_MAX_KELVIN`]) and lets a host narrow them
//!   with [`WledCodec::with_cct_range`];
//! - the exact number of segments, effects and palettes a firmware supports varies, so every
//!   index is bounded by this adapter's own maxima and, when the device has told us how many
//!   effects or palettes it has, by that count as well.
//!
//! # Sources
//!
//! - WLED JSON API: <https://kno.wled.ge/interfaces/json-api/>
//! - WLED project (protocol shape and mDNS announcement): <https://github.com/wled/WLED>
//! - WLED WebSocket interface: <https://kno.wled.ge/interfaces/websocket/>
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
//! # Security boundary
//!
//! No device-supplied string ever becomes a [`ThingKey`], an [`HttpSpec`] path, a query value
//! or a retained payload field. Keys and paths are built only from fixed literals plus a
//! segment index that was parsed as a JSON integer and bounds-checked against
//! [`MAX_SEGMENT_INDEX`], so a hostile state document can neither escape the adapter's owned
//! prefix nor point a request somewhere else. Anything that is not a JSON object, or whose
//! fields are not the expected JSON types, is ignored without comment: never an error, never
//! a key.
//!
//! The same discipline applies to values:
//!
//! - every number that becomes a payload is a bounded integer or a finite fraction;
//! - a `col` triple is read only when all three channels are integers in `0..=255`;
//! - an effect, palette or preset index is bounded, and additionally rejected when the device
//!   has reported a smaller effect or palette count;
//! - a state document that carries none of the fields WLED is known to send is refused as a
//!   decode failure rather than read as "every segment vanished", which would wipe a device;
//! - a command reply never contributes a payload, so device JSON can never be written onto a
//!   retained schema;
//! - a *reading* key of a target the response still reports, but that this response did not
//!   upsert, is removed, so a reading that stops being reported cannot keep its last retained
//!   value forever. The *state* key (`strip`, `seg/<id>`) of a still-present target is never
//!   removed, because an inactive key is not commandable.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use totem_adapter_sdk::pure::{AlgebraError, HttpSpec, SchemaTag, ThingDelta, ThingKey};

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";
/// Schema tag of a normalized brightness reading (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";
/// Schema tag of a colour: the shared `{"hue": 0..=360, "saturation": 0..=1}` plus the RGB
/// triple WLED keeps (`r`, `g`, `b`).
pub const COLOR_SCHEMA_TAG: &str = "color@1";
/// Schema tag of a normalized colour temperature (`{"kelvin": <integer>}`).
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";
/// Schema tag of a WLED effect / palette / preset selection.
pub const EFFECT_SCHEMA_TAG: &str = "wled.effect@1";

/// Path of the state document a poll reads and a command writes.
pub const STATE_PATH: &str = "/json/state";
/// Path of the device description document.
pub const INFO_PATH: &str = "/json/info";
/// Path of the effect-name list.
pub const EFFECTS_PATH: &str = "/json/effects";
/// Path of the palette-name list.
pub const PALETTES_PATH: &str = "/json/palettes";

/// Upper bound on a segment index accepted from a device document.
///
/// A device that reports a larger index is reporting something this adapter does not model,
/// and the entry is ignored rather than turned into a key.
pub const MAX_SEGMENT_INDEX: u32 = 63;

/// Upper bound on an effect index accepted from a device or a command.
pub const MAX_EFFECT_INDEX: u32 = 511;

/// Upper bound on a palette index accepted from a device or a command.
pub const MAX_PALETTE_INDEX: u32 = 511;

/// Upper bound on a preset index accepted from a device or a command.
///
/// `-1` is WLED's "no preset" value and is always accepted.
pub const MAX_PRESET_INDEX: i64 = 250;

/// Largest state document this codec will parse (256 KiB).
///
/// A WLED state document is a few kilobytes; anything far larger is not one, and refusing it
/// here keeps a hostile or broken peer from making the adapter allocate without bound.
pub const MAX_STATE_BYTES: usize = 256 * 1024;

/// Largest WebSocket text frame this codec will parse (256 KiB).
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Largest effect or palette list this codec will parse (64 KiB).
pub const MAX_LIST_BYTES: usize = 64 * 1024;

/// Largest number of entries read from an effect or palette list.
pub const MAX_LIST_ENTRIES: usize = 1024;

/// Warmest colour temperature this adapter maps `cct = 0` onto, in kelvin.
pub const DEFAULT_CCT_MIN_KELVIN: u32 = 2_000;

/// Coldest colour temperature this adapter maps `cct = 255` onto, in kelvin.
pub const DEFAULT_CCT_MAX_KELVIN: u32 = 6_500;

/// Lowest colour temperature the `color_temp@1` schema allows.
const SCHEMA_MIN_KELVIN: u32 = 1_000;

/// Highest colour temperature the `color_temp@1` schema allows.
const SCHEMA_MAX_KELVIN: u32 = 20_000;

/// Top-level fields a WLED state document is known to carry.
///
/// A 2xx object with none of these is not a state document, so it is refused instead of
/// being read as "everything vanished".
const KNOWN_STATE_FIELDS: [&str; 12] = [
    "on",
    "bri",
    "transition",
    "ps",
    "pl",
    "nl",
    "udpn",
    "lor",
    "mainseg",
    "seg",
    "v",
    "time",
];

/// A realistic two-segment WLED state document.
///
/// It is public so the host shell and the simulated end-to-end tests replay exactly the
/// document the codec's own unit tests do.
pub const STATE_FIXTURE: &[u8] = br#"{
    "on": true,
    "bri": 128,
    "transition": 7,
    "ps": 3,
    "pl": -1,
    "nl": { "on": false, "dur": 60, "mode": 1, "tbri": 0, "rem": -1 },
    "udpn": { "send": false, "recv": true },
    "lor": 0,
    "mainseg": 0,
    "seg": [
        {
            "id": 0, "start": 0, "stop": 30, "len": 30, "grp": 1, "spc": 0, "of": 0,
            "on": true, "frz": false, "bri": 255, "cct": 127,
            "col": [[255, 160, 0], [0, 0, 0], [0, 0, 0]],
            "fx": 0, "sx": 128, "ix": 128, "pal": 0, "sel": true, "rev": false, "mi": false
        },
        {
            "id": 1, "start": 30, "stop": 60, "len": 30, "grp": 1, "spc": 0, "of": 0,
            "on": false, "frz": false, "bri": 64, "cct": 0,
            "col": [[0, 0, 255]],
            "fx": 12, "sx": 128, "ix": 128, "pal": 5, "sel": false, "rev": false, "mi": false
        }
    ]
}"#;

/// Which surface a thing key addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WledTarget {
    /// The master strip: the fields at the top level of a state document.
    Master,
    /// One segment, addressed by the `id` the device reports for it.
    Segment(u32),
}

/// Which aspect of a target a thing key addresses.
///
/// Every aspect maps onto exactly one Totem schema, which is why a command's schema tag must
/// match the aspect its key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WledAspect {
    /// On/off state, schema `switch@1`.
    Switch,
    /// Normalized brightness, schema `brightness@1`.
    Brightness,
    /// RGB/HSV colour, schema `color@1`.
    Color,
    /// Colour temperature, schema `color_temp@1`.
    ColorTemp,
    /// Effect and palette selection, schema `wled.effect@1`.
    Effect,
    /// Preset selection, schema `wled.effect@1`.
    Preset,
}

impl WledAspect {
    /// Every aspect, in the order the codec projects and removes them.
    pub const ALL: [WledAspect; 6] = [
        WledAspect::Switch,
        WledAspect::Brightness,
        WledAspect::Color,
        WledAspect::ColorTemp,
        WledAspect::Effect,
        WledAspect::Preset,
    ];

    /// The aspects a segment owns.
    ///
    /// A preset is a property of the whole strip, so a segment never owns
    /// [`WledAspect::Preset`] and no segment key ever names one.
    pub const SEGMENT: [WledAspect; 5] = [
        WledAspect::Switch,
        WledAspect::Brightness,
        WledAspect::Color,
        WledAspect::ColorTemp,
        WledAspect::Effect,
    ];

    /// The aspects `target` owns.
    #[must_use]
    pub const fn for_target(target: WledTarget) -> &'static [WledAspect] {
        match target {
            WledTarget::Master => &Self::ALL,
            WledTarget::Segment(_) => &Self::SEGMENT,
        }
    }

    /// The key segment this aspect adds below its target, or `None` for [`WledAspect::Switch`]
    /// which lives directly on the target's own key.
    #[must_use]
    pub const fn key_segment(self) -> Option<&'static str> {
        match self {
            Self::Switch => None,
            Self::Brightness => Some("brightness"),
            Self::Color => Some("color"),
            Self::ColorTemp => Some("color_temp"),
            Self::Effect => Some("effect"),
            Self::Preset => Some("preset"),
        }
    }

    /// The schema tag this aspect is published and commanded under.
    #[must_use]
    pub const fn schema_tag(self) -> &'static str {
        match self {
            Self::Switch => SWITCH_SCHEMA_TAG,
            Self::Brightness => BRIGHTNESS_SCHEMA_TAG,
            Self::Color => COLOR_SCHEMA_TAG,
            Self::ColorTemp => COLOR_TEMP_SCHEMA_TAG,
            Self::Effect | Self::Preset => EFFECT_SCHEMA_TAG,
        }
    }

    /// Whether this aspect is a *reading* of its target rather than the target's own state.
    ///
    /// A reading key of a still-present target is removed when the response stops reporting
    /// it; the state key never is, because an inactive key cannot be commanded.
    #[must_use]
    pub const fn is_reading(self) -> bool {
        !matches!(self, Self::Switch)
    }

    /// Maps a key segment onto an aspect.
    fn from_segment(segment: &str) -> Option<Self> {
        match segment {
            "brightness" => Some(Self::Brightness),
            "color" => Some(Self::Color),
            "color_temp" => Some(Self::ColorTemp),
            "effect" => Some(Self::Effect),
            "preset" => Some(Self::Preset),
            _ => None,
        }
    }
}

/// One thing this codec projects: a target plus the aspect of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WledKey {
    /// Which surface the key addresses.
    pub target: WledTarget,
    /// Which aspect of that surface the key addresses.
    pub aspect: WledAspect,
}

/// Everything the codec remembers between documents.
///
/// It is only what the *next* document needs in order to remove what this one stopped
/// reporting, plus the capability bounds a command is checked against. No device value is
/// ever remembered: the next document is the only source of truth.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WledState {
    /// Segment ids the last authoritative document reported, ascending.
    pub segments: Vec<u32>,
    /// The main segment the last document reported, when it reported a usable one.
    pub main_segment: Option<u32>,
    /// Whether at least one state document has been decoded into this state.
    ///
    /// Until it is `true` the codec knows nothing about the device, so a segment it has never
    /// seen stays commandable; afterwards only a reported segment is.
    pub synced: bool,
    /// Number of effects the device reported, when it reported one.
    pub effect_count: Option<u32>,
    /// Number of palettes the device reported, when it reported one.
    pub palette_count: Option<u32>,
}

impl WledState {
    /// Whether `id` is a segment this device has reported.
    #[must_use]
    pub fn has_segment(&self, id: u32) -> bool {
        self.segments.contains(&id)
    }
}

/// Command payload accepted on the bus.
///
/// One shape for every aspect; the codec rejects fields that do not belong to the aspect the
/// command's key names. Unknown fields fail deserialization rather than being silently
/// dropped, so a typo can never actuate on another field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WledCommand {
    /// Requested on/off state, for [`WledAspect::Switch`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    /// Requested normalized brightness (`0.0..=1.0`), for [`WledAspect::Brightness`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<f64>,
    /// Requested red channel (`0..=255`), for [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<u8>,
    /// Requested green channel (`0..=255`), for [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g: Option<u8>,
    /// Requested blue channel (`0..=255`), for [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b: Option<u8>,
    /// Requested hue in degrees (`0.0..=360.0`), the shared `color@1` field, for
    /// [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hue: Option<f64>,
    /// Requested saturation (`0.0..=1.0`), the shared `color@1` field, for
    /// [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturation: Option<f64>,
    /// Requested hue (`0.0..=360.0`), for [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h: Option<f64>,
    /// Requested saturation (`0.0..=1.0`), for [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<f64>,
    /// Requested value (`0.0..=1.0`), for [`WledAspect::Color`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<f64>,
    /// Requested colour temperature in kelvin, for [`WledAspect::ColorTemp`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kelvin: Option<u32>,
    /// Requested effect index, for [`WledAspect::Effect`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<u32>,
    /// Requested palette index, for [`WledAspect::Effect`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palette: Option<u32>,
    /// Requested preset index (`-1` clears it), for [`WledAspect::Preset`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<i64>,
}

/// The pure WLED codec.
///
/// It holds no state beyond the colour-temperature bounds a host configured; everything a
/// document teaches it is expressed as deltas plus the next [`WledState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WledCodec {
    cct_min_kelvin: u32,
    cct_max_kelvin: u32,
}

impl Default for WledCodec {
    fn default() -> Self {
        Self {
            cct_min_kelvin: DEFAULT_CCT_MIN_KELVIN,
            cct_max_kelvin: DEFAULT_CCT_MAX_KELVIN,
        }
    }
}

impl WledCodec {
    /// Creates a codec with the default colour-temperature bounds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cct_min_kelvin: DEFAULT_CCT_MIN_KELVIN,
            cct_max_kelvin: DEFAULT_CCT_MAX_KELVIN,
        }
    }

    /// Creates a codec that maps `cct` onto `min_kelvin..=max_kelvin`.
    ///
    /// The bounds must be ascending and inside the `color_temp@1` schema's own range
    /// (`1000..=20000`), so a kelvin value this codec produces is always one the schema
    /// accepts.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the bounds are inverted or outside the
    /// schema's range.
    pub fn with_cct_range(min_kelvin: u32, max_kelvin: u32) -> Result<Self, AlgebraError> {
        if min_kelvin < SCHEMA_MIN_KELVIN || max_kelvin > SCHEMA_MAX_KELVIN {
            return Err(unsupported(format!(
                "colour temperature bounds must stay within {SCHEMA_MIN_KELVIN}..={SCHEMA_MAX_KELVIN} kelvin"
            )));
        }
        if min_kelvin >= max_kelvin {
            return Err(unsupported(
                "colour temperature bounds must be ascending (min < max)",
            ));
        }
        Ok(Self {
            cct_min_kelvin: min_kelvin,
            cct_max_kelvin: max_kelvin,
        })
    }

    /// The warmest kelvin this codec maps `cct = 0` onto.
    #[must_use]
    pub const fn cct_min_kelvin(&self) -> u32 {
        self.cct_min_kelvin
    }

    /// The coldest kelvin this codec maps `cct = 255` onto.
    #[must_use]
    pub const fn cct_max_kelvin(&self) -> u32 {
        self.cct_max_kelvin
    }

    /// The request a poll performs.
    #[must_use]
    pub fn poll_spec(&self) -> HttpSpec {
        HttpSpec::get(STATE_PATH)
    }

    /// The request that reads the device description.
    #[must_use]
    pub fn info_spec(&self) -> HttpSpec {
        HttpSpec::get(INFO_PATH)
    }

    /// The request that reads the effect list.
    #[must_use]
    pub fn effects_spec(&self) -> HttpSpec {
        HttpSpec::get(EFFECTS_PATH)
    }

    /// The request that reads the palette list.
    #[must_use]
    pub fn palettes_spec(&self) -> HttpSpec {
        HttpSpec::get(PALETTES_PATH)
    }

    /// Folds one `GET /json/state` response into the next state and the deltas it implies.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status, and [`AlgebraError::Decode`]
    /// for a body that is too large, is not JSON, is not a JSON object, or carries none of
    /// the fields a WLED state document is known to carry.
    pub fn decode_state(
        &self,
        state: &WledState,
        status: u16,
        body: &[u8],
    ) -> Result<(WledState, Vec<ThingDelta>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("WLED {STATE_PATH} returned HTTP {status}"),
            });
        }
        if body.len() > MAX_STATE_BYTES {
            return Err(AlgebraError::Decode {
                message: format!(
                    "state document is {} bytes, above the {MAX_STATE_BYTES} byte limit",
                    body.len()
                ),
            });
        }
        let document = parse_state_document(body)?;
        self.project(state, &document)
    }

    /// Folds one WebSocket text frame into the next state and the deltas it implies.
    ///
    /// A WLED frame is the same document a poll returns, so the projection is identical; only
    /// the size bound differs, because a frame arrives without an HTTP status.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Decode`] for a frame above [`MAX_FRAME_BYTES`], for text that is not
    /// JSON, for a JSON value that is not an object, and for an object that carries none of
    /// the fields a WLED state document is known to carry.
    pub fn decode_frame(
        &self,
        state: &WledState,
        frame: &str,
    ) -> Result<(WledState, Vec<ThingDelta>), AlgebraError> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(AlgebraError::Decode {
                message: format!(
                    "frame is {} bytes, above the {MAX_FRAME_BYTES} byte limit",
                    frame.len()
                ),
            });
        }
        let document = parse_state_document(frame.as_bytes())?;
        self.project(state, &document)
    }

    /// Folds one `GET /json/info` response into the next state.
    ///
    /// The device description contributes capability bounds only - how many effects and
    /// palettes the firmware has - and never a thing, so no device-supplied string (a name, a
    /// MAC address, an IP address) can reach the bus.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status and [`AlgebraError::Decode`]
    /// for a body that is too large, is not JSON, or is not a JSON object.
    pub fn decode_info(
        &self,
        state: &WledState,
        status: u16,
        body: &[u8],
    ) -> Result<WledState, AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("WLED {INFO_PATH} returned HTTP {status}"),
            });
        }
        if body.len() > MAX_STATE_BYTES {
            return Err(AlgebraError::Decode {
                message: format!(
                    "info document is {} bytes, above the {MAX_STATE_BYTES} byte limit",
                    body.len()
                ),
            });
        }
        let value: Value = serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
            message: err.to_string(),
        })?;
        let Some(object) = value.as_object() else {
            return Err(AlgebraError::Decode {
                message: "info document must be a JSON object".to_string(),
            });
        };

        let mut next = state.clone();
        if let Some(count) = bounded_count(object.get("fxcount")) {
            next.effect_count = Some(count);
        }
        if let Some(count) = bounded_count(object.get("palcount")) {
            next.palette_count = Some(count);
        }
        Ok(next)
    }

    /// Folds one `GET /json/effects` response into the next state.
    ///
    /// Only the *number* of effects is kept: the names are device-supplied strings and are
    /// never published.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status and [`AlgebraError::Decode`]
    /// for a body that is too large, is not JSON, or is not a JSON array.
    pub fn decode_effects(
        &self,
        state: &WledState,
        status: u16,
        body: &[u8],
    ) -> Result<WledState, AlgebraError> {
        let count = decode_list_length(EFFECTS_PATH, status, body)?;
        let mut next = state.clone();
        next.effect_count = Some(count);
        Ok(next)
    }

    /// Folds one `GET /json/palettes` response into the next state.
    ///
    /// Only the *number* of palettes is kept, for the same reason as
    /// [`WledCodec::decode_effects`].
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status and [`AlgebraError::Decode`]
    /// for a body that is too large, is not JSON, or is not a JSON array.
    pub fn decode_palettes(
        &self,
        state: &WledState,
        status: u16,
        body: &[u8],
    ) -> Result<WledState, AlgebraError> {
        let count = decode_list_length(PALETTES_PATH, status, body)?;
        let mut next = state.clone();
        next.palette_count = Some(count);
        Ok(next)
    }

    /// Turns a command into the `POST /json/state` request that performs it.
    ///
    /// The command's schema tag must be the one its key's aspect is published under, so a
    /// `brightness@1` request aimed at a `switch@1` key is refused rather than reinterpreted.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] for a key this codec does not own, or for a segment the
    /// device has not reported since the last successful document;
    /// [`AlgebraError::UnsupportedCommand`] for a schema that does not match the key's aspect,
    /// for a field the aspect does not accept, for a value outside its bounds, and for a
    /// master colour, colour temperature or effect command when the device has not reported a
    /// main segment.
    pub fn encode_command(
        &self,
        state: &WledState,
        key: &ThingKey,
        schema: &SchemaTag,
        cmd: WledCommand,
    ) -> Result<HttpSpec, AlgebraError> {
        let parsed = parse_key(key)?;
        if schema.as_str() != parsed.aspect.schema_tag() {
            return Err(unsupported(format!(
                "key '{key}' is a {} thing and does not accept commands on '{}'",
                parsed.aspect.schema_tag(),
                schema.as_str()
            )));
        }

        // Once a document has been decoded, a segment the device never reported must not be
        // commandable: the codec would otherwise actuate on something it has no evidence for.
        if let WledTarget::Segment(id) = parsed.target {
            if state.synced && !state.has_segment(id) {
                return Err(AlgebraError::UnknownThing { key: key.clone() });
            }
        }

        let body = match parsed.target {
            WledTarget::Master => self.encode_master(state, parsed.aspect, &cmd)?,
            WledTarget::Segment(id) => self.encode_segment(id, state, parsed.aspect, &cmd)?,
        };

        let spec = HttpSpec::post_json(STATE_PATH, &body)?;
        checked(spec)
    }

    /// Folds one command reply into state.
    ///
    /// A WLED device answers `POST /json/state` with the resulting state document, so a reply
    /// that *is* a state document is folded exactly like a poll: the bus learns the new state
    /// without waiting for the next push. Any other reply (`{"success":true}`, an empty body)
    /// teaches the codec nothing.
    ///
    /// No payload is ever returned, so device JSON cannot be written onto the request's
    /// retained schema; the host answers with the non-retained `adapter.ack@1` instead.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status and [`AlgebraError::Decode`]
    /// for a body that claims to be a state document but cannot be parsed.
    pub fn decode_command_response(
        &self,
        state: &WledState,
        key: &ThingKey,
        status: u16,
        body: &[u8],
    ) -> Result<(WledState, Vec<ThingDelta>, Option<Value>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("WLED {STATE_PATH} returned HTTP {status}"),
            });
        }

        // The key is parsed only so a command for a key this codec does not own is reported
        // rather than silently folded.
        let parsed = parse_key(key)?;
        if let WledTarget::Segment(id) = parsed.target {
            if state.synced && !state.has_segment(id) {
                return Err(AlgebraError::UnknownThing { key: key.clone() });
            }
        }

        if body.is_empty() {
            return Ok((state.clone(), Vec::new(), None));
        }
        if body.len() > MAX_STATE_BYTES {
            return Err(AlgebraError::Decode {
                message: format!(
                    "command reply is {} bytes, above the {MAX_STATE_BYTES} byte limit",
                    body.len()
                ),
            });
        }

        let value: Value = serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
            message: err.to_string(),
        })?;
        let Some(object) = value.as_object() else {
            // Not a state document: a success envelope or something else entirely. It teaches
            // the codec nothing, and its text never leaves this function.
            return Ok((state.clone(), Vec::new(), None));
        };
        if !looks_like_state_document(object) {
            return Ok((state.clone(), Vec::new(), None));
        }

        let (next, deltas) = self.project(state, object)?;
        Ok((next, deltas, None))
    }

    // -----------------------------------------------------------------------------------------
    // Projection
    // -----------------------------------------------------------------------------------------

    /// Projects every thing one state document implies.
    fn project(
        &self,
        state: &WledState,
        document: &Map<String, Value>,
    ) -> Result<(WledState, Vec<ThingDelta>), AlgebraError> {
        let authoritative = document.get("seg").is_some_and(Value::is_array);

        // A document whose `seg` is not an array at all is a partial update (a WebSocket
        // frame carrying only the master fields, for example). It projects whatever it does
        // carry and removes nothing, so a partial push can never wipe a device.
        let segments: Vec<SegmentEntry<'_>> = if authoritative {
            read_segments(document)?
        } else {
            Vec::new()
        };

        // An authoritative document whose segment list is empty and which carries neither the
        // master power state nor the master brightness is not a state document: read as one it
        // would remove every segment at once.
        if authoritative
            && segments.is_empty()
            && !document.contains_key("on")
            && !document.contains_key("bri")
        {
            return Err(AlgebraError::Decode {
                message: "response is not a WLED state document".to_string(),
            });
        }

        let present: Vec<u32> = segments.iter().map(|(id, _)| *id).collect();
        let main_segment = match read_index(document.get("mainseg")) {
            Some(id) if present.contains(&id) => Some(id),
            _ => None,
        };

        let mut deltas: Vec<ThingDelta> = Vec::new();
        let mut upserted: Vec<WledKey> = Vec::new();

        // Master power state. An absent or non-boolean `on` produces neither an upsert nor a
        // remove: the last known state stays on the bus and the strip stays commandable.
        if let Some(on) = document.get("on").and_then(Value::as_bool) {
            push_upsert(
                &mut deltas,
                &mut upserted,
                WledKey {
                    target: WledTarget::Master,
                    aspect: WledAspect::Switch,
                },
                json!({ "on": on }),
            )?;
        }

        if let Some(bri) = read_byte(document.get("bri")) {
            push_upsert(
                &mut deltas,
                &mut upserted,
                WledKey {
                    target: WledTarget::Master,
                    aspect: WledAspect::Brightness,
                },
                json!({ "level": level_from_bri(bri) }),
            )?;
        }

        if let Some(preset) = read_preset(document.get("ps")) {
            push_upsert(
                &mut deltas,
                &mut upserted,
                WledKey {
                    target: WledTarget::Master,
                    aspect: WledAspect::Preset,
                },
                json!({ "preset": preset }),
            )?;
        }

        // The master's colour, colour temperature and effect live on the main segment, so they
        // are projected from that segment's entry when this document carries one.
        if let Some(main) = main_segment.and_then(|id| {
            segments
                .iter()
                .find(|(candidate, _)| *candidate == id)
                .map(|(_, entry)| *entry)
        }) {
            if let Some(colour) = read_colour(main.get("col")) {
                push_upsert(
                    &mut deltas,
                    &mut upserted,
                    WledKey {
                        target: WledTarget::Master,
                        aspect: WledAspect::Color,
                    },
                    colour_value(colour),
                )?;
            }
            if let Some(cct) = read_byte(main.get("cct")) {
                push_upsert(
                    &mut deltas,
                    &mut upserted,
                    WledKey {
                        target: WledTarget::Master,
                        aspect: WledAspect::ColorTemp,
                    },
                    json!({ "kelvin": self.kelvin_from_cct(cct) }),
                )?;
            }
            if let Some(effect) = read_effect(main.get("fx"), main.get("pal")) {
                push_upsert(
                    &mut deltas,
                    &mut upserted,
                    WledKey {
                        target: WledTarget::Master,
                        aspect: WledAspect::Effect,
                    },
                    effect,
                )?;
            }
        }

        for (id, entry) in &segments {
            project_segment(self, *id, entry, &mut deltas, &mut upserted)?;
        }
        // A *reading* key of a target this document still reports, but that this document did
        // not upsert, is stale: the reading stopped being reported, or was never usable.
        // Removing it stops the last retained value from living forever. The target's own
        // state key is deliberately excluded, because an inactive key is not commandable.
        if authoritative {
            let targets = master_and_segment_targets(&present);
            for target in targets {
                for aspect in WledAspect::for_target(target) {
                    if !aspect.is_reading() {
                        continue;
                    }
                    let candidate = WledKey {
                        target,
                        aspect: *aspect,
                    };
                    if !upserted.contains(&candidate) {
                        deltas.push(ThingDelta::Remove {
                            key: build_key(candidate)?,
                        });
                    }
                }
            }

            // A segment that was in the previous state and is absent from this document is
            // removed together with every reading it owned.
            let mut vanished: Vec<u32> = state
                .segments
                .iter()
                .copied()
                .filter(|id| !present.contains(id))
                .collect();
            vanished.sort_unstable();
            vanished.dedup();
            for id in vanished {
                for aspect in WledAspect::SEGMENT {
                    deltas.push(ThingDelta::Remove {
                        key: build_key(WledKey {
                            target: WledTarget::Segment(id),
                            aspect,
                        })?,
                    });
                }
            }
        }

        let next = WledState {
            segments: if authoritative {
                present
            } else {
                state.segments.clone()
            },
            main_segment: if authoritative {
                main_segment
            } else {
                state.main_segment.filter(|id| state.has_segment(*id))
            },
            synced: true,
            effect_count: state.effect_count,
            palette_count: state.palette_count,
        };

        Ok((next, deltas))
    }

    /// The kelvin value one `cct` byte maps onto.
    fn kelvin_from_cct(&self, cct: u8) -> u32 {
        let span = f64::from(self.cct_max_kelvin - self.cct_min_kelvin);
        let kelvin = f64::from(self.cct_min_kelvin) + span * (f64::from(cct) / 255.0);
        kelvin.round() as u32
    }

    /// The `cct` byte one kelvin value maps onto.
    fn cct_from_kelvin(&self, kelvin: u32) -> Result<u8, AlgebraError> {
        if kelvin < self.cct_min_kelvin || kelvin > self.cct_max_kelvin {
            return Err(unsupported(format!(
                "kelvin must be within {}..={}, got {kelvin}",
                self.cct_min_kelvin, self.cct_max_kelvin
            )));
        }
        let span = f64::from(self.cct_max_kelvin - self.cct_min_kelvin);
        let scaled = (f64::from(kelvin - self.cct_min_kelvin) / span * 255.0)
            .round()
            .clamp(0.0, 255.0);
        // `scaled` is finite and inside 0.0..=255.0, so this conversion is exact.
        Ok(scaled as u8)
    }

    // -----------------------------------------------------------------------------------------
    // Command encoding
    // -----------------------------------------------------------------------------------------

    /// Builds the partial state object a master command posts.
    fn encode_master(
        &self,
        state: &WledState,
        aspect: WledAspect,
        cmd: &WledCommand,
    ) -> Result<Value, AlgebraError> {
        match aspect {
            WledAspect::Switch => {
                reject_all_except(cmd, &["on"], "a master switch command")?;
                let Some(on) = cmd.on else {
                    return Err(unsupported("a master switch command requires 'on'"));
                };
                Ok(json!({ "on": on }))
            }
            WledAspect::Brightness => {
                reject_all_except(cmd, &["level"], "a master brightness command")?;
                let Some(level) = cmd.level else {
                    return Err(unsupported("a master brightness command requires 'level'"));
                };
                Ok(json!({ "bri": bri_from_level(level)? }))
            }
            WledAspect::Preset => {
                reject_all_except(cmd, &["preset"], "a preset command")?;
                let Some(preset) = cmd.preset else {
                    return Err(unsupported("a preset command requires 'preset'"));
                };
                Ok(json!({ "ps": checked_preset(preset)? }))
            }
            WledAspect::Color | WledAspect::ColorTemp | WledAspect::Effect => {
                let Some(main) = state.main_segment else {
                    return Err(unsupported(
                        "the master colour, colour temperature and effect are those of the main \
                         segment, which this device has not reported",
                    ));
                };
                let patch = self.segment_patch(state, aspect, cmd)?;
                Ok(json!({ "seg": [patch_with_id(main, patch)] }))
            }
        }
    }

    /// Builds the partial state object a segment command posts.
    fn encode_segment(
        &self,
        id: u32,
        state: &WledState,
        aspect: WledAspect,
        cmd: &WledCommand,
    ) -> Result<Value, AlgebraError> {
        if aspect == WledAspect::Preset {
            return Err(unsupported(
                "a preset is a property of the whole strip, not of one segment",
            ));
        }
        let patch = self.segment_patch(state, aspect, cmd)?;
        Ok(json!({ "seg": [patch_with_id(id, patch)] }))
    }

    /// Builds the segment fields one aspect's command sets.
    fn segment_patch(
        &self,
        state: &WledState,
        aspect: WledAspect,
        cmd: &WledCommand,
    ) -> Result<Map<String, Value>, AlgebraError> {
        let mut patch = Map::new();
        match aspect {
            WledAspect::Switch => {
                reject_all_except(cmd, &["on"], "a segment switch command")?;
                let Some(on) = cmd.on else {
                    return Err(unsupported("a segment switch command requires 'on'"));
                };
                patch.insert("on".to_string(), json!(on));
            }
            WledAspect::Brightness => {
                reject_all_except(cmd, &["level"], "a segment brightness command")?;
                let Some(level) = cmd.level else {
                    return Err(unsupported("a segment brightness command requires 'level'"));
                };
                patch.insert("bri".to_string(), json!(bri_from_level(level)?));
            }
            WledAspect::Color => {
                reject_all_except(
                    cmd,
                    &["r", "g", "b", "hue", "saturation", "h", "s", "v"],
                    "a colour command",
                )?;
                let colour = colour_from_command(cmd)?;
                patch.insert("col".to_string(), json!([colour.to_vec()]));
            }
            WledAspect::ColorTemp => {
                reject_all_except(cmd, &["kelvin"], "a colour temperature command")?;
                let Some(kelvin) = cmd.kelvin else {
                    return Err(unsupported(
                        "a colour temperature command requires 'kelvin'",
                    ));
                };
                patch.insert("cct".to_string(), json!(self.cct_from_kelvin(kelvin)?));
            }
            WledAspect::Effect => {
                reject_all_except(cmd, &["effect", "palette"], "an effect command")?;
                if cmd.effect.is_none() && cmd.palette.is_none() {
                    return Err(unsupported(
                        "an effect command requires 'effect', 'palette' or both",
                    ));
                }
                if let Some(effect) = cmd.effect {
                    patch.insert("fx".to_string(), json!(checked_effect(state, effect)?));
                }
                if let Some(palette) = cmd.palette {
                    patch.insert("pal".to_string(), json!(checked_palette(state, palette)?));
                }
            }
            WledAspect::Preset => {
                return Err(unsupported(
                    "a preset is a property of the whole strip, not of one segment",
                ));
            }
        }
        Ok(patch)
    }
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// Parses a key this codec owns.
///
/// Accepted shapes are `strip`, `strip/<aspect>`, `seg/<id>` and `seg/<id>/<aspect>`, where
/// `<id>` is canonical decimal (digits only, no leading zero unless the text is exactly `0`,
/// no sign, no whitespace) and no greater than [`MAX_SEGMENT_INDEX`].
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] for anything else: a different depth, an unknown word, or a
/// non-canonical or out-of-range segment id.
pub fn parse_key(key: &ThingKey) -> Result<WledKey, AlgebraError> {
    let segments = key.segments();
    let unknown = || AlgebraError::UnknownThing { key: key.clone() };

    match segments.as_slice() {
        ["strip"] => Ok(WledKey {
            target: WledTarget::Master,
            aspect: WledAspect::Switch,
        }),
        ["strip", aspect] => Ok(WledKey {
            target: WledTarget::Master,
            aspect: WledAspect::from_segment(aspect).ok_or_else(unknown)?,
        }),
        ["seg", id] => Ok(WledKey {
            target: WledTarget::Segment(parse_canonical_index(id).ok_or_else(unknown)?),
            aspect: WledAspect::Switch,
        }),
        ["seg", id, aspect] => {
            let parsed = WledAspect::from_segment(aspect).ok_or_else(unknown)?;
            // A preset belongs to the whole strip, so `seg/<id>/preset` is not a key this
            // codec owns.
            if parsed == WledAspect::Preset {
                return Err(unknown());
            }
            Ok(WledKey {
                target: WledTarget::Segment(parse_canonical_index(id).ok_or_else(unknown)?),
                aspect: parsed,
            })
        }
        _ => Err(unknown()),
    }
}

/// Builds the key of one target and aspect.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when a segment id exceeds [`MAX_SEGMENT_INDEX`], or when a
/// segment is asked for [`WledAspect::Preset`], so a key this function built is always one
/// [`parse_key`] accepts.
pub fn build_key(key: WledKey) -> Result<ThingKey, AlgebraError> {
    if let WledTarget::Segment(id) = key.target {
        if id > MAX_SEGMENT_INDEX {
            return Err(invalid_key(
                format!("seg/{id}"),
                "segment index is above the supported maximum",
            ));
        }
        if key.aspect == WledAspect::Preset {
            return Err(invalid_key(
                format!("seg/{id}/preset"),
                "a preset belongs to the whole strip, not to one segment",
            ));
        }
    }

    let target = match key.target {
        WledTarget::Master => "strip".to_string(),
        WledTarget::Segment(id) => format!("seg/{id}"),
    };
    let raw = match key.aspect.key_segment() {
        Some(segment) => format!("{target}/{segment}"),
        None => target,
    };
    ThingKey::new(raw)
}

/// The command schema tag a key accepts, which is the schema its aspect is published under.
#[must_use]
pub fn command_schema_tag(key: &WledKey) -> &'static str {
    key.aspect.schema_tag()
}

// ---------------------------------------------------------------------------------------------
// Document reading
// ---------------------------------------------------------------------------------------------

/// Parses a body into a JSON object and checks it looks like a WLED state document.
fn parse_state_document(body: &[u8]) -> Result<Map<String, Value>, AlgebraError> {
    let value: Value = serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    let Some(object) = value.as_object() else {
        return Err(AlgebraError::Decode {
            message: "state document must be a JSON object".to_string(),
        });
    };
    if !looks_like_state_document(object) {
        return Err(AlgebraError::Decode {
            message: "response is not a WLED state document".to_string(),
        });
    }
    Ok(object.clone())
}

/// Whether an object carries at least one field a WLED state document is known to send.
fn looks_like_state_document(object: &Map<String, Value>) -> bool {
    KNOWN_STATE_FIELDS
        .iter()
        .any(|field| object.contains_key(*field))
}

/// One segment entry of a state document: its id plus the object the device reported.
type SegmentEntry<'a> = (u32, &'a Map<String, Value>);

/// Reads the segment entries of an authoritative document, ascending by id.
///
/// Only entries that are JSON objects carrying a usable `id` count; everything else is ignored
/// without comment. A duplicate id keeps its first occurrence.
fn read_segments(document: &Map<String, Value>) -> Result<Vec<SegmentEntry<'_>>, AlgebraError> {
    let Some(Value::Array(entries)) = document.get("seg") else {
        return Ok(Vec::new());
    };

    let mut segments: Vec<SegmentEntry<'_>> = Vec::new();
    for entry in entries {
        let Some(object) = entry.as_object() else {
            continue;
        };
        let Some(id) = read_index(object.get("id")) else {
            continue;
        };
        if segments.iter().any(|(existing, _)| *existing == id) {
            continue;
        }
        segments.push((id, object));
    }
    segments.sort_by_key(|(id, _)| *id);
    Ok(segments)
}

/// Reads one segment's things.
fn project_segment(
    codec: &WledCodec,
    id: u32,
    entry: &Map<String, Value>,
    deltas: &mut Vec<ThingDelta>,
    upserted: &mut Vec<WledKey>,
) -> Result<(), AlgebraError> {
    let target = WledTarget::Segment(id);

    // An absent or non-boolean `on` produces neither an upsert nor a remove for the state
    // key: the last known state stays on the bus and the segment stays commandable.
    if let Some(on) = entry.get("on").and_then(Value::as_bool) {
        push_upsert(
            deltas,
            upserted,
            WledKey {
                target,
                aspect: WledAspect::Switch,
            },
            json!({ "on": on }),
        )?;
    }

    if let Some(bri) = read_byte(entry.get("bri")) {
        push_upsert(
            deltas,
            upserted,
            WledKey {
                target,
                aspect: WledAspect::Brightness,
            },
            json!({ "level": level_from_bri(bri) }),
        )?;
    }

    if let Some(colour) = read_colour(entry.get("col")) {
        push_upsert(
            deltas,
            upserted,
            WledKey {
                target,
                aspect: WledAspect::Color,
            },
            colour_value(colour),
        )?;
    }

    if let Some(cct) = read_byte(entry.get("cct")) {
        push_upsert(
            deltas,
            upserted,
            WledKey {
                target,
                aspect: WledAspect::ColorTemp,
            },
            json!({ "kelvin": codec.kelvin_from_cct(cct) }),
        )?;
    }

    if let Some(effect) = read_effect(entry.get("fx"), entry.get("pal")) {
        push_upsert(
            deltas,
            upserted,
            WledKey {
                target,
                aspect: WledAspect::Effect,
            },
            effect,
        )?;
    }

    Ok(())
}

/// The master plus every present segment, in a deterministic order.
fn master_and_segment_targets(present: &[u32]) -> Vec<WledTarget> {
    let mut targets = Vec::with_capacity(present.len() + 1);
    targets.push(WledTarget::Master);
    targets.extend(present.iter().copied().map(WledTarget::Segment));
    targets
}

/// Reads the length of an effect or palette list.
fn decode_list_length(path: &str, status: u16, body: &[u8]) -> Result<u32, AlgebraError> {
    if !(200..300).contains(&status) {
        return Err(AlgebraError::UnexpectedStatus {
            status,
            message: format!("WLED {path} returned HTTP {status}"),
        });
    }
    if body.len() > MAX_LIST_BYTES {
        return Err(AlgebraError::Decode {
            message: format!(
                "{path} body is {} bytes, above the {MAX_LIST_BYTES} byte limit",
                body.len()
            ),
        });
    }
    let value: Value = serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    let Some(entries) = value.as_array() else {
        return Err(AlgebraError::Decode {
            message: format!("{path} must answer with a JSON array"),
        });
    };
    let count = entries.len().min(MAX_LIST_ENTRIES);
    // `count` is bounded by MAX_LIST_ENTRIES, so this conversion is exact.
    Ok(count as u32)
}

/// Reads a bounded non-negative integer count.
fn bounded_count(value: Option<&Value>) -> Option<u32> {
    let count = value?.as_u64()?;
    let limit = u64::try_from(MAX_LIST_ENTRIES).unwrap_or(u64::MAX);
    if count > limit {
        return None;
    }
    // `count` is bounded by MAX_LIST_ENTRIES, so this conversion is exact.
    Some(count as u32)
}

/// Reads a segment index: a JSON integer no greater than [`MAX_SEGMENT_INDEX`].
fn read_index(value: Option<&Value>) -> Option<u32> {
    let index = value?.as_u64()?;
    if index > u64::from(MAX_SEGMENT_INDEX) {
        return None;
    }
    // `index` is bounded by MAX_SEGMENT_INDEX, so this conversion is exact.
    Some(index as u32)
}

/// Reads one `0..=255` channel or brightness byte.
///
/// A JSON number counts only when it is an integer inside the range: a fraction, a negative
/// number or anything larger is not a WLED byte and is ignored.
fn read_byte(value: Option<&Value>) -> Option<u8> {
    let value = value?;
    if let Some(number) = value.as_u64() {
        return u8::try_from(number).ok();
    }
    if let Some(number) = value.as_i64() {
        return u8::try_from(number).ok();
    }
    let number = value.as_f64()?;
    if !number.is_finite() || number.fract() != 0.0 || !(0.0..=255.0).contains(&number) {
        return None;
    }
    // `number` is an integer inside 0.0..=255.0, so this conversion is exact.
    Some(number as u8)
}

/// Reads a preset index: a JSON integer in `-1..=`[`MAX_PRESET_INDEX`].
fn read_preset(value: Option<&Value>) -> Option<i64> {
    let preset = value?.as_i64()?;
    if !(-1..=MAX_PRESET_INDEX).contains(&preset) {
        return None;
    }
    Some(preset)
}

/// Reads an effect index.
fn read_effect_index(value: Option<&Value>) -> Option<u32> {
    let index = value?.as_u64()?;
    if index > u64::from(MAX_EFFECT_INDEX) {
        return None;
    }
    // `index` is bounded by MAX_EFFECT_INDEX, so this conversion is exact.
    Some(index as u32)
}

/// Reads a palette index.
fn read_palette_index(value: Option<&Value>) -> Option<u32> {
    let index = value?.as_u64()?;
    if index > u64::from(MAX_PALETTE_INDEX) {
        return None;
    }
    // `index` is bounded by MAX_PALETTE_INDEX, so this conversion is exact.
    Some(index as u32)
}

/// Reads the primary colour of a `col` field.
///
/// WLED sends `col` as an array of up to three `[r, g, b]` triples; the first is the primary
/// colour. A field that is not that shape is ignored.
fn read_colour(value: Option<&Value>) -> Option<[u8; 3]> {
    let triples = value?.as_array()?;
    let primary = triples.first()?.as_array()?;
    if primary.len() != 3 {
        return None;
    }
    Some([
        read_byte(primary.first())?,
        read_byte(primary.get(1))?,
        read_byte(primary.get(2))?,
    ])
}

/// Reads an effect / palette pair into its payload, or `None` when neither is usable.
fn read_effect(fx: Option<&Value>, pal: Option<&Value>) -> Option<Value> {
    let effect = read_effect_index(fx);
    let palette = read_palette_index(pal);
    if effect.is_none() && palette.is_none() {
        return None;
    }
    let mut payload = Map::new();
    if let Some(effect) = effect {
        payload.insert("effect".to_string(), json!(effect));
    }
    if let Some(palette) = palette {
        payload.insert("palette".to_string(), json!(palette));
    }
    Some(Value::Object(payload))
}

/// Builds the `color@1` payload of one RGB triple: the shared hue and saturation, plus the
/// triple itself.
fn colour_value(rgb: [u8; 3]) -> Value {
    let (hue, saturation, _value) = rgb_to_hsv(rgb);
    json!({
        "hue": hue,
        "saturation": saturation,
        "r": rgb[0],
        "g": rgb[1],
        "b": rgb[2],
    })
}

/// Pushes one upsert delta and remembers that its key was produced.
fn push_upsert(
    deltas: &mut Vec<ThingDelta>,
    upserted: &mut Vec<WledKey>,
    key: WledKey,
    state: Value,
) -> Result<(), AlgebraError> {
    let thing_key = build_key(key)?;
    let tag = SchemaTag::new(key.aspect.schema_tag())?;
    deltas.push(ThingDelta::Upsert {
        key: thing_key,
        schemas: vec![tag],
        state,
    });
    upserted.push(key);
    Ok(())
}

/// Builds one `{"id": <id>, ...patch}` segment object.
fn patch_with_id(id: u32, mut patch: Map<String, Value>) -> Value {
    let mut entry = Map::new();
    entry.insert("id".to_string(), json!(id));
    entry.append(&mut patch);
    Value::Object(entry)
}

/// Rejects every command field that does not belong to the aspect being encoded.
fn reject_all_except(cmd: &WledCommand, allowed: &[&str], what: &str) -> Result<(), AlgebraError> {
    let present: [(&str, bool); 14] = [
        ("on", cmd.on.is_some()),
        ("level", cmd.level.is_some()),
        ("r", cmd.r.is_some()),
        ("g", cmd.g.is_some()),
        ("b", cmd.b.is_some()),
        ("hue", cmd.hue.is_some()),
        ("saturation", cmd.saturation.is_some()),
        ("h", cmd.h.is_some()),
        ("s", cmd.s.is_some()),
        ("v", cmd.v.is_some()),
        ("kelvin", cmd.kelvin.is_some()),
        ("effect", cmd.effect.is_some()),
        ("palette", cmd.palette.is_some()),
        ("preset", cmd.preset.is_some()),
    ];
    for (name, is_present) in present {
        if is_present && !allowed.contains(&name) {
            return Err(unsupported(format!("{what} does not accept '{name}'")));
        }
    }
    Ok(())
}

/// Reads the RGB triple a colour command asks for.
///
/// Either all three channels, the shared `hue` and `saturation` (at full value: brightness is
/// its own thing), or all three HSV components must be present, never a mixture: a command
/// carrying more than one would silently lose one of them.
fn colour_from_command(cmd: &WledCommand) -> Result<[u8; 3], AlgebraError> {
    let rgb = (cmd.r, cmd.g, cmd.b);
    let shared = (cmd.hue, cmd.saturation);
    let hsv = match shared {
        (None, None) => (cmd.h, cmd.s, cmd.v),
        (Some(hue), Some(saturation)) if (cmd.h, cmd.s, cmd.v) == (None, None, None) => {
            (Some(hue), Some(saturation), Some(1.0))
        }
        _ => {
            return Err(unsupported(
                "a colour command carries 'hue' and 'saturation' together, and nothing else",
            ))
        }
    };

    match (rgb, hsv) {
        ((Some(r), Some(g), Some(b)), (None, None, None)) => Ok([r, g, b]),
        ((None, None, None), (Some(h), Some(s), Some(v))) => {
            if !h.is_finite() || !(0.0..=360.0).contains(&h) {
                return Err(unsupported(format!(
                    "hue must be a finite number within 0.0..=360.0, got {h}"
                )));
            }
            if !s.is_finite() || !(0.0..=1.0).contains(&s) {
                return Err(unsupported(format!(
                    "saturation must be a finite number within 0.0..=1.0, got {s}"
                )));
            }
            if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                return Err(unsupported(format!(
                    "value must be a finite number within 0.0..=1.0, got {v}"
                )));
            }
            Ok(hsv_to_rgb(h, s, v))
        }
        ((None, None, None), (None, None, None)) => Err(unsupported(
            "a colour command requires 'r', 'g' and 'b', or 'h', 's' and 'v'",
        )),
        _ => Err(unsupported(
            "a colour command carries either 'r'/'g'/'b' or 'h'/'s'/'v', never a mixture",
        )),
    }
}

/// Maps a normalized `0.0..=1.0` level onto a `0..=255` brightness byte.
fn bri_from_level(level: f64) -> Result<u8, AlgebraError> {
    if !level.is_finite() || !(0.0..=1.0).contains(&level) {
        return Err(unsupported(format!(
            "level must be a finite number within 0.0..=1.0, got {level}"
        )));
    }
    let scaled = (level * 255.0).round().clamp(0.0, 255.0);
    // `scaled` is finite and inside 0.0..=255.0, so this conversion is exact.
    Ok(scaled as u8)
}

/// Maps a `0..=255` brightness byte onto a normalized level.
fn level_from_bri(bri: u8) -> f64 {
    f64::from(bri) / 255.0
}

/// Checks an effect index against the adapter bound and, when known, the device's own count.
fn checked_effect(state: &WledState, effect: u32) -> Result<u32, AlgebraError> {
    if effect > MAX_EFFECT_INDEX {
        return Err(unsupported(format!(
            "effect index {effect} exceeds the supported maximum {MAX_EFFECT_INDEX}"
        )));
    }
    if let Some(count) = state.effect_count {
        if effect >= count {
            return Err(unsupported(format!(
                "effect index {effect} is outside the {count} effects this device reports"
            )));
        }
    }
    Ok(effect)
}

/// Checks a palette index against the adapter bound and, when known, the device's own count.
fn checked_palette(state: &WledState, palette: u32) -> Result<u32, AlgebraError> {
    if palette > MAX_PALETTE_INDEX {
        return Err(unsupported(format!(
            "palette index {palette} exceeds the supported maximum {MAX_PALETTE_INDEX}"
        )));
    }
    if let Some(count) = state.palette_count {
        if palette >= count {
            return Err(unsupported(format!(
                "palette index {palette} is outside the {count} palettes this device reports"
            )));
        }
    }
    Ok(palette)
}

/// Checks a preset index against the adapter bound.
fn checked_preset(preset: i64) -> Result<i64, AlgebraError> {
    if !(-1..=MAX_PRESET_INDEX).contains(&preset) {
        return Err(unsupported(format!(
            "preset index must be within -1..={MAX_PRESET_INDEX}, got {preset}"
        )));
    }
    Ok(preset)
}

/// Converts an RGB triple into hue (`0.0..=360.0`), saturation and value (`0.0..=1.0`).
///
/// Every component is rounded to two decimals so the payload of one colour is stable across
/// replays.
fn rgb_to_hsv(rgb: [u8; 3]) -> (f64, f64, f64) {
    let r = f64::from(rgb[0]) / 255.0;
    let g = f64::from(rgb[1]) / 255.0;
    let b = f64::from(rgb[2]) / 255.0;

    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;

    let hue = if delta == 0.0 {
        0.0
    } else if max == r {
        60.0 * (((g - b) / delta) % 6.0)
    } else if max == g {
        60.0 * (((b - r) / delta) + 2.0)
    } else {
        60.0 * (((r - g) / delta) + 4.0)
    };
    let hue = if hue < 0.0 { hue + 360.0 } else { hue };
    let saturation = if max == 0.0 { 0.0 } else { delta / max };

    (round2(hue), round2(saturation), round2(max))
}

/// Converts hue, saturation and value into an RGB triple.
fn hsv_to_rgb(h: f64, s: f64, v: f64) -> [u8; 3] {
    let chroma = v * s;
    let sector = (h % 360.0) / 60.0;
    let second = chroma * (1.0 - ((sector % 2.0) - 1.0).abs());
    let (r1, g1, b1) = match sector as u32 {
        0 => (chroma, second, 0.0),
        1 => (second, chroma, 0.0),
        2 => (0.0, chroma, second),
        3 => (0.0, second, chroma),
        4 => (second, 0.0, chroma),
        _ => (chroma, 0.0, second),
    };
    let offset = v - chroma;
    [
        channel_from_unit(r1 + offset),
        channel_from_unit(g1 + offset),
        channel_from_unit(b1 + offset),
    ]
}

/// Maps a `0.0..=1.0` channel onto a byte.
fn channel_from_unit(value: f64) -> u8 {
    let scaled = (value * 255.0).round().clamp(0.0, 255.0);
    // `scaled` is finite and inside 0.0..=255.0, so this conversion is exact.
    scaled as u8
}

/// Rounds a fraction to two decimals.
fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Parses canonical decimal text as a bounded segment index.
fn parse_canonical_index(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let index = text.parse::<u32>().ok()?;
    if index > MAX_SEGMENT_INDEX {
        return None;
    }
    Some(index)
}

/// Validates a spec the codec produced, so an unchecked spec is never returned.
fn checked(spec: HttpSpec) -> Result<HttpSpec, AlgebraError> {
    match spec.validate() {
        Ok(()) => Ok(spec),
        Err(AlgebraError::InvalidHttpSpec { reason }) => {
            Err(AlgebraError::InvalidHttpSpec { reason })
        }
        Err(other) => Err(AlgebraError::InvalidHttpSpec {
            reason: other.to_string(),
        }),
    }
}

fn invalid_key(key: String, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key,
        reason: reason.to_string(),
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key is valid")
    }

    fn tag(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("test tag is valid")
    }

    fn decode(codec: &WledCodec, state: &WledState, body: &[u8]) -> (WledState, Vec<ThingDelta>) {
        codec
            .decode_state(state, 200, body)
            .expect("the fixture decodes")
    }

    /// Every upsert as `(key, schema tags, state)`, in emission order.
    fn upserts(deltas: &[ThingDelta]) -> Vec<(String, Vec<String>, Value)> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert {
                    key,
                    schemas,
                    state,
                } => Some((
                    key.as_str().to_string(),
                    schemas.iter().map(|tag| tag.as_str().to_string()).collect(),
                    state.clone(),
                )),
                _ => None,
            })
            .collect()
    }

    /// Every upsert as `(key, state)`, in emission order.
    fn upsert_states(deltas: &[ThingDelta]) -> Vec<(String, Value)> {
        upserts(deltas)
            .into_iter()
            .map(|(key, _, state)| (key, state))
            .collect()
    }

    /// Every removed key, in emission order.
    fn removes(deltas: &[ThingDelta]) -> Vec<String> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Remove { key } => Some(key.as_str().to_string()),
                _ => None,
            })
            .collect()
    }

    /// Every key a batch touches, in emission order.
    fn keys(deltas: &[ThingDelta]) -> Vec<String> {
        deltas
            .iter()
            .map(|delta| delta.key().as_str().to_string())
            .collect()
    }

    fn assert_close(actual: &Value, expected: f64, context: &str) {
        let seen = actual
            .as_f64()
            .unwrap_or_else(|| panic!("{context}: expected a number, got {actual}"));
        assert!(
            (seen - expected).abs() < 1e-9,
            "{context}: expected {expected}, got {seen}"
        );
    }

    fn master(aspect: WledAspect) -> WledKey {
        WledKey {
            target: WledTarget::Master,
            aspect,
        }
    }

    fn segment(id: u32, aspect: WledAspect) -> WledKey {
        WledKey {
            target: WledTarget::Segment(id),
            aspect,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Specs
    // -----------------------------------------------------------------------------------------

    #[test]
    fn every_spec_is_the_documented_path_and_validates() {
        let codec = WledCodec::new();
        for (spec, path) in [
            (codec.poll_spec(), STATE_PATH),
            (codec.info_spec(), INFO_PATH),
            (codec.effects_spec(), EFFECTS_PATH),
            (codec.palettes_spec(), PALETTES_PATH),
        ] {
            assert_eq!(spec.relative_path, path);
            assert_eq!(spec.method.as_str(), "GET");
            assert!(spec.query.is_empty());
            assert!(spec.headers.is_empty());
            assert!(spec.body.is_none());
            spec.validate().expect("the host will accept this spec");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Projection
    // -----------------------------------------------------------------------------------------

    #[test]
    fn master_and_every_segment_are_projected() {
        let codec = WledCodec::new();
        let (state, deltas) = decode(&codec, &WledState::default(), STATE_FIXTURE);

        assert_eq!(
            upsert_states(&deltas),
            vec![
                ("strip".to_string(), json!({ "on": true })),
                (
                    "strip/brightness".to_string(),
                    json!({ "level": 128.0 / 255.0 })
                ),
                ("strip/preset".to_string(), json!({ "preset": 3 })),
                (
                    "strip/color".to_string(),
                    json!({ "hue": 37.65, "saturation": 1.0, "r": 255, "g": 160, "b": 0 })
                ),
                ("strip/color_temp".to_string(), json!({ "kelvin": 4241 })),
                (
                    "strip/effect".to_string(),
                    json!({ "effect": 0, "palette": 0 })
                ),
                ("seg/0".to_string(), json!({ "on": true })),
                ("seg/0/brightness".to_string(), json!({ "level": 1.0 })),
                (
                    "seg/0/color".to_string(),
                    json!({ "hue": 37.65, "saturation": 1.0, "r": 255, "g": 160, "b": 0 })
                ),
                ("seg/0/color_temp".to_string(), json!({ "kelvin": 4241 })),
                (
                    "seg/0/effect".to_string(),
                    json!({ "effect": 0, "palette": 0 })
                ),
                ("seg/1".to_string(), json!({ "on": false })),
                (
                    "seg/1/brightness".to_string(),
                    json!({ "level": 64.0 / 255.0 })
                ),
                (
                    "seg/1/color".to_string(),
                    json!({ "hue": 240.0, "saturation": 1.0, "r": 0, "g": 0, "b": 255 })
                ),
                ("seg/1/color_temp".to_string(), json!({ "kelvin": 2000 })),
                (
                    "seg/1/effect".to_string(),
                    json!({ "effect": 12, "palette": 5 })
                ),
            ]
        );

        assert_eq!(state.segments, vec![0, 1]);
        assert_eq!(state.main_segment, Some(0));
        assert!(state.synced);
    }

    #[test]
    fn every_upsert_carries_exactly_the_schema_of_its_aspect() {
        let codec = WledCodec::new();
        let (_, deltas) = decode(&codec, &WledState::default(), STATE_FIXTURE);
        for (key, tags, _) in upserts(&deltas) {
            let expected = match key.as_str() {
                "strip" | "seg/0" | "seg/1" => SWITCH_SCHEMA_TAG,
                "strip/brightness" | "seg/0/brightness" | "seg/1/brightness" => {
                    BRIGHTNESS_SCHEMA_TAG
                }
                "strip/color" | "seg/0/color" | "seg/1/color" => COLOR_SCHEMA_TAG,
                "strip/color_temp" | "seg/0/color_temp" | "seg/1/color_temp" => {
                    COLOR_TEMP_SCHEMA_TAG
                }
                _ => EFFECT_SCHEMA_TAG,
            };
            assert_eq!(tags, vec![expected.to_string()], "{key}");
        }
    }

    #[test]
    fn projection_is_deterministic_and_leaves_the_input_state_untouched() {
        let codec = WledCodec::new();
        let before = WledState::default();
        let (next, deltas) = decode(&codec, &before, STATE_FIXTURE);
        assert_eq!(
            before,
            WledState::default(),
            "decode never mutates its input"
        );

        let replayed = decode(&codec, &before, STATE_FIXTURE);
        assert_eq!(replayed, (next.clone(), deltas.clone()));

        // And from the state the first document produced, the same document is a no-op in
        // terms of what it removes.
        let (again, second) = decode(&codec, &next, STATE_FIXTURE);
        assert_eq!(again, next);
        assert_eq!(second, deltas);
    }

    #[test]
    fn brightness_maps_0_and_255_onto_0_and_1() {
        let codec = WledCodec::new();
        for (bri, expected) in [(0, 0.0), (255, 1.0), (128, 128.0 / 255.0)] {
            let body = format!(r#"{{"on":true,"bri":{bri},"seg":[]}}"#);
            let (_, deltas) = decode(&codec, &WledState::default(), body.as_bytes());
            let level = upsert_states(&deltas)
                .into_iter()
                .find(|(key, _)| key == "strip/brightness")
                .map(|(_, state)| state);
            let level = level.expect("the master brightness is projected");
            assert_close(&level["level"], expected, "master brightness");
        }
    }

    #[test]
    fn colour_is_projected_as_hue_saturation_and_rgb() {
        let codec = WledCodec::new();
        let body = br#"{"on":true,"mainseg":0,"seg":[{"id":0,"col":[[12,34,56]]}]}"#;
        let (_, deltas) = decode(&codec, &WledState::default(), body);
        let colour = upsert_states(&deltas)
            .into_iter()
            .find(|(key, _)| key == "seg/0/color")
            .map(|(_, state)| state)
            .expect("the segment colour is projected");
        assert_eq!(colour["r"], json!(12));
        assert_eq!(colour["g"], json!(34));
        assert_eq!(colour["b"], json!(56));
        assert_close(&colour["hue"], 210.0, "hue");
        assert_close(&colour["saturation"], 0.79, "saturation");
        assert!(colour.get("v").is_none(), "brightness is its own reading");
    }

    #[test]
    fn a_colour_command_takes_the_shared_hue_and_saturation() {
        let codec = WledCodec::new();
        let state = WledState::default();
        let command = WledCommand {
            hue: Some(240.0),
            saturation: Some(1.0),
            ..WledCommand::default()
        };
        let patch = codec
            .segment_patch(&state, WledAspect::Color, &command)
            .expect("a hue and saturation are a colour");
        assert_eq!(patch["col"], json!([[0, 0, 255]]));

        let mixed = WledCommand {
            hue: Some(240.0),
            saturation: Some(1.0),
            r: Some(1),
            g: Some(2),
            b: Some(3),
            ..WledCommand::default()
        };
        assert!(codec.segment_patch(&state, WledAspect::Color, &mixed).is_err());
        let half = WledCommand {
            hue: Some(240.0),
            ..WledCommand::default()
        };
        assert!(codec.segment_patch(&state, WledAspect::Color, &half).is_err());
    }

    #[test]
    fn a_colour_that_is_not_three_integer_channels_is_ignored() {
        let codec = WledCodec::new();
        for col in [
            r#"[[255,160]]"#,
            r#"[[255,160,0,0]]"#,
            r#"[[256,0,0]]"#,
            r#"[[-1,0,0]]"#,
            r#"[[1.5,0,0]]"#,
            r#"[255,160,0]"#,
            r#"[]"#,
            r#""red""#,
            r#"null"#,
        ] {
            let body = format!(r#"{{"on":true,"seg":[{{"id":0,"col":{col}}}]}}"#);
            let (_, deltas) = decode(&codec, &WledState::default(), body.as_bytes());
            assert!(
                removes(&deltas).contains(&"seg/0/color".to_string()),
                "col {col} must produce no colour upsert"
            );
        }
    }

    #[test]
    fn colour_temperature_follows_the_configured_bounds() {
        let codec = WledCodec::with_cct_range(2_700, 6_500).expect("ascending bounds");
        assert_eq!(codec.cct_min_kelvin(), 2_700);
        assert_eq!(codec.cct_max_kelvin(), 6_500);

        for (cct, expected) in [(0, 2_700), (255, 6_500)] {
            let body = format!(r#"{{"on":true,"mainseg":0,"seg":[{{"id":0,"cct":{cct}}}]}}"#);
            let (_, deltas) = decode(&codec, &WledState::default(), body.as_bytes());
            let kelvin = upsert_states(&deltas)
                .into_iter()
                .find(|(key, _)| key == "strip/color_temp")
                .map(|(_, state)| state["kelvin"].clone())
                .expect("the master colour temperature is projected");
            assert_eq!(kelvin, json!(expected));
        }
    }

    #[test]
    fn inverted_or_out_of_range_colour_temperature_bounds_are_refused() {
        assert!(WledCodec::with_cct_range(6_500, 2_000).is_err());
        assert!(WledCodec::with_cct_range(2_000, 2_000).is_err());
        assert!(WledCodec::with_cct_range(500, 6_500).is_err());
        assert!(WledCodec::with_cct_range(2_000, 40_000).is_err());
        assert!(WledCodec::with_cct_range(1_000, 20_000).is_ok());
    }

    #[test]
    fn the_main_segment_drives_the_master_colour_readings() {
        let codec = WledCodec::new();
        let body = br#"{
            "on": true, "mainseg": 1,
            "seg": [
                {"id": 0, "on": true, "col": [[1, 2, 3]], "cct": 0, "fx": 1, "pal": 1},
                {"id": 1, "on": true, "col": [[4, 5, 6]], "cct": 255, "fx": 2, "pal": 2}
            ]
        }"#;
        let (state, deltas) = decode(&codec, &WledState::default(), body);
        assert_eq!(state.main_segment, Some(1));

        let projected = upsert_states(&deltas);
        let master_colour = projected
            .iter()
            .find(|(key, _)| key == "strip/color")
            .map(|(_, state)| state.clone())
            .expect("the master colour is projected");
        assert_eq!(master_colour["r"], json!(4));
        let master_effect = projected
            .iter()
            .find(|(key, _)| key == "strip/effect")
            .map(|(_, state)| state.clone())
            .expect("the master effect is projected");
        assert_eq!(master_effect, json!({ "effect": 2, "palette": 2 }));
    }

    #[test]
    fn a_main_segment_the_document_does_not_report_yields_no_master_readings() {
        let codec = WledCodec::new();
        let body = br#"{"on":true,"mainseg":7,"seg":[{"id":0,"on":true,"col":[[1,2,3]]}]}"#;
        let (state, deltas) = decode(&codec, &WledState::default(), body);
        assert_eq!(state.main_segment, None);
        for reading in ["strip/color", "strip/color_temp", "strip/effect"] {
            assert!(
                removes(&deltas).contains(&reading.to_string()),
                "{reading} must be removed rather than guessed"
            );
        }
    }

    #[test]
    fn a_stale_reading_of_a_present_target_is_removed() {
        let codec = WledCodec::new();
        let first = br#"{
            "on": true, "bri": 10, "ps": 1, "mainseg": 0,
            "seg": [{"id": 0, "on": true, "bri": 10, "col": [[1,2,3]], "cct": 10, "fx": 1, "pal": 1}]
        }"#;
        let (state, _) = decode(&codec, &WledState::default(), first);

        // The device stops reporting the colour, the colour temperature and the master
        // brightness, and drops the preset.
        let second = br#"{"on": false, "mainseg": 0, "seg": [{"id": 0, "on": false, "bri": 20, "fx": 1, "pal": 1}]}"#;
        let (_, deltas) = decode(&codec, &state, second);

        let mut removed = removes(&deltas);
        removed.sort();
        assert_eq!(
            removed,
            vec![
                "seg/0/color".to_string(),
                "seg/0/color_temp".to_string(),
                "strip/brightness".to_string(),
                "strip/color".to_string(),
                "strip/color_temp".to_string(),
                "strip/preset".to_string(),
            ]
        );
        assert!(
            !removed.contains(&"strip".to_string()) && !removed.contains(&"seg/0".to_string()),
            "a still-present target's state key is never removed"
        );
    }

    #[test]
    fn a_vanished_segment_is_removed_with_every_reading() {
        let codec = WledCodec::new();
        let (state, _) = decode(&codec, &WledState::default(), STATE_FIXTURE);
        assert_eq!(state.segments, vec![0, 1]);

        let second = br#"{"on": true, "bri": 128, "ps": 3, "mainseg": 0, "seg": [
            {"id": 0, "on": true, "bri": 255, "cct": 127, "col": [[255,160,0]], "fx": 0, "pal": 0}
        ]}"#;
        let (next, deltas) = decode(&codec, &state, second);

        assert_eq!(next.segments, vec![0]);
        let mut removed = removes(&deltas);
        removed.sort();
        assert_eq!(
            removed,
            vec![
                "seg/1".to_string(),
                "seg/1/brightness".to_string(),
                "seg/1/color".to_string(),
                "seg/1/color_temp".to_string(),
                "seg/1/effect".to_string(),
            ]
        );
    }

    #[test]
    fn a_partial_document_removes_nothing() {
        let codec = WledCodec::new();
        let (state, _) = decode(&codec, &WledState::default(), STATE_FIXTURE);

        // A push carrying only master fields: no `seg` array at all.
        let partial = br#"{"on": false, "bri": 7}"#;
        let (next, deltas) = decode(&codec, &state, partial);

        assert!(
            removes(&deltas).is_empty(),
            "a partial document removes nothing"
        );
        assert_eq!(next.segments, vec![0, 1], "the segment list survives");
        assert_eq!(next.main_segment, Some(0));
        assert_eq!(
            upsert_states(&deltas),
            vec![
                ("strip".to_string(), json!({ "on": false })),
                (
                    "strip/brightness".to_string(),
                    json!({ "level": 7.0 / 255.0 })
                ),
            ]
        );
    }

    #[test]
    fn a_document_that_is_not_a_state_document_is_refused() {
        let codec = WledCodec::new();
        let state = WledState {
            segments: vec![0, 1],
            main_segment: Some(0),
            synced: true,
            effect_count: None,
            palette_count: None,
        };

        for body in [
            &b"{}"[..],
            &b"[]"[..],
            &b"null"[..],
            &b"\"state\""[..],
            &b"{\"error\":\"nope\"}"[..],
            &b"{\"seg\":[]}"[..],
            &b"not json"[..],
        ] {
            assert!(
                matches!(
                    codec.decode_state(&state, 200, body),
                    Err(AlgebraError::Decode { .. })
                ),
                "{:?} must not be read as a state document",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn an_empty_segment_list_with_a_master_field_is_authoritative() {
        let codec = WledCodec::new();
        let (state, _) = decode(&codec, &WledState::default(), STATE_FIXTURE);
        let (next, deltas) = decode(&codec, &state, br#"{"on":true,"bri":1,"seg":[]}"#);
        assert!(next.segments.is_empty());
        assert!(removes(&deltas).contains(&"seg/0".to_string()));
    }

    #[test]
    fn a_non_2xx_status_is_reported_and_never_projected() {
        let codec = WledCodec::new();
        for status in [199u16, 300, 401, 404, 500] {
            let err = codec
                .decode_state(&WledState::default(), status, STATE_FIXTURE)
                .unwrap_err();
            assert!(
                matches!(err, AlgebraError::UnexpectedStatus { status: seen, .. } if seen == status),
                "status {status} must be reported"
            );
        }
    }

    #[test]
    fn an_oversized_state_document_is_refused_before_parsing() {
        let codec = WledCodec::new();
        let mut body = br#"{"on":true,"bri":1,"pad":""#.to_vec();
        body.extend((0..MAX_STATE_BYTES).map(|_| b'x'));
        body.extend_from_slice(br#""}"#);
        let err = codec
            .decode_state(&WledState::default(), 200, &body)
            .unwrap_err();
        assert!(matches!(err, AlgebraError::Decode { .. }));
    }

    #[test]
    fn hostile_segment_entries_never_become_keys() {
        let codec = WledCodec::new();
        let body = br#"{
            "on": true,
            "seg": [
                {"id": 0, "on": true},
                {"id": 64, "on": true},
                {"id": -1, "on": true},
                {"id": "1", "on": true},
                {"id": 1.5, "on": true},
                {"id": null, "on": true},
                {"on": true},
                "not-an-object",
                null,
                42,
                {"id": 0, "on": false}
            ]
        }"#;
        let (state, deltas) = decode(&codec, &WledState::default(), body);

        assert_eq!(
            state.segments,
            vec![0],
            "only a usable id becomes a segment"
        );
        let produced = keys(&deltas);
        for hostile in ["seg/64", "seg/-1", "seg/1", "seg/1.5", "seg/null"] {
            assert!(
                !produced.iter().any(|key| key == hostile),
                "{hostile} must never become a key"
            );
        }
        // The first occurrence of a duplicate id wins.
        let on = upsert_states(&deltas)
            .into_iter()
            .find(|(key, _)| key == "seg/0")
            .map(|(_, state)| state["on"].clone());
        assert_eq!(on, Some(json!(true)));
    }

    #[test]
    fn an_out_of_range_effect_or_palette_is_ignored() {
        let codec = WledCodec::new();
        let body = format!(
            r#"{{"on":true,"seg":[{{"id":0,"fx":{},"pal":{}}}]}}"#,
            MAX_EFFECT_INDEX + 1,
            MAX_PALETTE_INDEX + 1
        );
        let (_, deltas) = decode(&codec, &WledState::default(), body.as_bytes());
        assert!(removes(&deltas).contains(&"seg/0/effect".to_string()));
    }

    #[test]
    fn an_out_of_range_preset_is_ignored() {
        let codec = WledCodec::new();
        for preset in [MAX_PRESET_INDEX + 1, -2, 1_000] {
            let body = format!(r#"{{"on":true,"ps":{preset},"seg":[]}}"#);
            let (_, deltas) = decode(&codec, &WledState::default(), body.as_bytes());
            assert!(
                removes(&deltas).contains(&"strip/preset".to_string()),
                "preset {preset} must not be projected"
            );
        }
    }

    // -----------------------------------------------------------------------------------------
    // Frames
    // -----------------------------------------------------------------------------------------

    #[test]
    fn a_frame_projects_exactly_like_a_poll() {
        let codec = WledCodec::new();
        let frame = std::str::from_utf8(STATE_FIXTURE).expect("the fixture is UTF-8");
        let from_frame = codec
            .decode_frame(&WledState::default(), frame)
            .expect("the frame decodes");
        let from_poll = decode(&codec, &WledState::default(), STATE_FIXTURE);
        assert_eq!(from_frame, from_poll);
    }

    #[test]
    fn an_oversized_or_malformed_frame_is_refused() {
        let codec = WledCodec::new();
        let oversized = "x".repeat(MAX_FRAME_BYTES + 1);
        assert!(matches!(
            codec.decode_frame(&WledState::default(), &oversized),
            Err(AlgebraError::Decode { .. })
        ));
        for frame in ["", "not json", "[]", "{}", "{\"error\":1}"] {
            assert!(
                matches!(
                    codec.decode_frame(&WledState::default(), frame),
                    Err(AlgebraError::Decode { .. })
                ),
                "frame {frame:?} must be refused"
            );
        }
    }

    // -----------------------------------------------------------------------------------------
    // Info and lists
    // -----------------------------------------------------------------------------------------

    #[test]
    fn info_contributes_capability_bounds_and_no_thing() {
        let codec = WledCodec::new();
        let body = br#"{
            "ver": "0.14.0", "name": "WLED", "mac": "aabbccddeeff", "ip": "192.0.2.10",
            "leds": {"count": 60, "maxseg": 32}, "fxcount": 118, "palcount": 71
        }"#;
        let next = codec
            .decode_info(&WledState::default(), 200, body)
            .expect("the info document decodes");
        assert_eq!(next.effect_count, Some(118));
        assert_eq!(next.palette_count, Some(71));
        assert!(!next.synced, "an info document is not a state document");
    }

    #[test]
    fn info_refuses_a_non_2xx_status_a_non_object_and_an_oversized_body() {
        let codec = WledCodec::new();
        assert!(matches!(
            codec.decode_info(&WledState::default(), 500, b"{}"),
            Err(AlgebraError::UnexpectedStatus { status: 500, .. })
        ));
        assert!(matches!(
            codec.decode_info(&WledState::default(), 200, b"[]"),
            Err(AlgebraError::Decode { .. })
        ));
        let oversized = vec![b'x'; MAX_STATE_BYTES + 1];
        assert!(matches!(
            codec.decode_info(&WledState::default(), 200, &oversized),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn effect_and_palette_lists_contribute_only_their_length() {
        let codec = WledCodec::new();
        let effects = br#"["Solid", "Blink", "Rainbow"]"#;
        let palettes = br#"["Default", "Random Cycle"]"#;
        let state = codec
            .decode_effects(&WledState::default(), 200, effects)
            .expect("the effect list decodes");
        assert_eq!(state.effect_count, Some(3));
        let state = codec
            .decode_palettes(&state, 200, palettes)
            .expect("the palette list decodes");
        assert_eq!(state.palette_count, Some(2));
        // No name is retained anywhere in the state.
        assert!(!format!("{state:?}").contains("Rainbow"));
    }

    #[test]
    fn a_list_that_is_not_a_bounded_array_is_refused() {
        let codec = WledCodec::new();
        assert!(matches!(
            codec.decode_effects(&WledState::default(), 404, b"[]"),
            Err(AlgebraError::UnexpectedStatus { status: 404, .. })
        ));
        assert!(matches!(
            codec.decode_effects(&WledState::default(), 200, b"{}"),
            Err(AlgebraError::Decode { .. })
        ));
        let oversized = vec![b'x'; MAX_LIST_BYTES + 1];
        assert!(matches!(
            codec.decode_palettes(&WledState::default(), 200, &oversized),
            Err(AlgebraError::Decode { .. })
        ));
    }

    // -----------------------------------------------------------------------------------------
    // Keys
    // -----------------------------------------------------------------------------------------

    #[test]
    fn keys_round_trip_for_every_target_and_aspect() {
        for target in [
            WledTarget::Master,
            WledTarget::Segment(0),
            WledTarget::Segment(63),
        ] {
            for aspect in WledAspect::for_target(target) {
                let built = build_key(WledKey {
                    target,
                    aspect: *aspect,
                })
                .expect("the key builds");
                let parsed = parse_key(&built).expect("the key parses");
                assert_eq!(
                    parsed,
                    WledKey {
                        target,
                        aspect: *aspect
                    }
                );
            }
        }
    }

    #[test]
    fn a_segment_preset_key_is_neither_built_nor_parsed() {
        let err = build_key(segment(0, WledAspect::Preset)).unwrap_err();
        assert!(matches!(err, AlgebraError::InvalidKey { .. }));
        assert!(matches!(
            parse_key(&key("seg/0/preset")),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn the_documented_keys_are_the_ones_built() {
        assert_eq!(
            build_key(master(WledAspect::Switch)).unwrap().as_str(),
            "strip"
        );
        assert_eq!(
            build_key(master(WledAspect::Brightness)).unwrap().as_str(),
            "strip/brightness"
        );
        assert_eq!(
            build_key(master(WledAspect::ColorTemp)).unwrap().as_str(),
            "strip/color_temp"
        );
        assert_eq!(
            build_key(segment(7, WledAspect::Effect)).unwrap().as_str(),
            "seg/7/effect"
        );
    }

    #[test]
    fn a_key_outside_this_codec_is_unknown() {
        for raw in [
            "strips",
            "strip/colour",
            "strip/brightness/extra",
            "seg",
            "seg/00",
            "seg/01",
            "seg/64",
            "seg/-1",
            "seg/1/colour",
            "seg/1/preset",
            "seg/1/brightness/extra",
            "other/0",
        ] {
            let parsed = parse_key(&key(raw));
            assert!(
                matches!(parsed, Err(AlgebraError::UnknownThing { .. })),
                "{raw} must be unknown, got {parsed:?}"
            );
        }
    }

    #[test]
    fn a_key_with_a_space_or_a_query_never_even_becomes_a_thing_key() {
        for raw in ["seg/1 ", "seg/1?x=1", "seg/1#frag", "../seg/1", "/seg/1"] {
            assert!(
                ThingKey::new(raw).is_err(),
                "{raw:?} must be rejected by the key grammar itself"
            );
        }
    }

    #[test]
    fn a_key_above_the_segment_bound_cannot_be_built() {
        let err = build_key(segment(MAX_SEGMENT_INDEX + 1, WledAspect::Switch)).unwrap_err();
        assert!(matches!(err, AlgebraError::InvalidKey { .. }));
    }

    #[test]
    fn the_command_schema_of_a_key_is_the_schema_of_its_aspect() {
        assert_eq!(
            command_schema_tag(&master(WledAspect::Switch)),
            SWITCH_SCHEMA_TAG
        );
        assert_eq!(
            command_schema_tag(&segment(1, WledAspect::Effect)),
            EFFECT_SCHEMA_TAG
        );
        assert_eq!(
            command_schema_tag(&master(WledAspect::Preset)),
            EFFECT_SCHEMA_TAG
        );
    }

    // -----------------------------------------------------------------------------------------
    // Command encoding
    // -----------------------------------------------------------------------------------------

    fn synced_state() -> WledState {
        WledState {
            segments: vec![0, 1],
            main_segment: Some(0),
            synced: true,
            effect_count: Some(118),
            palette_count: Some(71),
        }
    }

    fn encode(
        codec: &WledCodec,
        state: &WledState,
        raw_key: &str,
        raw_tag: &str,
        cmd: WledCommand,
    ) -> Result<HttpSpec, AlgebraError> {
        codec.encode_command(state, &key(raw_key), &tag(raw_tag), cmd)
    }

    fn body_of(spec: &HttpSpec) -> Value {
        serde_json::from_slice(spec.body.as_deref().expect("a command carries a body"))
            .expect("the body is JSON")
    }

    #[test]
    fn a_master_switch_command_is_a_partial_state_post() {
        let codec = WledCodec::new();
        let spec = encode(
            &codec,
            &synced_state(),
            "strip",
            SWITCH_SCHEMA_TAG,
            WledCommand {
                on: Some(false),
                ..WledCommand::default()
            },
        )
        .expect("the command encodes");

        assert_eq!(spec.method.as_str(), "POST");
        assert_eq!(spec.relative_path, STATE_PATH);
        assert_eq!(body_of(&spec), json!({ "on": false }));
        assert!(spec.query.is_empty());
        spec.validate().expect("the host will accept this spec");
    }

    #[test]
    fn a_master_brightness_command_becomes_a_bri_byte() {
        let codec = WledCodec::new();
        for (level, expected) in [(0.0, 0), (1.0, 255), (0.5, 128), (0.25, 64)] {
            let spec = encode(
                &codec,
                &synced_state(),
                "strip/brightness",
                BRIGHTNESS_SCHEMA_TAG,
                WledCommand {
                    level: Some(level),
                    ..WledCommand::default()
                },
            )
            .expect("the command encodes");
            assert_eq!(body_of(&spec), json!({ "bri": expected }));
        }
    }

    #[test]
    fn a_master_colour_command_targets_the_main_segment() {
        let codec = WledCodec::new();
        let spec = encode(
            &codec,
            &synced_state(),
            "strip/color",
            COLOR_SCHEMA_TAG,
            WledCommand {
                r: Some(1),
                g: Some(2),
                b: Some(3),
                ..WledCommand::default()
            },
        )
        .expect("the command encodes");
        assert_eq!(
            body_of(&spec),
            json!({ "seg": [{ "id": 0, "col": [[1, 2, 3]] }] })
        );
    }

    #[test]
    fn a_master_colour_command_needs_a_reported_main_segment() {
        let codec = WledCodec::new();
        let state = WledState {
            main_segment: None,
            ..synced_state()
        };
        let err = encode(
            &codec,
            &state,
            "strip/color",
            COLOR_SCHEMA_TAG,
            WledCommand {
                r: Some(1),
                g: Some(2),
                b: Some(3),
                ..WledCommand::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));
    }

    #[test]
    fn an_hsv_colour_command_becomes_rgb() {
        let codec = WledCodec::new();
        let spec = encode(
            &codec,
            &synced_state(),
            "seg/1/color",
            COLOR_SCHEMA_TAG,
            WledCommand {
                h: Some(0.0),
                s: Some(1.0),
                v: Some(1.0),
                ..WledCommand::default()
            },
        )
        .expect("the command encodes");
        assert_eq!(
            body_of(&spec),
            json!({ "seg": [{ "id": 1, "col": [[255, 0, 0]] }] })
        );
    }

    #[test]
    fn a_mixed_or_partial_colour_command_is_refused() {
        let codec = WledCodec::new();
        let cases = [
            WledCommand::default(),
            WledCommand {
                r: Some(1),
                g: Some(2),
                ..WledCommand::default()
            },
            WledCommand {
                r: Some(1),
                g: Some(2),
                b: Some(3),
                h: Some(0.0),
                ..WledCommand::default()
            },
            WledCommand {
                h: Some(400.0),
                s: Some(1.0),
                v: Some(1.0),
                ..WledCommand::default()
            },
            WledCommand {
                h: Some(0.0),
                s: Some(2.0),
                v: Some(1.0),
                ..WledCommand::default()
            },
        ];
        for cmd in cases {
            let err = encode(
                &codec,
                &synced_state(),
                "strip/color",
                COLOR_SCHEMA_TAG,
                cmd.clone(),
            )
            .unwrap_err();
            assert!(
                matches!(err, AlgebraError::UnsupportedCommand { .. }),
                "{cmd:?} must be refused"
            );
        }
    }

    #[test]
    fn a_colour_temperature_command_becomes_a_cct_byte() {
        let codec = WledCodec::with_cct_range(2_000, 6_500).expect("ascending bounds");
        for (kelvin, expected) in [(2_000, 0), (6_500, 255)] {
            let spec = encode(
                &codec,
                &synced_state(),
                "seg/0/color_temp",
                COLOR_TEMP_SCHEMA_TAG,
                WledCommand {
                    kelvin: Some(kelvin),
                    ..WledCommand::default()
                },
            )
            .expect("the command encodes");
            assert_eq!(
                body_of(&spec),
                json!({ "seg": [{ "id": 0, "cct": expected }] })
            );
        }
    }

    #[test]
    fn a_colour_temperature_outside_the_configured_bounds_is_refused() {
        let codec = WledCodec::with_cct_range(2_000, 6_500).expect("ascending bounds");
        for kelvin in [1_999, 6_501] {
            let err = encode(
                &codec,
                &synced_state(),
                "seg/0/color_temp",
                COLOR_TEMP_SCHEMA_TAG,
                WledCommand {
                    kelvin: Some(kelvin),
                    ..WledCommand::default()
                },
            )
            .unwrap_err();
            assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));
        }
    }

    #[test]
    fn an_effect_command_becomes_fx_and_pal() {
        let codec = WledCodec::new();
        let spec = encode(
            &codec,
            &synced_state(),
            "seg/1/effect",
            EFFECT_SCHEMA_TAG,
            WledCommand {
                effect: Some(12),
                palette: Some(5),
                ..WledCommand::default()
            },
        )
        .expect("the command encodes");
        assert_eq!(
            body_of(&spec),
            json!({ "seg": [{ "id": 1, "fx": 12, "pal": 5 }] })
        );

        let only_effect = encode(
            &codec,
            &synced_state(),
            "seg/1/effect",
            EFFECT_SCHEMA_TAG,
            WledCommand {
                effect: Some(12),
                ..WledCommand::default()
            },
        )
        .expect("the command encodes");
        assert_eq!(
            body_of(&only_effect),
            json!({ "seg": [{ "id": 1, "fx": 12 }] })
        );
    }

    #[test]
    fn an_effect_index_the_device_does_not_have_is_refused() {
        let codec = WledCodec::new();
        for cmd in [
            WledCommand {
                effect: Some(118),
                ..WledCommand::default()
            },
            WledCommand {
                palette: Some(71),
                ..WledCommand::default()
            },
            WledCommand {
                effect: Some(MAX_EFFECT_INDEX + 1),
                ..WledCommand::default()
            },
            WledCommand::default(),
        ] {
            let err = encode(
                &codec,
                &synced_state(),
                "seg/0/effect",
                EFFECT_SCHEMA_TAG,
                cmd.clone(),
            )
            .unwrap_err();
            assert!(
                matches!(err, AlgebraError::UnsupportedCommand { .. }),
                "{cmd:?} must be refused"
            );
        }
    }

    #[test]
    fn an_unknown_effect_count_falls_back_to_the_adapter_bound() {
        let codec = WledCodec::new();
        let state = WledState {
            effect_count: None,
            palette_count: None,
            ..synced_state()
        };
        let spec = encode(
            &codec,
            &state,
            "seg/0/effect",
            EFFECT_SCHEMA_TAG,
            WledCommand {
                effect: Some(MAX_EFFECT_INDEX),
                ..WledCommand::default()
            },
        )
        .expect("the command encodes");
        assert_eq!(
            body_of(&spec),
            json!({ "seg": [{ "id": 0, "fx": MAX_EFFECT_INDEX }] })
        );
    }

    #[test]
    fn a_preset_command_is_a_master_field() {
        let codec = WledCodec::new();
        for (preset, expected) in [(-1, -1), (0, 0), (MAX_PRESET_INDEX, MAX_PRESET_INDEX)] {
            let spec = encode(
                &codec,
                &synced_state(),
                "strip/preset",
                EFFECT_SCHEMA_TAG,
                WledCommand {
                    preset: Some(preset),
                    ..WledCommand::default()
                },
            )
            .expect("the command encodes");
            assert_eq!(body_of(&spec), json!({ "ps": expected }));
        }
    }

    #[test]
    fn a_preset_outside_the_bound_or_on_a_segment_is_refused() {
        let codec = WledCodec::new();
        let err = encode(
            &codec,
            &synced_state(),
            "strip/preset",
            EFFECT_SCHEMA_TAG,
            WledCommand {
                preset: Some(MAX_PRESET_INDEX + 1),
                ..WledCommand::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));

        let err = encode(
            &codec,
            &synced_state(),
            "seg/0/preset",
            EFFECT_SCHEMA_TAG,
            WledCommand {
                preset: Some(1),
                ..WledCommand::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, AlgebraError::UnknownThing { .. }));
    }

    #[test]
    fn a_schema_that_does_not_match_the_key_aspect_is_refused() {
        let codec = WledCodec::new();
        let err = encode(
            &codec,
            &synced_state(),
            "strip",
            BRIGHTNESS_SCHEMA_TAG,
            WledCommand {
                on: Some(true),
                ..WledCommand::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));
    }

    #[test]
    fn a_field_the_aspect_does_not_accept_is_refused() {
        let codec = WledCodec::new();
        let err = encode(
            &codec,
            &synced_state(),
            "strip",
            SWITCH_SCHEMA_TAG,
            WledCommand {
                on: Some(true),
                level: Some(0.5),
                ..WledCommand::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));
    }

    #[test]
    fn a_level_outside_the_normalized_range_is_refused() {
        let codec = WledCodec::new();
        for level in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            let err = encode(
                &codec,
                &synced_state(),
                "strip/brightness",
                BRIGHTNESS_SCHEMA_TAG,
                WledCommand {
                    level: Some(level),
                    ..WledCommand::default()
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, AlgebraError::UnsupportedCommand { .. }),
                "level {level} must be refused"
            );
        }
    }

    #[test]
    fn an_unreported_segment_is_not_commandable_once_synced() {
        let codec = WledCodec::new();
        let err = encode(
            &codec,
            &synced_state(),
            "seg/9",
            SWITCH_SCHEMA_TAG,
            WledCommand {
                on: Some(true),
                ..WledCommand::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, AlgebraError::UnknownThing { .. }));

        // Before the first document every segment stays commandable: the codec has no
        // evidence either way.
        let unsynced = WledState::default();
        encode(
            &codec,
            &unsynced,
            "seg/9",
            SWITCH_SCHEMA_TAG,
            WledCommand {
                on: Some(true),
                ..WledCommand::default()
            },
        )
        .expect("before the first document a segment is commandable");
    }

    #[test]
    fn a_key_this_codec_does_not_own_never_encodes() {
        let codec = WledCodec::new();
        for raw in ["other/0", "seg/64", "strip/colour"] {
            let err = encode(
                &codec,
                &synced_state(),
                raw,
                SWITCH_SCHEMA_TAG,
                WledCommand {
                    on: Some(true),
                    ..WledCommand::default()
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, AlgebraError::UnknownThing { .. }),
                "{raw} must be unknown"
            );
        }
    }

    #[test]
    fn a_command_payload_rejects_unknown_fields() {
        let err = serde_json::from_str::<WledCommand>(r#"{"on":true,"tilt":0.5}"#).unwrap_err();
        assert!(err.to_string().contains("tilt"), "{err}");

        let parsed: WledCommand =
            serde_json::from_str(r#"{"on":true,"level":0.5}"#).expect("known fields deserialize");
        assert_eq!(parsed.on, Some(true));
        assert_eq!(parsed.level, Some(0.5));
    }

    #[test]
    fn no_command_spec_ever_carries_a_credential_or_an_absolute_target() {
        let codec = WledCodec::new();
        let spec = encode(
            &codec,
            &synced_state(),
            "strip",
            SWITCH_SCHEMA_TAG,
            WledCommand {
                on: Some(true),
                ..WledCommand::default()
            },
        )
        .expect("the command encodes");
        assert_eq!(spec.relative_path, STATE_PATH);
        assert!(spec.query.is_empty());
        // The handle marker is assembled from fragments so this audit file's own source does
        // not contain the literal the boundary rules forbid in the codec.
        let handle_marker = concat!("secret", "://");
        for (name, value) in &spec.headers {
            assert!(!name.eq_ignore_ascii_case("authorization"));
            assert!(!value.to_ascii_lowercase().contains(handle_marker));
        }
        spec.validate().expect("the spec validates");
    }

    // -----------------------------------------------------------------------------------------
    // Command replies
    // -----------------------------------------------------------------------------------------

    #[test]
    fn a_state_document_reply_is_folded_like_a_poll() {
        let codec = WledCodec::new();
        let (state, expected) = decode(&codec, &WledState::default(), STATE_FIXTURE);
        let (next, deltas, payload) = codec
            .decode_command_response(&state, &key("strip"), 200, STATE_FIXTURE)
            .expect("the reply decodes");
        assert_eq!(deltas, expected);
        assert_eq!(next, state);
        assert!(payload.is_none(), "a device reply never becomes a payload");
    }

    #[test]
    fn a_non_state_reply_teaches_the_codec_nothing() {
        let codec = WledCodec::new();
        let state = synced_state();
        for body in [
            &b""[..],
            &b"{\"success\":true}"[..],
            &b"null"[..],
            &b"[]"[..],
        ] {
            let (next, deltas, payload) = codec
                .decode_command_response(&state, &key("strip"), 200, body)
                .expect("the reply is accepted");
            assert_eq!(next, state);
            assert!(deltas.is_empty());
            assert!(payload.is_none());
        }
    }

    #[test]
    fn a_failed_command_reply_is_an_error_and_a_malformed_one_is_a_decode_failure() {
        let codec = WledCodec::new();
        let state = synced_state();
        assert!(matches!(
            codec.decode_command_response(&state, &key("strip"), 500, b"{}"),
            Err(AlgebraError::UnexpectedStatus { status: 500, .. })
        ));
        assert!(matches!(
            codec.decode_command_response(&state, &key("strip"), 200, b"not json"),
            Err(AlgebraError::Decode { .. })
        ));
        assert!(matches!(
            codec.decode_command_response(&state, &key("seg/9"), 200, b"{}"),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    // -----------------------------------------------------------------------------------------
    // Colour conversion
    // -----------------------------------------------------------------------------------------

    #[test]
    fn rgb_and_hsv_round_trip() {
        for rgb in [
            [0u8, 0, 0],
            [255, 255, 255],
            [255, 0, 0],
            [0, 255, 0],
            [0, 0, 255],
            [255, 160, 0],
            [12, 34, 56],
        ] {
            let (h, s, v) = rgb_to_hsv(rgb);
            let back = hsv_to_rgb(h, s, v);
            for channel in 0..3 {
                let delta = (i16::from(back[channel]) - i16::from(rgb[channel])).abs();
                assert!(
                    delta <= 3,
                    "{rgb:?} round-tripped to {back:?} through hsv ({h}, {s}, {v})"
                );
            }
        }
    }

    #[test]
    fn hsv_bounds_are_respected() {
        assert_eq!(hsv_to_rgb(0.0, 0.0, 0.0), [0, 0, 0]);
        assert_eq!(hsv_to_rgb(0.0, 0.0, 1.0), [255, 255, 255]);
        assert_eq!(hsv_to_rgb(360.0, 1.0, 1.0), [255, 0, 0]);
        assert_eq!(hsv_to_rgb(120.0, 1.0, 1.0), [0, 255, 0]);
        assert_eq!(hsv_to_rgb(240.0, 1.0, 1.0), [0, 0, 255]);
    }
}
