//! The pure Shelly Gen2/Gen3 local JSON-RPC codec.
//!
//! Everything in this module is a function from values to values:
//!
//! ```text
//!   poll:      (state, status, bytes)      -> (state, [ThingDelta])
//!   command:   (state, ThingKey, command)  -> HttpSpec
//!   reply:     (state, ThingKey, status, bytes) -> (state, [ThingDelta], payload)
//! ```
//!
//! There is no request, no runtime, no credential, no clock and no lock here. The host owns
//! all of those: it performs the [`HttpSpec`] the codec describes and applies the deltas that
//! come back. The codec therefore replays exactly — the same bytes always produce the same
//! deltas from the same state, which is what the unit tests below assert.
//!
//! # Wire format
//!
//! A poll is `GET /rpc/Shelly.GetStatus`, which answers with one flat JSON object whose keys
//! are `"<component>:<id>"` (`switch:0`, `light:0`, `cover:0`, plus components this adapter
//! ignores such as `sys`, `wifi`, `cloud`, `mqtt`, `ble` and `pm1:0`). Commands are `GET` RPC
//! calls carrying query parameters (`/rpc/Switch.Set?id=0&on=true`,
//! `/rpc/Light.Set?id=0&on=true&brightness=50`, `/rpc/Cover.Open?id=0`,
//! `/rpc/Cover.Close?id=0`, `/rpc/Cover.Stop?id=0`,
//! `/rpc/Cover.GoToPosition?id=0&pos=50`) and answer with a small JSON object such as
//! `{"was_on":false}`, or with `null`.
//!
//! A command reply changes no state, so the codec returns no payload at all: the interpreter
//! answers with the non-retained `adapter.ack@1` `{"ok":true}` rather than echoing device JSON
//! onto a retained schema. The next poll remains the only source of truth.
//!
//! # What was verified and what was inferred
//!
//! The shapes below were checked against the public Shelly RPC documentation
//! (<https://shelly-api-docs.shelly.cloud/gen2/>; the individual pages are listed under
//! "Sources" in the crate README). Verified there:
//!
//! - `Shelly.GetStatus` answers with one object whose keys are `<component>:<id>` (for example
//!   `switch:0`, `input:0`) next to bare service keys such as `sys`, `wifi`, `cloud`, `mqtt`
//!   and `ble`;
//! - `Switch.Set` requires `id` and `on` and answers `{"was_on": <bool>}`; switch status
//!   carries `output`, `apower`, `aenergy.total` and `temperature.tC` / `temperature.tF`;
//! - `Light.Set` requires `id` and at least one of `on`, `brightness` or `offset`, with
//!   `brightness` a percentage in `0..=100`; light status carries `output` and `brightness`;
//! - `Cover.Open`, `Cover.Close` and `Cover.Stop` take `id`, and `Cover.GoToPosition` takes
//!   `id` and `pos` in `0..=100`; cover status `state` is one of `open`, `closed`, `opening`,
//!   `closing`, `stopped` or `calibrating`, and `current_pos` is a percentage or `null`;
//! - `Cover.Open` and `Cover.Close` work on a cover that has never been calibrated, while
//!   `Cover.GoToPosition` requires calibration and is refused when the current position is
//!   unknown (for example after a power loss, with "Current position unknown"). This is why
//!   the verbs `open` and `close` map onto `Cover.Open` and `Cover.Close` and only an explicit
//!   position maps onto `Cover.GoToPosition`.
//!
//! Inferred, or chosen by this adapter rather than dictated by the device:
//!
//! - Gen3 devices are documented under the same "Gen 2+ Device API" pages as Gen2; no
//!   separate Gen3 API root was found (the `/gen3/` path answered HTTP 404 when it was
//!   checked). The codec therefore targets the documented Gen2+ RPC surface and calls the
//!   family "Gen2/Gen3".
//! - Which components a device exposes depends on its profile, so a codec reads only the keys
//!   of its own family and ignores the rest.
//! - Meter fields are documented as shown only where applicable, so their absence produces no
//!   upsert and the reading's key is removed rather than it being an error.
//!
//! # One codec instance, one family
//!
//! A [`ShellyCodec`] projects exactly one controllable surface family ([`ShellyFamily`]). A
//! device that mixes switches, lights and covers is served by three codec instances over the
//! same status document, and each instance ignores the components it does not own.
//!
//! # Security boundary
//!
//! No device-supplied string ever becomes a [`ThingKey`], an [`HttpSpec`] path or a query
//! value. Keys and paths are built only from fixed literals plus a channel index that was
//! parsed as a canonical decimal number and bounds-checked against [`MAX_CHANNEL_INDEX`], so
//! one hostile status document can neither escape the adapter's owned prefix nor point a
//! request somewhere else. Anything that is not exactly `"<this family>:<canonical index>"`
//! mapping to a JSON object is ignored silently: never an error, never a key.
//!
//! The same discipline applies to values:
//!
//! - a cover `state` word is normalised against a closed allowlist, so no unbounded device
//!   string reaches the retained `cover@1` payload;
//! - every number that becomes a reading is finite and inside a plausibility bound;
//! - a body carrying a JSON-RPC error object is reported as a failure even when the HTTP
//!   status says 200, and the device's own message text is never echoed;
//! - a command reply contributes no payload and no delta, so it cannot poison a retained
//!   schema;
//! - a *reading* key of a recognised channel that was not upserted by this poll is removed, so a
//!   reading that stops being reported cannot keep its last retained value forever;
//! - the *state* key of a channel the response still reports is never removed. The interpreter
//!   rejects any command whose key is inactive before it ever calls `encode_command`, so
//!   removing it would make a channel the codec still lists in [`ShellyState::channels`]
//!   uncommandable - a Critical cover included, where an operator could no longer send `stop`.
//!   For the cover family a channel with neither a usable state word nor a usable position is
//!   upserted as `{"state":"unknown"}` so it stays mounted, honest and commandable; for the
//!   switch and light families an absent or non-boolean `output` produces neither an upsert nor a
//!   remove, so the last known state stays and the channel stays commandable;
//! - a 2xx JSON object carrying no component-style (colon-bearing) top-level key at all is not a
//!   status document, so it is refused as a decode failure instead of being read as "every
//!   channel of this family vanished", which would wipe a whole device.

use serde::{Deserialize, Serialize};

use totem_adapter_sdk::pure::{
    AlgebraError, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey,
};

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";
/// Schema tag of a normalized brightness reading (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";
/// Schema tag of a cover state thing (`{"state": <word>, "position": 0.0..=1.0}`).
pub const COVER_SCHEMA_TAG: &str = "cover@1";
/// Schema tag of an instantaneous power reading (`{"watts": <f64>}`).
pub const POWER_SCHEMA_TAG: &str = "power.watts@1";
/// Schema tag of a cumulative energy reading (`{"kwh": <f64>}`).
pub const ENERGY_SCHEMA_TAG: &str = "energy.kwh@1";
/// Schema tag of a temperature reading (`{"celsius": <f64>}`).
pub const TEMPERATURE_SCHEMA_TAG: &str = "temperature@1";

/// Upper bound on a channel index accepted from a device status document.
///
/// A device that reports a larger index is reporting something this adapter does not model,
/// and the entry is ignored rather than turned into a key.
pub const MAX_CHANNEL_INDEX: u32 = 64;

/// Plausibility bound on an instantaneous power reading, in watts.
///
/// A device that reports more than a megawatt on a household channel is reporting something
/// this adapter will not publish: the value produces no upsert and the key is removed rather
/// than left holding a retained reading nobody can act on.
const MAX_POWER_WATTS: f64 = 1.0e6;

/// Plausibility bound on a cumulative energy reading, in watt-hours.
///
/// The counter is resettable (a device's `ResetCounters` clears it), so a negative value is not
/// trustworthy and a value above this bound produces no upsert - the key is removed - rather
/// than an unusable retained reading.
const MAX_ENERGY_WH: f64 = 1.0e12;

/// Which controllable surface family one codec instance projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ShellyFamily {
    /// Relay outputs (`switch:<id>`), commanded with `/rpc/Switch.Set`.
    #[default]
    Switch,
    /// Dimmable outputs (`light:<id>`), commanded with `/rpc/Light.Set`.
    Light,
    /// Motorized covers (`cover:<id>`), commanded with `/rpc/Cover.Open`, `/rpc/Cover.Close`,
    /// `/rpc/Cover.Stop` and `/rpc/Cover.GoToPosition`.
    Cover,
}

impl ShellyFamily {
    /// The wire word for this family: the status-document key prefix and the first segment of
    /// every thing key this codec projects.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Switch => "switch",
            Self::Light => "light",
            Self::Cover => "cover",
        }
    }

    /// The schema tag of commands this family accepts.
    ///
    /// Lights are commanded through `switch@1` (plus an optional `level`), so both the switch
    /// and the light family accept the same request shape.
    #[must_use]
    pub const fn command_schema_tag(self) -> &'static str {
        match self {
            Self::Switch | Self::Light => SWITCH_SCHEMA_TAG,
            Self::Cover => COVER_SCHEMA_TAG,
        }
    }

    /// The schema tag of the state thing this family projects.
    #[must_use]
    pub const fn state_schema_tag(self) -> &'static str {
        match self {
            Self::Switch | Self::Light => SWITCH_SCHEMA_TAG,
            Self::Cover => COVER_SCHEMA_TAG,
        }
    }
}

/// One addressable channel of a device: a family plus its component index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShellyChannel {
    /// Which surface family the channel belongs to.
    pub family: ShellyFamily,
    /// The component index, as reported in the status document and used in RPC query pairs.
    pub index: u32,
}

/// A secondary reading projected as its own thing under a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellyReading {
    /// Active power drawn right now, key segment `power`, schema `power.watts@1`.
    Power,
    /// Cumulative active energy, key segment `energy`, schema `energy.kwh@1`.
    Energy,
    /// Device temperature, key segment `temperature`, schema `temperature@1`.
    Temperature,
    /// Normalized brightness, key segment `level`, schema `brightness@1` (light family only).
    Brightness,
}

impl ShellyReading {
    /// The last segment of the reading's thing key.
    #[must_use]
    pub const fn key_segment(self) -> &'static str {
        match self {
            Self::Power => "power",
            Self::Energy => "energy",
            Self::Temperature => "temperature",
            Self::Brightness => "level",
        }
    }

    /// The schema tag the reading's state is published under.
    #[must_use]
    pub const fn schema_tag(self) -> &'static str {
        match self {
            Self::Power => POWER_SCHEMA_TAG,
            Self::Energy => ENERGY_SCHEMA_TAG,
            Self::Temperature => TEMPERATURE_SCHEMA_TAG,
            Self::Brightness => BRIGHTNESS_SCHEMA_TAG,
        }
    }
}

/// Everything the codec remembers between polls.
///
/// It is only the channel list plus whether a poll has ever succeeded: which channels the last
/// successful poll reported, so a channel that disappears can be removed from the bus and a
/// channel the device never reported cannot be commanded. Values are never remembered, because
/// the next poll is the only source of truth.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ShellyState {
    /// Channels seen in the last successful poll, ascending by index.
    pub channels: Vec<ShellyChannel>,
    /// Whether at least one poll has been decoded into this state.
    ///
    /// Until it is `true` the codec knows nothing about the device, so every key of its own
    /// family stays commandable. Once a poll succeeded, only the channels that poll reported
    /// are.
    pub polled: bool,
}

/// Command payload accepted on the bus.
///
/// One shape for every family; the codec rejects fields that do not belong to the family it
/// was built for. Unknown fields fail deserialization rather than being silently dropped, so
/// a typo can never actuate on another field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellyCommand {
    /// Requested output state, for the switch and light families.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    /// Requested normalized brightness (`0.0..=1.0`), for the light family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<f64>,
    /// Requested normalized cover position (`0.0..=1.0`), for the cover family.
    ///
    /// Mutually exclusive with `action`: a command that carries both is rejected rather than
    /// silently losing the position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<f64>,
    /// Requested cover tilt. No Shelly cover surface this adapter models accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tilt: Option<f64>,
    /// Requested cover verb (`open`, `close` or `stop`, case-insensitive).
    ///
    /// Mutually exclusive with `position`: a command that carries both is rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// The pure Shelly codec: one value per projected family.
///
/// It holds no state beyond its family selector. Everything a poll learns is expressed as
/// deltas plus the next [`ShellyState`], which is why the state is a plain list of channels
/// plus a polled flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShellyCodec {
    family: ShellyFamily,
}

impl ShellyCodec {
    /// Creates a codec for one family.
    #[must_use]
    pub const fn new(family: ShellyFamily) -> Self {
        Self { family }
    }

    /// Creates a codec for the switch family.
    #[must_use]
    pub const fn switch() -> Self {
        Self::new(ShellyFamily::Switch)
    }

    /// Creates a codec for the light family.
    #[must_use]
    pub const fn light() -> Self {
        Self::new(ShellyFamily::Light)
    }

    /// Creates a codec for the cover family.
    #[must_use]
    pub const fn cover() -> Self {
        Self::new(ShellyFamily::Cover)
    }

    /// The family this codec projects.
    #[must_use]
    pub const fn family(&self) -> ShellyFamily {
        self.family
    }
}

/// Parses a key of exactly the form `"<family>/<index>"`.
///
/// The index must be canonical decimal (digits only, no leading zero unless the text is
/// exactly `0`, no sign, no whitespace) and no greater than [`MAX_CHANNEL_INDEX`].
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] for anything else: a different depth, an unknown family
/// word, or a non-canonical or out-of-range index.
pub fn parse_channel_key(key: &ThingKey) -> Result<ShellyChannel, AlgebraError> {
    let segments = key.segments();
    let [family_segment, index_segment] = segments.as_slice() else {
        return Err(AlgebraError::UnknownThing { key: key.clone() });
    };

    let Some(family) = family_from_segment(family_segment) else {
        return Err(AlgebraError::UnknownThing { key: key.clone() });
    };
    let Some(index) = parse_canonical_index(index_segment) else {
        return Err(AlgebraError::UnknownThing { key: key.clone() });
    };

    Ok(ShellyChannel { family, index })
}

/// Builds the `"<family>/<index>"` key of a channel.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when `channel.index` exceeds [`MAX_CHANNEL_INDEX`], so a key
/// this function built is always one [`parse_channel_key`] accepts.
pub fn channel_key(channel: ShellyChannel) -> Result<ThingKey, AlgebraError> {
    if channel.index > MAX_CHANNEL_INDEX {
        return Err(invalid_key(
            format!("{}/{}", channel.family.as_str(), channel.index),
            "channel index is above the supported maximum",
        ));
    }
    ThingKey::new(format!("{}/{}", channel.family.as_str(), channel.index))
}

/// Builds the `"<family>/<index>/<reading>"` key of a reading under a channel.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when `channel.index` exceeds [`MAX_CHANNEL_INDEX`], or when
/// `reading` is [`ShellyReading::Brightness`] on a channel that is not a light.
pub fn reading_key(
    channel: ShellyChannel,
    reading: ShellyReading,
) -> Result<ThingKey, AlgebraError> {
    if channel.index > MAX_CHANNEL_INDEX {
        return Err(invalid_key(
            format!(
                "{}/{}/{}",
                channel.family.as_str(),
                channel.index,
                reading.key_segment()
            ),
            "channel index is above the supported maximum",
        ));
    }
    if reading == ShellyReading::Brightness && channel.family != ShellyFamily::Light {
        return Err(invalid_key(
            format!(
                "{}/{}/{}",
                channel.family.as_str(),
                channel.index,
                reading.key_segment()
            ),
            "only the light family reports a brightness level",
        ));
    }
    ThingKey::new(format!(
        "{}/{}/{}",
        channel.family.as_str(),
        channel.index,
        reading.key_segment()
    ))
}

impl PollAdapter for ShellyCodec {
    type State = ShellyState;
    type Command = ShellyCommand;

    fn poll_spec(&self) -> HttpSpec {
        HttpSpec::get("/rpc/Shelly.GetStatus")
    }

    fn decode_poll(
        &self,
        state: &Self::State,
        status: u16,
        body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("Shelly.GetStatus returned HTTP {status}"),
            });
        }

        let document: serde_json::Value =
            serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                message: err.to_string(),
            })?;
        if let Some(code) = rpc_error_code(&document) {
            return Err(rpc_error(status, &code));
        }
        let Some(entries) = document.as_object() else {
            return Err(AlgebraError::Decode {
                message: "Shelly.GetStatus body must be a JSON object".to_string(),
            });
        };

        let family = self.family;

        // A 2xx JSON object with no component-style key at all - `{}`, an error shape such as
        // `{"error":{"code":-1}}`, or a page from something that is not a Shelly - is not a status
        // document. Read as a status document it would mean "every channel of this family
        // vanished", which would remove every channel and make them all uncommandable until the
        // next good poll. It is refused instead, and only once this codec knows about at least
        // one channel: before the first poll there is nothing to wipe. A document that does carry
        // component-style keys, even only for another family, is a real status document and keeps
        // the vanished-channel behaviour.
        if !state.channels.is_empty() && !entries.keys().any(|key| key.contains(':')) {
            return Err(AlgebraError::Decode {
                message: "response is not a Shelly status document".to_string(),
            });
        }

        // Only keys of the exact form "<this family>:<canonical index>" whose value is a JSON
        // object are channels. Everything else is ignored without comment.
        let mut channels: Vec<(u32, &serde_json::Map<String, serde_json::Value>)> = Vec::new();
        for (raw_key, value) in entries {
            let Some(index) = channel_index_from_status_key(raw_key, family) else {
                continue;
            };
            let Some(component) = value.as_object() else {
                continue;
            };
            channels.push((index, component));
        }
        channels.sort_by_key(|(index, _)| *index);
        channels.dedup_by_key(|(index, _)| *index);

        let mut deltas: Vec<ThingDelta> = Vec::new();
        let mut projected: Vec<(ShellyChannel, UpsertedKeys)> = Vec::new();
        for (index, component) in &channels {
            let channel = ShellyChannel {
                family,
                index: *index,
            };
            let upserted = project_channel(channel, component, &mut deltas)?;
            projected.push((channel, upserted));
        }

        // A *reading* key of a channel this response still reports, but that this poll did not
        // upsert, is stale: the reading stopped being reported, or was never usable. Removing it
        // stops the last retained value from living forever.
        //
        // The channel's own state key is deliberately excluded. The interpreter rejects any
        // command whose key is inactive before it ever calls encode_command, so removing the
        // state key of a channel the device still reports would make that channel uncommandable
        // while this codec keeps listing it in `next.channels` - for a Critical cover that means
        // an operator could no longer send `stop`.
        for (channel, upserted) in &projected {
            for reading in stale_readings(channel.family) {
                if !upserted.has(*reading) {
                    deltas.push(ThingDelta::Remove {
                        key: reading_key(*channel, *reading)?,
                    });
                }
            }
        }

        // A channel that was in the previous state and is absent from this response is
        // removed, together with every reading thing it owned.
        let present: Vec<u32> = channels.iter().map(|(index, _)| *index).collect();
        let mut vanished: Vec<ShellyChannel> = state
            .channels
            .iter()
            .copied()
            .filter(|channel| channel.family == family && !present.contains(&channel.index))
            .collect();
        vanished.sort_by_key(|channel| channel.index);
        vanished.dedup_by_key(|channel| channel.index);

        for channel in vanished {
            deltas.push(ThingDelta::Remove {
                key: channel_key(channel)?,
            });
            for reading in readings_for(channel.family) {
                deltas.push(ThingDelta::Remove {
                    key: reading_key(channel, *reading)?,
                });
            }
        }

        let next = ShellyState {
            channels: channels
                .iter()
                .map(|(index, _)| ShellyChannel {
                    family,
                    index: *index,
                })
                .collect(),
            polled: true,
        };

        Ok((next, deltas))
    }

    fn encode_command(
        &self,
        state: &Self::State,
        key: &ThingKey,
        cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError> {
        let channel = parse_channel_key(key)?;
        if channel.family != self.family {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }
        // Once a poll has been decoded, a channel the device never reported must not be
        // commandable: the codec would otherwise actuate on something it has no evidence for.
        if state.polled && !state.channels.contains(&channel) {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }

        let id = channel.index.to_string();
        let spec = match channel.family {
            ShellyFamily::Switch => encode_switch(&id, &cmd)?,
            ShellyFamily::Light => encode_light(&id, &cmd)?,
            ShellyFamily::Cover => encode_cover(&id, &cmd)?,
        };

        checked(spec)
    }

    fn decode_command_response(
        &self,
        state: &Self::State,
        key: &ThingKey,
        status: u16,
        body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>, Option<serde_json::Value>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("Shelly RPC returned HTTP {status}"),
            });
        }

        let channel = parse_channel_key(key)?;
        if channel.family != self.family {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }

        if !body.is_empty() {
            // The body is parsed only so a malformed reply and a JSON-RPC error object are both
            // reported; the parsed value itself is never handed back, because echoing device
            // JSON as the command payload would write it onto the request's retained schema.
            let value: serde_json::Value =
                serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                    message: err.to_string(),
                })?;
            if let Some(code) = rpc_error_code(&value) {
                return Err(rpc_error(status, &code));
            }
        }

        // The codec learns nothing from a command reply: the next poll is the only source of
        // truth, so the state comes back untouched and no delta is produced. No payload either:
        // the interpreter answers with the non-retained `adapter.ack@1` `{"ok":true}`.
        Ok((state.clone(), Vec::new(), None))
    }
}

// ---------------------------------------------------------------------------------------------
// Projection
// ---------------------------------------------------------------------------------------------

/// Which of a channel's reading keys one poll upserted.
///
/// A reading key that is not in this set is stale and is removed, so a reading that stops being
/// reported cannot keep its last retained value forever. The channel's own state key is not
/// tracked here at all: it is never removed while the channel is still present in the response,
/// because an inactive key is not commandable.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct UpsertedKeys {
    /// The light level key (`light/<index>/level`).
    level: bool,
    /// The power key (`<family>/<index>/power`).
    power: bool,
    /// The energy key (`<family>/<index>/energy`).
    energy: bool,
    /// The temperature key (`<family>/<index>/temperature`).
    temperature: bool,
}

impl UpsertedKeys {
    /// Whether the reading's key was upserted by this poll.
    fn has(self, reading: ShellyReading) -> bool {
        match reading {
            ShellyReading::Power => self.power,
            ShellyReading::Energy => self.energy,
            ShellyReading::Temperature => self.temperature,
            ShellyReading::Brightness => self.level,
        }
    }
}

/// Projects every thing one channel of the codec's family implies, and reports which of the
/// channel's reading keys it upserted.
///
/// The channel's own state key is always projected for the cover family, and projected for the
/// switch and light families only when `output` is a boolean. A still-present channel's state key
/// is never removed here or by the caller: see the module docs.
fn project_channel(
    channel: ShellyChannel,
    component: &serde_json::Map<String, serde_json::Value>,
    deltas: &mut Vec<ThingDelta>,
) -> Result<UpsertedKeys, AlgebraError> {
    let mut upserted = UpsertedKeys::default();

    match channel.family {
        ShellyFamily::Switch | ShellyFamily::Light => {
            // An absent or non-boolean `output` produces neither an upsert nor a remove for the
            // state key: the last known state stays on the bus and the channel stays commandable.
            if let Some(on) = component.get("output").and_then(serde_json::Value::as_bool) {
                deltas.push(upsert(
                    channel_key(channel)?,
                    SWITCH_SCHEMA_TAG,
                    serde_json::json!({ "on": on }),
                )?);
            }
        }
        ShellyFamily::Cover => {
            // Always upserted: a cover with neither a usable state word nor a usable position is
            // still a channel this device reports, so it stays mounted as `{"state":"unknown"}`.
            deltas.push(upsert(
                channel_key(channel)?,
                COVER_SCHEMA_TAG,
                cover_state_value(component),
            )?);
        }
    }

    if channel.family == ShellyFamily::Light {
        if let Some(brightness) =
            finite_number(component.get("brightness")).filter(|value| (0.0..=100.0).contains(value))
        {
            deltas.push(upsert(
                reading_key(channel, ShellyReading::Brightness)?,
                BRIGHTNESS_SCHEMA_TAG,
                serde_json::json!({ "level": brightness / 100.0 }),
            )?);
            upserted.level = true;
        }
    }

    if let Some(watts) = finite_number(component.get("apower"))
        .filter(|value| (-MAX_POWER_WATTS..=MAX_POWER_WATTS).contains(value))
    {
        deltas.push(upsert(
            reading_key(channel, ShellyReading::Power)?,
            POWER_SCHEMA_TAG,
            serde_json::json!({ "watts": watts }),
        )?);
        upserted.power = true;
    }

    if let Some(total) = finite_number(
        component
            .get("aenergy")
            .and_then(|aenergy| aenergy.get("total")),
    )
    .filter(|value| (0.0..=MAX_ENERGY_WH).contains(value))
    {
        deltas.push(upsert(
            reading_key(channel, ShellyReading::Energy)?,
            ENERGY_SCHEMA_TAG,
            serde_json::json!({ "kwh": total / 1000.0 }),
        )?);
        upserted.energy = true;
    }

    if let Some(celsius) = finite_number(
        component
            .get("temperature")
            .and_then(|temperature| temperature.get("tC")),
    )
    .filter(|value| (-100.0..=200.0).contains(value))
    {
        deltas.push(upsert(
            reading_key(channel, ShellyReading::Temperature)?,
            TEMPERATURE_SCHEMA_TAG,
            serde_json::json!({ "celsius": celsius }),
        )?);
        upserted.temperature = true;
    }

    Ok(upserted)
}

/// The cover state words this codec recognises, after ASCII-lowercasing.
///
/// Anything else a device sends becomes the literal `"unknown"`: an unbounded device string
/// must never reach the retained `cover@1` payload.
const COVER_STATE_WORDS: [&str; 6] = [
    "open",
    "closed",
    "opening",
    "closing",
    "stopped",
    "calibrating",
];

/// Builds the `cover@1` state of one cover component.
///
/// The state word is normalised against [`COVER_STATE_WORDS`]: an unrecognised non-empty word
/// becomes `"unknown"`, and an absent, non-string or empty `state` field means no state word at
/// all. A position is never guessed: it comes from `current_pos` when that is a finite number
/// within `0.0..=100.0`, and otherwise only from the two state words that fully determine it
/// (`open` and `closed`).
///
/// When neither a usable state word nor a usable position is reported, the payload is the literal
/// `{"state":"unknown"}` with no position field: the cover the device still reports stays mounted,
/// honest about what is not known, and commandable.
fn cover_state_value(component: &serde_json::Map<String, serde_json::Value>) -> serde_json::Value {
    let word = component
        .get("state")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|word| !word.is_empty())
        .map(|word| {
            if COVER_STATE_WORDS.contains(&word.as_str()) {
                word
            } else {
                "unknown".to_string()
            }
        });

    let reported = finite_number(component.get("current_pos"))
        .filter(|value| (0.0..=100.0).contains(value))
        .map(|value| value / 100.0);

    let position = reported.or(match word.as_deref() {
        Some("open") => Some(1.0),
        Some("closed") => Some(0.0),
        _ => None,
    });

    let mut state = serde_json::Map::new();
    match word {
        Some(word) => {
            state.insert("state".to_string(), serde_json::Value::String(word));
        }
        // No usable word: say so rather than nothing, so the state key stays mounted and the
        // cover stays commandable. A reported position alone still carries no word.
        None if position.is_none() => {
            state.insert(
                "state".to_string(),
                serde_json::Value::String("unknown".to_string()),
            );
        }
        None => {}
    }
    if let Some(position) = position {
        state.insert("position".to_string(), serde_json::json!(position));
    }
    serde_json::Value::Object(state)
}

/// The readings a family can own, in the order they are removed when the whole channel
/// vanishes from a response.
fn readings_for(family: ShellyFamily) -> &'static [ShellyReading] {
    match family {
        ShellyFamily::Switch => &[
            ShellyReading::Power,
            ShellyReading::Energy,
            ShellyReading::Temperature,
        ],
        ShellyFamily::Light => &[
            ShellyReading::Power,
            ShellyReading::Energy,
            ShellyReading::Temperature,
            ShellyReading::Brightness,
        ],
        ShellyFamily::Cover => &[
            ShellyReading::Power,
            ShellyReading::Energy,
            ShellyReading::Temperature,
        ],
    }
}

/// The readings of a still-present channel, in the order their stale keys are removed: the
/// level of a light first, then the meter readings, matching the order the upserts use.
fn stale_readings(family: ShellyFamily) -> &'static [ShellyReading] {
    match family {
        ShellyFamily::Light => &[
            ShellyReading::Brightness,
            ShellyReading::Power,
            ShellyReading::Energy,
            ShellyReading::Temperature,
        ],
        ShellyFamily::Switch | ShellyFamily::Cover => &[
            ShellyReading::Power,
            ShellyReading::Energy,
            ShellyReading::Temperature,
        ],
    }
}

/// The numeric `code` of a JSON-RPC error object, as decimal text.
///
/// A value counts as an error object only when it is a JSON object carrying both an integer
/// `code` and a string `message`. The device-supplied message is never returned: it is
/// untrusted and unbounded, so only the numeric code leaves this function.
fn rpc_error_code(value: &serde_json::Value) -> Option<String> {
    let object = value.as_object()?;
    let code = object.get("code")?;
    object.get("message").and_then(serde_json::Value::as_str)?;

    if let Some(code) = code.as_i64() {
        return Some(code.to_string());
    }
    code.as_u64().map(|code| code.to_string())
}

/// The failure a JSON-RPC error object produces, whatever HTTP status carried it.
fn rpc_error(status: u16, code: &str) -> AlgebraError {
    AlgebraError::UnexpectedStatus {
        status,
        message: format!("Shelly RPC error {code}"),
    }
}

/// Reads a JSON value as a finite number, or `None` when it is absent, not a number, or not
/// finite. JSON cannot carry NaN or infinity, so the finiteness check is defensive.
fn finite_number(value: Option<&serde_json::Value>) -> Option<f64> {
    value
        .and_then(serde_json::Value::as_f64)
        .filter(|number| number.is_finite())
}

/// Extracts the channel index from a status-document key, when the key is exactly
/// `"<family>:<canonical index>"`.
fn channel_index_from_status_key(raw: &str, family: ShellyFamily) -> Option<u32> {
    let (prefix, index_text) = raw.split_once(':')?;
    if prefix != family.as_str() {
        return None;
    }
    parse_canonical_index(index_text)
}

/// Parses canonical decimal text as a bounded channel index.
fn parse_canonical_index(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let index = text.parse::<u32>().ok()?;
    if index > MAX_CHANNEL_INDEX {
        return None;
    }
    Some(index)
}

/// Maps a key segment onto a family.
fn family_from_segment(segment: &str) -> Option<ShellyFamily> {
    match segment {
        "switch" => Some(ShellyFamily::Switch),
        "light" => Some(ShellyFamily::Light),
        "cover" => Some(ShellyFamily::Cover),
        _ => None,
    }
}

/// Builds one upsert delta with a single schema tag.
fn upsert(
    key: ThingKey,
    schema: &str,
    state: serde_json::Value,
) -> Result<ThingDelta, AlgebraError> {
    Ok(ThingDelta::Upsert {
        key,
        schemas: vec![SchemaTag::new(schema)?],
        state,
    })
}

// ---------------------------------------------------------------------------------------------
// Command encoding
// ---------------------------------------------------------------------------------------------

/// Encodes a command for the switch family.
fn encode_switch(id: &str, cmd: &ShellyCommand) -> Result<HttpSpec, AlgebraError> {
    if cmd.level.is_some() {
        return Err(unsupported("switch commands do not accept 'level'"));
    }
    if cmd.position.is_some() {
        return Err(unsupported("switch commands do not accept 'position'"));
    }
    if cmd.tilt.is_some() {
        return Err(unsupported("switch commands do not accept 'tilt'"));
    }
    if cmd.action.is_some() {
        return Err(unsupported("switch commands do not accept 'action'"));
    }

    let Some(on) = cmd.on else {
        return Err(unsupported("switch commands require 'on'"));
    };

    Ok(HttpSpec::get("/rpc/Switch.Set")
        .with_query("id", id)
        .with_query("on", bool_word(on)))
}

/// Encodes a command for the light family.
fn encode_light(id: &str, cmd: &ShellyCommand) -> Result<HttpSpec, AlgebraError> {
    if cmd.position.is_some() {
        return Err(unsupported("light commands do not accept 'position'"));
    }
    if cmd.tilt.is_some() {
        return Err(unsupported("light commands do not accept 'tilt'"));
    }
    if cmd.action.is_some() {
        return Err(unsupported("light commands do not accept 'action'"));
    }
    if cmd.on.is_none() && cmd.level.is_none() {
        return Err(unsupported("light commands require 'on' or 'level'"));
    }

    let mut spec = HttpSpec::get("/rpc/Light.Set").with_query("id", id);
    if let Some(on) = cmd.on {
        spec = spec.with_query("on", bool_word(on));
    }
    if let Some(level) = cmd.level {
        let brightness = percent_from_fraction("light level", level)?;
        spec = spec.with_query("brightness", brightness.to_string());
    }
    Ok(spec)
}

/// Encodes a command for the cover family.
///
/// A command carries either an `action` or a `position`, never both: an action combined with a
/// position would silently override the position, which on a Critical schema is an unexpected
/// actuation. The verbs map onto the calibration-independent RPCs — `Cover.Open` and
/// `Cover.Close` work on a cover that has never been calibrated, while `Cover.GoToPosition`
/// requires calibration and is refused when the current position is unknown — so only an
/// explicit position uses `Cover.GoToPosition`.
fn encode_cover(id: &str, cmd: &ShellyCommand) -> Result<HttpSpec, AlgebraError> {
    if cmd.tilt.is_some() {
        return Err(unsupported("cover commands do not accept 'tilt'"));
    }
    if cmd.on.is_some() {
        return Err(unsupported("cover commands do not accept 'on'"));
    }
    if cmd.level.is_some() {
        return Err(unsupported("cover commands do not accept 'level'"));
    }

    if cmd.action.is_some() && cmd.position.is_some() {
        return Err(unsupported(
            "a cover command carries either 'action' or 'position', never both",
        ));
    }

    if let Some(action) = cmd.action.as_deref() {
        let path = match action.to_ascii_lowercase().as_str() {
            "open" => "/rpc/Cover.Open",
            "close" => "/rpc/Cover.Close",
            "stop" => "/rpc/Cover.Stop",
            other => {
                return Err(unsupported(format!(
                    "unsupported cover action '{other}'; expected open, close or stop"
                )));
            }
        };
        return Ok(HttpSpec::get(path).with_query("id", id));
    }

    let Some(position) = cmd.position else {
        return Err(unsupported(
            "cover commands require either 'action' (open/close/stop) or 'position' (0.0..=1.0)",
        ));
    };
    let pos = percent_from_fraction("cover position", position)?;
    Ok(HttpSpec::get("/rpc/Cover.GoToPosition")
        .with_query("id", id)
        .with_query("pos", pos.to_string()))
}

/// Renders a normalized `0.0..=1.0` fraction as a whole-number percentage.
fn percent_from_fraction(what: &str, fraction: f64) -> Result<u32, AlgebraError> {
    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return Err(unsupported(format!(
            "{what} must be a finite number within 0.0..=1.0, got {fraction}"
        )));
    }
    let scaled = (fraction * 100.0).round().clamp(0.0, 100.0);
    // `scaled` is finite and inside 0.0..=100.0, so this conversion is exact.
    Ok(scaled as u32)
}

/// The wire word for a boolean query value.
fn bool_word(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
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

    /// A realistic multi-component status document, replayed by several tests.
    const STATUS_FIXTURE: &[u8] = br#"{
        "sys": {"mac": "AA:BB:CC:DD:EE:FF", "uptime": 42},
        "wifi": {"sta_ip": "192.0.2.10", "rssi": -55},
        "cloud": {"connected": false},
        "mqtt": {"connected": false},
        "ble": {"enabled": true},
        "switch:0": {
            "id": 0, "source": "init", "output": true, "apower": 12.5, "voltage": 230.1,
            "current": 0.054,
            "aenergy": {"total": 1234.5, "by_minute": [1, 2, 3], "minute_ts": 1700000000},
            "temperature": {"tC": 34.5, "tF": 94.1}
        },
        "switch:1": {"id": 1, "output": false},
        "light:0": {
            "id": 0, "output": true, "brightness": 50, "apower": 3.2,
            "aenergy": {"total": 10.0}, "temperature": {"tC": 30.0}
        },
        "cover:0": {
            "id": 0, "state": "stopped", "current_pos": 40, "apower": 0.0,
            "aenergy": {"total": 5.0}, "temperature": {"tC": 28.0}
        },
        "pm1:0": {"id": 0, "apower": 10.0, "aenergy": {"total": 1.0}}
    }"#;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key is valid")
    }

    fn channel(family: ShellyFamily, index: u32) -> ShellyChannel {
        ShellyChannel { family, index }
    }

    fn decode(
        codec: &ShellyCodec,
        state: &ShellyState,
        body: &[u8],
    ) -> (ShellyState, Vec<ThingDelta>) {
        codec
            .decode_poll(state, 200, body)
            .expect("the fixture decodes")
    }

    /// Every upsert as `(key, schema tags, state)`, in emission order.
    fn upserts(deltas: &[ThingDelta]) -> Vec<(String, Vec<String>, serde_json::Value)> {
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

    /// Every key a batch touches, in emission order.
    fn keys(deltas: &[ThingDelta]) -> Vec<String> {
        deltas
            .iter()
            .map(|delta| delta.key().as_str().to_string())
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

    /// Asserts the batch is exactly the given upserts and removes, in that order.
    fn assert_batch(deltas: &[ThingDelta], expected: &[(String, Vec<String>, serde_json::Value)]) {
        assert_eq!(upserts(deltas), expected, "upserts, in order");
        assert_eq!(
            deltas.len(),
            expected.len() + removes(deltas).len(),
            "a poll emits only upserts and removes"
        );
        for delta in deltas {
            assert!(
                !matches!(delta, ThingDelta::Emit { .. }),
                "a poll never emits an event: {delta:?}"
            );
        }
    }

    fn tags(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|tag| (*tag).to_string()).collect()
    }

    fn trio(
        key: &str,
        schema: &str,
        state: serde_json::Value,
    ) -> (String, Vec<String>, serde_json::Value) {
        (key.to_string(), tags(&[schema]), state)
    }

    // -----------------------------------------------------------------------------------------
    // Poll spec
    // -----------------------------------------------------------------------------------------

    #[test]
    fn poll_spec_is_the_documented_get_and_validates() {
        for codec in [
            ShellyCodec::switch(),
            ShellyCodec::light(),
            ShellyCodec::cover(),
        ] {
            let spec = codec.poll_spec();
            assert_eq!(spec.relative_path, "/rpc/Shelly.GetStatus");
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
    fn switch_family_projects_state_and_every_meter() {
        let codec = ShellyCodec::switch();
        let (state, deltas) = decode(&codec, &ShellyState::default(), STATUS_FIXTURE);

        let kwh = 1234.5_f64 / 1000.0;
        assert_batch(
            &deltas,
            &[
                trio(
                    "switch/0",
                    SWITCH_SCHEMA_TAG,
                    serde_json::json!({ "on": true }),
                ),
                trio(
                    "switch/0/power",
                    POWER_SCHEMA_TAG,
                    serde_json::json!({ "watts": 12.5 }),
                ),
                trio(
                    "switch/0/energy",
                    ENERGY_SCHEMA_TAG,
                    serde_json::json!({ "kwh": kwh }),
                ),
                trio(
                    "switch/0/temperature",
                    TEMPERATURE_SCHEMA_TAG,
                    serde_json::json!({ "celsius": 34.5 }),
                ),
                trio(
                    "switch/1",
                    SWITCH_SCHEMA_TAG,
                    serde_json::json!({ "on": false }),
                ),
            ],
        );
        assert_eq!(
            state.channels,
            vec![
                channel(ShellyFamily::Switch, 0),
                channel(ShellyFamily::Switch, 1)
            ]
        );
    }

    #[test]
    fn light_family_projects_state_level_and_every_meter() {
        let codec = ShellyCodec::light();
        let (state, deltas) = decode(&codec, &ShellyState::default(), STATUS_FIXTURE);

        let level = 50.0_f64 / 100.0;
        let kwh = 10.0_f64 / 1000.0;
        assert_batch(
            &deltas,
            &[
                trio(
                    "light/0",
                    SWITCH_SCHEMA_TAG,
                    serde_json::json!({ "on": true }),
                ),
                trio(
                    "light/0/level",
                    BRIGHTNESS_SCHEMA_TAG,
                    serde_json::json!({ "level": level }),
                ),
                trio(
                    "light/0/power",
                    POWER_SCHEMA_TAG,
                    serde_json::json!({ "watts": 3.2 }),
                ),
                trio(
                    "light/0/energy",
                    ENERGY_SCHEMA_TAG,
                    serde_json::json!({ "kwh": kwh }),
                ),
                trio(
                    "light/0/temperature",
                    TEMPERATURE_SCHEMA_TAG,
                    serde_json::json!({ "celsius": 30.0 }),
                ),
            ],
        );
        assert_eq!(state.channels, vec![channel(ShellyFamily::Light, 0)]);
    }

    #[test]
    fn cover_family_projects_state_and_every_meter() {
        let codec = ShellyCodec::cover();
        let (state, deltas) = decode(&codec, &ShellyState::default(), STATUS_FIXTURE);

        let position = 40.0_f64 / 100.0;
        let kwh = 5.0_f64 / 1000.0;
        assert_batch(
            &deltas,
            &[
                trio(
                    "cover/0",
                    COVER_SCHEMA_TAG,
                    serde_json::json!({ "state": "stopped", "position": position }),
                ),
                trio(
                    "cover/0/power",
                    POWER_SCHEMA_TAG,
                    serde_json::json!({ "watts": 0.0 }),
                ),
                trio(
                    "cover/0/energy",
                    ENERGY_SCHEMA_TAG,
                    serde_json::json!({ "kwh": kwh }),
                ),
                trio(
                    "cover/0/temperature",
                    TEMPERATURE_SCHEMA_TAG,
                    serde_json::json!({ "celsius": 28.0 }),
                ),
            ],
        );
        assert_eq!(state.channels, vec![channel(ShellyFamily::Cover, 0)]);
    }

    #[test]
    fn hostile_and_malformed_status_keys_are_ignored() {
        let body = br#"{
            "switch:00": {"output": true},
            "switch:65": {"output": true},
            "switch:abc": {"output": true},
            "switch:-1": {"output": true},
            "switch: 1": {"output": true},
            "switch:": {"output": true},
            ":0": {"output": true},
            "switch:0x1": {"output": true},
            "Switch:0": {"output": true},
            "switch:0 ": {"output": true},
            "switch:1.0": {"output": true},
            "switch:0:1": {"output": true},
            "switch:+1": {"output": true},
            "switch:999999999999999999999999": {"output": true},
            "light:0": {"output": true},
            "cover:0": {"state": "open"},
            "pm1:0": {"apower": 10.0},
            "sys": {"uptime": 1},
            "wifi": {"rssi": -55},
            "switch:2": "not an object",
            "switch:3": 5,
            "switch:4": null,
            "switch:5": [1, 2, 3],
            "../switch:6": {"output": true},
            "switch:7/../../etc/passwd": {"output": true},
            "%2e%2e:8": {"output": true},
            "switch:%2e%2e": {"output": true},
            "switch:9/../10": {"output": true}
        }"#;

        // The switch family owns nothing at all in this document.
        let (state, deltas) = decode(&ShellyCodec::switch(), &ShellyState::default(), body);
        assert!(
            deltas.is_empty(),
            "no hostile key may become a thing: {deltas:?}"
        );
        assert!(
            state.channels.is_empty(),
            "no hostile key may become a channel: {state:?}"
        );

        // The light and cover entries are legitimate for their own codec and nothing else is.
        // Their reading keys were never upserted, so they are removed as stale.
        let (state, deltas) = decode(&ShellyCodec::light(), &ShellyState::default(), body);
        assert_eq!(state.channels, vec![channel(ShellyFamily::Light, 0)]);
        assert_eq!(
            keys(&deltas),
            vec![
                "light/0".to_string(),
                "light/0/level".to_string(),
                "light/0/power".to_string(),
                "light/0/energy".to_string(),
                "light/0/temperature".to_string(),
            ]
        );
        assert_eq!(upserts(&deltas).len(), 1, "only the state is projected");

        let (state, deltas) = decode(&ShellyCodec::cover(), &ShellyState::default(), body);
        assert_eq!(state.channels, vec![channel(ShellyFamily::Cover, 0)]);
        assert_eq!(
            keys(&deltas),
            vec![
                "cover/0".to_string(),
                "cover/0/power".to_string(),
                "cover/0/energy".to_string(),
                "cover/0/temperature".to_string(),
            ]
        );
        assert_eq!(upserts(&deltas).len(), 1, "only the state is projected");
    }

    #[test]
    fn no_device_string_ever_reaches_a_key() {
        let body = br#"{
            "switch:0": {
                "id": "../../etc/passwd",
                "source": "secret material",
                "output": true,
                "apower": 1.0,
                "aenergy": {"total": 2.0},
                "temperature": {"tC": 3.0}
            },
            "switch:0/../../admin": {"output": true},
            "switch:../1": {"output": true},
            "switch:1%2e%2e": {"output": true}
        }"#;

        let (state, deltas) = decode(&ShellyCodec::switch(), &ShellyState::default(), body);
        assert_eq!(state.channels, vec![channel(ShellyFamily::Switch, 0)]);
        assert!(!deltas.is_empty());

        for delta in &deltas {
            let raw = delta.key().as_str();
            assert!(raw.starts_with("switch/"), "{raw} keeps the family prefix");
            for forbidden in ["..", "%", ":", "\\", "@", "?", "#", " ", "\n"] {
                assert!(
                    !raw.contains(forbidden),
                    "{raw} must not contain {forbidden:?}"
                );
            }
            assert!(
                ThingKey::new(raw).is_ok(),
                "{raw} must still be a valid key"
            );
        }
    }

    #[test]
    fn wrong_typed_and_out_of_range_readings_produce_nothing() {
        let body = br#"{
            "switch:0": {
                "output": "yes",
                "apower": "12.5",
                "aenergy": {"total": -1.0},
                "temperature": {"tC": 1e9}
            },
            "switch:1": {
                "output": true,
                "apower": null,
                "aenergy": "nope",
                "temperature": 12.0
            },
            "light:0": {"output": true, "brightness": 150},
            "light:1": {"output": true, "brightness": -1},
            "light:2": {"output": true, "brightness": "50"},
            "cover:0": {"state": "open", "current_pos": 101}
        }"#;

        let (_, switch_deltas) = decode(&ShellyCodec::switch(), &ShellyState::default(), body);
        assert_batch(
            &switch_deltas,
            &[trio(
                "switch/1",
                SWITCH_SCHEMA_TAG,
                serde_json::json!({ "on": true }),
            )],
        );

        let (_, light_deltas) = decode(&ShellyCodec::light(), &ShellyState::default(), body);
        assert_batch(
            &light_deltas,
            &[
                trio(
                    "light/0",
                    SWITCH_SCHEMA_TAG,
                    serde_json::json!({ "on": true }),
                ),
                trio(
                    "light/1",
                    SWITCH_SCHEMA_TAG,
                    serde_json::json!({ "on": true }),
                ),
                trio(
                    "light/2",
                    SWITCH_SCHEMA_TAG,
                    serde_json::json!({ "on": true }),
                ),
            ],
        );

        let (_, cover_deltas) = decode(&ShellyCodec::cover(), &ShellyState::default(), body);
        assert_batch(
            &cover_deltas,
            &[trio(
                "cover/0",
                COVER_SCHEMA_TAG,
                serde_json::json!({ "state": "open", "position": 1.0 }),
            )],
        );
    }

    #[test]
    fn non_finite_numbers_never_become_readings() {
        // JSON cannot carry NaN or infinity: a parser either refuses the document outright or
        // hands back a value the codec must not publish. Either way no reading appears and
        // nothing panics.
        let body = br#"{"switch:0":{"output":true,"apower":1e999}}"#;
        match ShellyCodec::switch().decode_poll(&ShellyState::default(), 200, body) {
            Err(AlgebraError::Decode { .. }) => {}
            Ok((_, deltas)) => assert!(
                !deltas
                    .iter()
                    .any(|delta| delta.key().as_str().ends_with("/power")),
                "an out-of-range float must not become a power reading"
            ),
            Err(other) => panic!("unexpected error: {other:?}"),
        }

        // The finiteness guard itself, exercised on every value shape it must refuse.
        assert!(finite_number(None).is_none());
        assert!(finite_number(Some(&serde_json::json!("1.0"))).is_none());
        assert!(finite_number(Some(&serde_json::json!(null))).is_none());
        assert!(finite_number(Some(&serde_json::json!(true))).is_none());
        assert!(finite_number(Some(&serde_json::json!({}))).is_none());
        assert!(finite_number(Some(&serde_json::json!(1.5))) == Some(1.5));
    }

    #[test]
    fn implausible_power_and_energy_never_become_readings() {
        // Finite but absurd values are refused: a retained reading nobody can act on is worse
        // than none.
        let body = br#"{"switch:0":{"output":true,"apower":1e308,"aenergy":{"total":1e13}}}"#;
        let (_, deltas) = decode(&ShellyCodec::switch(), &ShellyState::default(), body);
        assert_batch(
            &deltas,
            &[trio(
                "switch/0",
                SWITCH_SCHEMA_TAG,
                serde_json::json!({ "on": true }),
            )],
        );
        assert_eq!(
            removes(&deltas),
            vec![
                "switch/0/power".to_string(),
                "switch/0/energy".to_string(),
                "switch/0/temperature".to_string(),
            ]
        );

        // The bounds themselves, in both directions.
        for (apower, total, expect_power, expect_energy) in [
            (1.0e6, 1.0e12, true, true),
            (-1.0e6, 0.0, true, true),
            (1.000_001e6, 1.0, false, true),
            (-1.000_001e6, 1.0, false, true),
            (0.0, 1.000_001e12, true, false),
            (0.0, -1.0, true, false),
        ] {
            let body = serde_json::json!({
                "switch:0": { "output": true, "apower": apower, "aenergy": { "total": total } }
            });
            let encoded = serde_json::to_vec(&body).expect("the fixture serializes");
            let (_, deltas) = decode(&ShellyCodec::switch(), &ShellyState::default(), &encoded);
            let keys: Vec<String> = upserts(&deltas)
                .iter()
                .map(|(key, _, _)| key.clone())
                .collect();
            assert_eq!(
                keys.iter().any(|key| key == "switch/0/power"),
                expect_power,
                "apower {apower}"
            );
            assert_eq!(
                keys.iter().any(|key| key == "switch/0/energy"),
                expect_energy,
                "aenergy.total {total}"
            );
        }
    }

    #[test]
    fn an_rpc_error_object_is_a_failure_in_both_decode_paths() {
        // Firmware may answer HTTP 200 with a JSON-RPC error object; only the numeric code is
        // ever reported, never the device's own message.
        let body = br#"{"code":-109,"message":"Current position unknown!"}"#;
        let codec = ShellyCodec::cover();
        let state = ShellyState::default();

        match codec.decode_poll(&state, 200, body) {
            Err(AlgebraError::UnexpectedStatus {
                status: seen,
                message,
            }) => {
                assert_eq!(seen, 200);
                assert_eq!(message, "Shelly RPC error -109");
                assert!(
                    !message.contains("Current position unknown"),
                    "the device text must not be echoed: {message}"
                );
            }
            other => panic!("an RPC error object must fail a poll, got {other:?}"),
        }

        match codec.decode_command_response(&state, &key("cover/0"), 200, body) {
            Err(AlgebraError::UnexpectedStatus {
                status: seen,
                message,
            }) => {
                assert_eq!(seen, 200);
                assert_eq!(message, "Shelly RPC error -109");
                assert!(
                    !message.contains("Current position unknown"),
                    "the device text must not be echoed: {message}"
                );
            }
            other => panic!("an RPC error object must fail a reply, got {other:?}"),
        }

        // A large unbounded device message is equally not echoed.
        let huge = "y".repeat(8192);
        let body = serde_json::json!({ "code": 42, "message": huge });
        let encoded = serde_json::to_vec(&body).expect("the fixture serializes");
        match codec.decode_poll(&state, 200, &encoded) {
            Err(AlgebraError::UnexpectedStatus { message, .. }) => {
                assert_eq!(message, "Shelly RPC error 42");
                assert!(message.len() < 64, "{message}");
            }
            other => panic!("an RPC error object must fail a poll, got {other:?}"),
        }

        // Only an integer `code` together with a string `message` is an error object: a status
        // document that happens to carry one field alone is still a status document.
        for body in [
            br#"{"code":-109}"#.as_slice(),
            br#"{"message":"Current position unknown!"}"#.as_slice(),
            br#"{"code":"-109","message":"nope"}"#.as_slice(),
            br#"{"code":-109,"message":42}"#.as_slice(),
            br#"{"code":1.5,"message":"nope"}"#.as_slice(),
            br#"[{"code":-109,"message":"nope"}]"#.as_slice(),
        ] {
            match codec.decode_poll(&state, 200, body) {
                Ok(_) | Err(AlgebraError::Decode { .. }) => {}
                other => panic!("{body:?} is not an RPC error object, got {other:?}"),
            }
        }
    }

    #[test]
    fn cover_state_words_map_to_positions() {
        // The word as it is projected: recognised words survive ASCII-lowercasing, anything
        // else becomes the literal "unknown".
        let cases: [(&str, &str, Option<serde_json::Value>); 8] = [
            ("open", "open", Some(serde_json::json!(1.0))),
            ("closed", "closed", Some(serde_json::json!(0.0))),
            ("opening", "opening", None),
            ("closing", "closing", None),
            ("stopped", "stopped", None),
            ("calibrating", "calibrating", None),
            ("Jammed", "unknown", None),
            ("OPEN", "open", Some(serde_json::json!(1.0))),
        ];

        for (word, projected, expected_position) in cases {
            // Without a reported position, only the two words that determine one supply it.
            let body = format!(r#"{{"cover:0":{{"state":"{word}"}}}}"#);
            let (_, deltas) = decode(
                &ShellyCodec::cover(),
                &ShellyState::default(),
                body.as_bytes(),
            );
            let mut expected = serde_json::Map::new();
            expected.insert(
                "state".to_string(),
                serde_json::Value::String(projected.to_string()),
            );
            if let Some(position) = expected_position.clone() {
                expected.insert("position".to_string(), position);
            }
            assert_batch(
                &deltas,
                &[trio(
                    "cover/0",
                    COVER_SCHEMA_TAG,
                    serde_json::Value::Object(expected),
                )],
            );

            // A reported position always wins over the word.
            let body = format!(r#"{{"cover:0":{{"state":"{word}","current_pos":40}}}}"#);
            let (_, deltas) = decode(
                &ShellyCodec::cover(),
                &ShellyState::default(),
                body.as_bytes(),
            );
            let position = 40.0_f64 / 100.0;
            assert_batch(
                &deltas,
                &[trio(
                    "cover/0",
                    COVER_SCHEMA_TAG,
                    serde_json::json!({ "state": projected, "position": position }),
                )],
            );
        }
    }

    #[test]
    fn an_unrecognised_cover_state_word_never_reaches_the_payload() {
        // A hostile or simply unexpected word is bounded by the allowlist: no device string of
        // any length can be copied into the retained cover@1 payload.
        let long = "x".repeat(4096);
        for word in [
            "Jammed".to_string(),
            "open; rm -rf /".to_string(),
            "{\"state\":\"open\"}".to_string(),
            long,
        ] {
            let body = serde_json::json!({ "cover:0": { "state": word } });
            let encoded = serde_json::to_vec(&body).expect("the fixture serializes");
            let (_, deltas) = decode(&ShellyCodec::cover(), &ShellyState::default(), &encoded);
            assert_batch(
                &deltas,
                &[trio(
                    "cover/0",
                    COVER_SCHEMA_TAG,
                    serde_json::json!({ "state": "unknown" }),
                )],
            );
        }
    }

    #[test]
    fn cover_state_needs_a_usable_word_or_a_usable_position() {
        // Neither a word nor a position: there is nothing to say about the state, so the codec
        // says so. The state key is upserted as `{"state":"unknown"}` and is never removed, so the
        // cover the device still reports stays mounted, honest and commandable.
        for body in [
            br#"{"cover:0":{}}"#.as_slice(),
            br#"{"cover:0":{"state":42}}"#.as_slice(),
            br#"{"cover:0":{"state":""}}"#.as_slice(),
            br#"{"cover:0":{"state":null,"current_pos":"40"}}"#.as_slice(),
            br#"{"cover:0":{"current_pos":101}}"#.as_slice(),
            br#"{"cover:0":{"current_pos":-1}}"#.as_slice(),
        ] {
            let (state, deltas) = decode(&ShellyCodec::cover(), &ShellyState::default(), body);
            assert_batch(
                &deltas,
                &[trio(
                    "cover/0",
                    COVER_SCHEMA_TAG,
                    serde_json::json!({ "state": "unknown" }),
                )],
            );
            assert_eq!(
                removes(&deltas),
                vec![
                    "cover/0/power".to_string(),
                    "cover/0/energy".to_string(),
                    "cover/0/temperature".to_string(),
                ],
                "only the reading keys are stale for {body:?}"
            );
            assert!(
                !removes(&deltas).contains(&"cover/0".to_string()),
                "a present channel's state key is never removed: {body:?}"
            );
            assert_eq!(state.channels, vec![channel(ShellyFamily::Cover, 0)]);

            // The two layers agree: the channel is still listed, so it must still be commandable.
            // The interpreter rejects any command whose key is inactive before it calls
            // encode_command, so a removed state key would make `stop` impossible.
            let stop = ShellyCommand {
                action: Some("stop".to_string()),
                ..ShellyCommand::default()
            };
            let spec = ShellyCodec::cover()
                .encode_command(&state, &key("cover/0"), stop)
                .unwrap_or_else(|err| {
                    panic!("a present cover stays commandable for {body:?}: {err}")
                });
            assert_eq!(spec.relative_path, "/rpc/Cover.Stop");
        }

        // A position alone is still a usable fact.
        let (_, deltas) = decode(
            &ShellyCodec::cover(),
            &ShellyState::default(),
            br#"{"cover:0":{"current_pos":0}}"#,
        );
        assert_batch(
            &deltas,
            &[trio(
                "cover/0",
                COVER_SCHEMA_TAG,
                serde_json::json!({ "position": 0.0 }),
            )],
        );
    }

    #[test]
    fn vanished_channels_are_removed_with_their_readings() {
        let codec = ShellyCodec::switch();
        let (state, _) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"switch:0":{"output":true},"switch:1":{"output":false}}"#,
        );
        assert_eq!(
            state.channels,
            vec![
                channel(ShellyFamily::Switch, 0),
                channel(ShellyFamily::Switch, 1)
            ]
        );

        let (next, deltas) = decode(&codec, &state, br#"{"switch:1":{"output":false}}"#);
        assert!(upserts(&deltas).len() == 1, "switch/1 is still projected");
        // Stale keys of the still-present channel come first, then the vanished channel with
        // every reading it owned.
        assert_eq!(
            removes(&deltas),
            vec![
                "switch/1/power".to_string(),
                "switch/1/energy".to_string(),
                "switch/1/temperature".to_string(),
                "switch/0".to_string(),
                "switch/0/power".to_string(),
                "switch/0/energy".to_string(),
                "switch/0/temperature".to_string(),
            ]
        );
        assert_eq!(next.channels, vec![channel(ShellyFamily::Switch, 1)]);
    }

    #[test]
    fn a_vanished_light_loses_its_level_too() {
        let codec = ShellyCodec::light();
        let (state, _) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"light:0":{"output":true,"brightness":10}}"#,
        );
        let (_, deltas) = decode(&codec, &state, br#"{"light:1":{"output":true}}"#);
        assert_eq!(
            removes(&deltas),
            vec![
                "light/1/level".to_string(),
                "light/1/power".to_string(),
                "light/1/energy".to_string(),
                "light/1/temperature".to_string(),
                "light/0".to_string(),
                "light/0/power".to_string(),
                "light/0/energy".to_string(),
                "light/0/temperature".to_string(),
                "light/0/level".to_string(),
            ]
        );
    }

    #[test]
    fn a_reading_that_stops_being_reported_is_removed() {
        let codec = ShellyCodec::switch();
        let (state, first) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"switch:0":{"output":true,"apower":12.5,"temperature":{"tC":30.0}}}"#,
        );
        // Nothing was ever upserted for energy, so that key is stale from the first poll on.
        assert_eq!(removes(&first), vec!["switch/0/energy".to_string()]);

        // The device stops reporting power: the power key is stale, and so is the energy key it
        // never reported at all.
        let (_, deltas) = decode(
            &codec,
            &state,
            br#"{"switch:0":{"output":true,"temperature":{"tC":30.0}}}"#,
        );
        assert_eq!(
            removes(&deltas),
            vec!["switch/0/power".to_string(), "switch/0/energy".to_string()]
        );
        assert_eq!(
            upserts(&deltas)
                .iter()
                .map(|(key, _, _)| key.clone())
                .collect::<Vec<_>>(),
            vec!["switch/0".to_string(), "switch/0/temperature".to_string()]
        );
    }

    #[test]
    fn a_state_that_becomes_unusable_keeps_its_key_and_stays_commandable() {
        let codec = ShellyCodec::switch();
        let (state, _) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"switch:0":{"output":true}}"#,
        );

        // The device now reports something that is not a boolean. Neither an upsert nor a remove
        // is produced for the state key: the last known state stays on the bus, so the channel
        // stays mounted and commandable. Only the reading keys are stale.
        let (next, deltas) = decode(&codec, &state, br#"{"switch:0":{"output":"yes"}}"#);
        assert!(upserts(&deltas).is_empty());
        assert_eq!(
            removes(&deltas),
            vec![
                "switch/0/power".to_string(),
                "switch/0/energy".to_string(),
                "switch/0/temperature".to_string(),
            ]
        );
        assert!(
            !removes(&deltas).contains(&"switch/0".to_string()),
            "a present channel's state key is never removed"
        );
        assert_eq!(next.channels, vec![channel(ShellyFamily::Switch, 0)]);

        // The codec still lists the channel, so the key must still be commandable.
        let on = ShellyCommand {
            on: Some(true),
            ..ShellyCommand::default()
        };
        codec
            .encode_command(&next, &key("switch/0"), on)
            .expect("a present channel stays commandable");
    }

    #[test]
    fn a_light_with_an_unusable_output_keeps_its_key_and_stays_commandable() {
        let codec = ShellyCodec::light();
        let (state, _) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"light:0":{"output":true,"brightness":50}}"#,
        );

        let (next, deltas) = decode(&codec, &state, br#"{"light:0":{"output":null}}"#);
        assert!(upserts(&deltas).is_empty());
        assert_eq!(
            removes(&deltas),
            vec![
                "light/0/level".to_string(),
                "light/0/power".to_string(),
                "light/0/energy".to_string(),
                "light/0/temperature".to_string(),
            ]
        );
        assert_eq!(next.channels, vec![channel(ShellyFamily::Light, 0)]);

        let on = ShellyCommand {
            on: Some(true),
            ..ShellyCommand::default()
        };
        codec
            .encode_command(&next, &key("light/0"), on)
            .expect("a present light stays commandable");
    }

    #[test]
    fn a_document_without_any_component_key_is_not_a_status_document() {
        let codec = ShellyCodec::switch();
        let (state, _) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"switch:0":{"output":true},"switch:1":{"output":false}}"#,
        );

        // A body that carries no component-style key at all is not a status document: reading it
        // as "every channel vanished" would wipe the whole device and make every channel
        // uncommandable until the next good poll. It is refused, and no Remove is produced.
        for body in [
            b"{}".as_slice(),
            br#"{"error":{"code":-1}}"#.as_slice(),
            br#"{"sys":{"uptime":1},"wifi":{"connected":true}}"#.as_slice(),
        ] {
            match codec.decode_poll(&state, 200, body) {
                Err(AlgebraError::Decode { message }) => {
                    assert_eq!(message, "response is not a Shelly status document");
                }
                other => panic!("{body:?} must be refused, got {other:?}"),
            }
        }

        // Before any channel is known there is nothing to wipe, so the same body decodes.
        let (empty, deltas) = decode(&codec, &ShellyState::default(), b"{}");
        assert!(deltas.is_empty());
        assert!(empty.channels.is_empty());

        // A document that carries component-style keys for another family is a real status
        // document, so this family's vanished channels are still removed.
        let (next, deltas) = decode(
            &codec,
            &state,
            br#"{"light:0":{"output":true},"pm1:0":{"apower":1.0}}"#,
        );
        assert!(upserts(&deltas).is_empty());
        assert_eq!(
            removes(&deltas),
            vec![
                "switch/0".to_string(),
                "switch/0/power".to_string(),
                "switch/0/energy".to_string(),
                "switch/0/temperature".to_string(),
                "switch/1".to_string(),
                "switch/1/power".to_string(),
                "switch/1/energy".to_string(),
                "switch/1/temperature".to_string(),
            ]
        );
        assert!(next.channels.is_empty());
    }

    #[test]
    fn a_poll_marks_the_state_as_polled() {
        let (state, _) = decode(
            &ShellyCodec::switch(),
            &ShellyState::default(),
            br#"{"switch:0":{"output":true}}"#,
        );
        assert!(state.polled, "a decoded poll marks the state as polled");
        assert!(!ShellyState::default().polled, "the default is unpolled");
    }

    #[test]
    fn reappearing_channels_are_projected_again() {
        let codec = ShellyCodec::switch();
        let (state, _) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"switch:0":{"output":true}}"#,
        );
        let (gone, deltas) = decode(&codec, &state, br#"{"switch:1":{"output":true}}"#);
        assert!(removes(&deltas).contains(&"switch/0".to_string()));

        let (back, deltas) = decode(
            &codec,
            &gone,
            br#"{"switch:0":{"output":true},"switch:1":{"output":true}}"#,
        );
        // Both channels are present and both states are projected again; only the meter keys
        // neither ever reported are stale.
        assert_eq!(
            removes(&deltas),
            vec![
                "switch/0/power".to_string(),
                "switch/0/energy".to_string(),
                "switch/0/temperature".to_string(),
                "switch/1/power".to_string(),
                "switch/1/energy".to_string(),
                "switch/1/temperature".to_string(),
            ]
        );
        assert_eq!(
            upserts(&deltas)
                .iter()
                .map(|(key, _, _)| key.clone())
                .collect::<Vec<_>>(),
            vec!["switch/0".to_string(), "switch/1".to_string()]
        );
        assert_eq!(
            back.channels,
            vec![
                channel(ShellyFamily::Switch, 0),
                channel(ShellyFamily::Switch, 1)
            ]
        );
    }

    #[test]
    fn next_state_lists_channels_ascending() {
        let body = br#"{"switch:3":{"output":true},"switch:1":{"output":true},"switch:2":{"output":true},"switch:0":{"output":true}}"#;
        let (state, deltas) = decode(&ShellyCodec::switch(), &ShellyState::default(), body);
        assert_eq!(
            state.channels,
            vec![
                channel(ShellyFamily::Switch, 0),
                channel(ShellyFamily::Switch, 1),
                channel(ShellyFamily::Switch, 2),
                channel(ShellyFamily::Switch, 3),
            ]
        );
        assert_eq!(
            upserts(&deltas)
                .iter()
                .map(|(key, _, _)| key.clone())
                .collect::<Vec<_>>(),
            vec![
                "switch/0".to_string(),
                "switch/1".to_string(),
                "switch/2".to_string(),
                "switch/3".to_string(),
            ]
        );
    }

    #[test]
    fn index_bounds_are_exactly_the_documented_ones() {
        let body = format!(
            r#"{{"switch:{}":{{"output":true}},"switch:{}":{{"output":true}}}}"#,
            MAX_CHANNEL_INDEX,
            MAX_CHANNEL_INDEX + 1
        );
        let (state, deltas) = decode(
            &ShellyCodec::switch(),
            &ShellyState::default(),
            body.as_bytes(),
        );
        assert_eq!(
            state.channels,
            vec![channel(ShellyFamily::Switch, MAX_CHANNEL_INDEX)]
        );
        assert_eq!(upserts(&deltas).len(), 1);
    }

    #[test]
    fn decode_poll_rejects_non_2xx_non_json_and_non_object_bodies() {
        let codec = ShellyCodec::switch();
        let state = ShellyState::default();

        for status in [0_u16, 199, 300, 401, 404, 500, 503] {
            match codec.decode_poll(&state, status, b"{}") {
                Err(AlgebraError::UnexpectedStatus {
                    status: seen,
                    message,
                }) => {
                    assert_eq!(seen, status);
                    assert!(message.contains(&status.to_string()), "{message}");
                }
                other => panic!("status {status} must be rejected, got {other:?}"),
            }
        }

        for body in [
            b"".as_slice(),
            b"not json",
            b"<html>",
            b"[1, 2, 3]",
            br#""a string""#,
            b"42",
            b"null",
        ] {
            assert!(
                matches!(
                    codec.decode_poll(&state, 200, body),
                    Err(AlgebraError::Decode { .. })
                ),
                "{body:?} must be a decode failure"
            );
        }
    }

    #[test]
    fn decoding_the_same_bytes_twice_is_identical() {
        for codec in [
            ShellyCodec::switch(),
            ShellyCodec::light(),
            ShellyCodec::cover(),
        ] {
            let state = ShellyState::default();
            let first = decode(&codec, &state, STATUS_FIXTURE);
            let second = decode(&codec, &state, STATUS_FIXTURE);
            assert_eq!(first, second, "the codec is a function: replay is exact");
            assert_eq!(
                state,
                ShellyState::default(),
                "the input state is untouched"
            );
        }
    }

    // -----------------------------------------------------------------------------------------
    // Keys
    // -----------------------------------------------------------------------------------------

    #[test]
    fn key_helpers_round_trip_and_reject_non_canonical_forms() {
        for (family, word) in [
            (ShellyFamily::Switch, "switch"),
            (ShellyFamily::Light, "light"),
            (ShellyFamily::Cover, "cover"),
        ] {
            let parsed = parse_channel_key(&key(&format!("{word}/7"))).expect("canonical key");
            assert_eq!(parsed, channel(family, 7));
            assert_eq!(
                channel_key(channel(family, 7)).expect("key").as_str(),
                format!("{word}/7")
            );
            assert_eq!(
                reading_key(channel(family, 7), ShellyReading::Power)
                    .expect("reading key")
                    .as_str(),
                format!("{word}/7/power")
            );
        }

        for raw in [
            "switch",
            "switch/0/power",
            "switch/00",
            "switch/01",
            "switch/abc",
            "switch/-1",
            "switch/1.0",
            "switch/0x1",
            "Switch/0",
            "switches/0",
            "switch/65",
            "switch/99999999999999999999999",
        ] {
            assert!(
                matches!(
                    parse_channel_key(&key(raw)),
                    Err(AlgebraError::UnknownThing { .. })
                ),
                "{raw} must not parse as a channel"
            );
        }

        // The key grammar refuses these outright, so they can never even reach the parser.
        for raw in [
            "switch/+1",
            "switch/ 1",
            "switch:0",
            "switch/0/../1",
            "/switch/0",
            "switch/0/",
            "switch//0",
            "../switch/0",
        ] {
            assert!(ThingKey::new(raw).is_err(), "{raw} is not a key at all");
        }

        // Every reading segment and its schema.
        for (reading, segment, schema) in [
            (ShellyReading::Power, "power", POWER_SCHEMA_TAG),
            (ShellyReading::Energy, "energy", ENERGY_SCHEMA_TAG),
            (
                ShellyReading::Temperature,
                "temperature",
                TEMPERATURE_SCHEMA_TAG,
            ),
            (ShellyReading::Brightness, "level", BRIGHTNESS_SCHEMA_TAG),
        ] {
            assert_eq!(reading.key_segment(), segment);
            assert_eq!(reading.schema_tag(), schema);
        }

        // Brightness belongs to the light family only.
        assert!(reading_key(channel(ShellyFamily::Light, 0), ShellyReading::Brightness).is_ok());
        for family in [ShellyFamily::Switch, ShellyFamily::Cover] {
            assert!(
                matches!(
                    reading_key(channel(family, 0), ShellyReading::Brightness),
                    Err(AlgebraError::InvalidKey { .. })
                ),
                "{family:?} has no level"
            );
        }

        // An out-of-range index can never be turned into a key.
        for family in [
            ShellyFamily::Switch,
            ShellyFamily::Light,
            ShellyFamily::Cover,
        ] {
            let too_big = channel(family, MAX_CHANNEL_INDEX + 1);
            assert!(matches!(
                channel_key(too_big),
                Err(AlgebraError::InvalidKey { .. })
            ));
            assert!(matches!(
                reading_key(too_big, ShellyReading::Power),
                Err(AlgebraError::InvalidKey { .. })
            ));
        }
    }

    #[test]
    fn family_metadata_matches_the_contract() {
        assert_eq!(ShellyFamily::default(), ShellyFamily::Switch);
        assert_eq!(ShellyFamily::Switch.as_str(), "switch");
        assert_eq!(ShellyFamily::Light.as_str(), "light");
        assert_eq!(ShellyFamily::Cover.as_str(), "cover");

        assert_eq!(ShellyFamily::Switch.command_schema_tag(), "switch@1");
        assert_eq!(ShellyFamily::Light.command_schema_tag(), "switch@1");
        assert_eq!(ShellyFamily::Cover.command_schema_tag(), "cover@1");

        assert_eq!(ShellyFamily::Switch.state_schema_tag(), "switch@1");
        assert_eq!(ShellyFamily::Light.state_schema_tag(), "switch@1");
        assert_eq!(ShellyFamily::Cover.state_schema_tag(), "cover@1");

        assert_eq!(ShellyCodec::default().family(), ShellyFamily::Switch);
        assert_eq!(
            ShellyCodec::new(ShellyFamily::Cover).family(),
            ShellyFamily::Cover
        );
        assert_eq!(ShellyCodec::switch().family(), ShellyFamily::Switch);
        assert_eq!(ShellyCodec::light().family(), ShellyFamily::Light);
        assert_eq!(ShellyCodec::cover().family(), ShellyFamily::Cover);

        for tag in [
            SWITCH_SCHEMA_TAG,
            BRIGHTNESS_SCHEMA_TAG,
            COVER_SCHEMA_TAG,
            POWER_SCHEMA_TAG,
            ENERGY_SCHEMA_TAG,
            TEMPERATURE_SCHEMA_TAG,
        ] {
            SchemaTag::new(tag).expect("every declared tag is a valid schema tag");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Commands
    // -----------------------------------------------------------------------------------------

    fn query(spec: &HttpSpec) -> Vec<(String, String)> {
        spec.query.clone()
    }

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn switch_commands_encode_the_documented_request() {
        let codec = ShellyCodec::switch();
        let state = ShellyState::default();

        for (on, word) in [(true, "true"), (false, "false")] {
            let spec = codec
                .encode_command(
                    &state,
                    &key("switch/0"),
                    ShellyCommand {
                        on: Some(on),
                        ..ShellyCommand::default()
                    },
                )
                .expect("switch command encodes");
            assert_eq!(spec.relative_path, "/rpc/Switch.Set");
            assert_eq!(spec.method.as_str(), "GET");
            assert!(spec.body.is_none());
            assert_eq!(query(&spec), pairs(&[("id", "0"), ("on", word)]));
            spec.validate().expect("the host will accept this spec");
        }

        let spec = codec
            .encode_command(
                &state,
                &key("switch/64"),
                ShellyCommand {
                    on: Some(true),
                    ..ShellyCommand::default()
                },
            )
            .expect("switch command encodes");
        assert_eq!(query(&spec), pairs(&[("id", "64"), ("on", "true")]));
    }

    #[test]
    fn switch_commands_reject_everything_but_on() {
        let codec = ShellyCodec::switch();
        let state = ShellyState::default();
        let target = key("switch/0");

        let rejected = [
            ShellyCommand::default(),
            ShellyCommand {
                on: Some(true),
                level: Some(0.5),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                on: Some(true),
                position: Some(0.5),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                on: Some(true),
                tilt: Some(0.5),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                on: Some(true),
                action: Some("open".to_string()),
                ..ShellyCommand::default()
            },
        ];
        for cmd in rejected {
            assert!(
                matches!(
                    codec.encode_command(&state, &target, cmd.clone()),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "{cmd:?} must be unsupported"
            );
        }
    }

    #[test]
    fn light_commands_encode_the_documented_request() {
        let codec = ShellyCodec::light();
        let state = ShellyState::default();
        let target = key("light/3");

        let both = codec
            .encode_command(
                &state,
                &target,
                ShellyCommand {
                    on: Some(true),
                    level: Some(0.5),
                    ..ShellyCommand::default()
                },
            )
            .expect("light command encodes");
        assert_eq!(both.relative_path, "/rpc/Light.Set");
        assert_eq!(both.method.as_str(), "GET");
        assert_eq!(
            query(&both),
            pairs(&[("id", "3"), ("on", "true"), ("brightness", "50")])
        );
        both.validate().expect("the host will accept this spec");

        let only_on = codec
            .encode_command(
                &state,
                &target,
                ShellyCommand {
                    on: Some(false),
                    ..ShellyCommand::default()
                },
            )
            .expect("light command encodes");
        assert_eq!(query(&only_on), pairs(&[("id", "3"), ("on", "false")]));

        let only_level = codec
            .encode_command(
                &state,
                &target,
                ShellyCommand {
                    level: Some(1.0),
                    ..ShellyCommand::default()
                },
            )
            .expect("light command encodes");
        assert_eq!(
            query(&only_level),
            pairs(&[("id", "3"), ("brightness", "100")])
        );

        // Percentages are whole numbers, rounded and clamped.
        for (level, expected) in [
            (0.0, "0"),
            (0.001, "0"),
            (0.004, "0"),
            (0.005, "1"),
            (0.333, "33"),
            (0.999, "100"),
            (1.0, "100"),
        ] {
            let spec = codec
                .encode_command(
                    &state,
                    &target,
                    ShellyCommand {
                        level: Some(level),
                        ..ShellyCommand::default()
                    },
                )
                .expect("light command encodes");
            assert_eq!(
                query(&spec),
                pairs(&[("id", "3"), ("brightness", expected)]),
                "level {level}"
            );
            spec.validate().expect("valid spec");
        }
    }

    #[test]
    fn light_commands_reject_foreign_fields_and_bad_levels() {
        let codec = ShellyCodec::light();
        let state = ShellyState::default();
        let target = key("light/0");

        for level in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let cmd = ShellyCommand {
                on: Some(true),
                level: Some(level),
                ..ShellyCommand::default()
            };
            assert!(
                matches!(
                    codec.encode_command(&state, &target, cmd),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "level {level} must be unsupported"
            );
        }

        for cmd in [
            ShellyCommand::default(),
            ShellyCommand {
                on: Some(true),
                position: Some(0.5),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                on: Some(true),
                tilt: Some(0.5),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                on: Some(true),
                action: Some("open".to_string()),
                ..ShellyCommand::default()
            },
        ] {
            assert!(
                matches!(
                    codec.encode_command(&state, &target, cmd.clone()),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "{cmd:?} must be unsupported"
            );
        }
    }

    #[test]
    fn cover_commands_encode_the_documented_requests() {
        let codec = ShellyCodec::cover();
        let state = ShellyState::default();
        let target = key("cover/2");

        // The verbs use the calibration-independent RPCs: Cover.Open and Cover.Close work on an
        // uncalibrated cover, while Cover.GoToPosition would be refused.
        for (action, path) in [
            ("open", "/rpc/Cover.Open"),
            ("OPEN", "/rpc/Cover.Open"),
            ("Open", "/rpc/Cover.Open"),
            ("close", "/rpc/Cover.Close"),
            ("CLOSE", "/rpc/Cover.Close"),
            ("Close", "/rpc/Cover.Close"),
            ("stop", "/rpc/Cover.Stop"),
            ("STOP", "/rpc/Cover.Stop"),
            ("Stop", "/rpc/Cover.Stop"),
        ] {
            let spec = codec
                .encode_command(
                    &state,
                    &target,
                    ShellyCommand {
                        action: Some(action.to_string()),
                        ..ShellyCommand::default()
                    },
                )
                .expect("cover command encodes");
            assert_eq!(spec.relative_path, path, "action {action}");
            assert_eq!(spec.method.as_str(), "GET");
            assert!(spec.body.is_none());
            assert_eq!(query(&spec), pairs(&[("id", "2")]), "action {action}");
            spec.validate().expect("the host will accept this spec");
        }

        // Only an explicit position uses GoToPosition, and `id` always comes before `pos`.
        for (position, expected) in [(0.0, "0"), (0.25, "25"), (0.5, "50"), (1.0, "100")] {
            let spec = codec
                .encode_command(
                    &state,
                    &target,
                    ShellyCommand {
                        position: Some(position),
                        ..ShellyCommand::default()
                    },
                )
                .expect("cover command encodes");
            assert_eq!(spec.relative_path, "/rpc/Cover.GoToPosition");
            assert_eq!(
                query(&spec),
                pairs(&[("id", "2"), ("pos", expected)]),
                "position {position}"
            );
            spec.validate().expect("valid spec");
        }
    }

    #[test]
    fn a_cover_action_never_carries_a_position() {
        let codec = ShellyCodec::cover();
        let state = ShellyState::default();
        let target = key("cover/0");

        // Whatever the values, an action combined with a position is rejected: the action would
        // otherwise silently override the position, which on a Critical schema is an unexpected
        // actuation.
        for action in ["open", "close", "stop", "OPEN", "explode", ""] {
            for position in [
                0.0,
                0.49,
                0.5,
                0.7,
                1.0,
                -0.1,
                1.1,
                f64::NAN,
                f64::INFINITY,
                f64::NEG_INFINITY,
            ] {
                let cmd = ShellyCommand {
                    action: Some(action.to_string()),
                    position: Some(position),
                    ..ShellyCommand::default()
                };
                assert!(
                    matches!(
                        codec.encode_command(&state, &target, cmd.clone()),
                        Err(AlgebraError::UnsupportedCommand { .. })
                    ),
                    "{cmd:?} must be unsupported"
                );
            }
        }

        // Either alone is still fine.
        for cmd in [
            ShellyCommand {
                action: Some("open".to_string()),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                position: Some(0.7),
                ..ShellyCommand::default()
            },
        ] {
            codec
                .encode_command(&state, &target, cmd.clone())
                .expect("a single-field cover command encodes");
        }
    }

    #[test]
    fn cover_commands_reject_what_they_cannot_express() {
        let codec = ShellyCodec::cover();
        let state = ShellyState::default();
        let target = key("cover/0");

        let rejected = [
            // Nothing to do.
            ShellyCommand::default(),
            // Tilt is never expressible.
            ShellyCommand {
                action: Some("open".to_string()),
                tilt: Some(0.5),
                ..ShellyCommand::default()
            },
            // Fields that belong to another family.
            ShellyCommand {
                action: Some("open".to_string()),
                on: Some(true),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                action: Some("open".to_string()),
                level: Some(0.5),
                ..ShellyCommand::default()
            },
            // Out of range.
            ShellyCommand {
                position: Some(-0.1),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                position: Some(1.1),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                position: Some(f64::NAN),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                position: Some(f64::INFINITY),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                position: Some(f64::NEG_INFINITY),
                ..ShellyCommand::default()
            },
            // Unknown verbs.
            ShellyCommand {
                action: Some("explode".to_string()),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                action: Some(String::new()),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                action: Some("open all".to_string()),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                action: Some("../open".to_string()),
                ..ShellyCommand::default()
            },
        ];

        for cmd in rejected {
            assert!(
                matches!(
                    codec.encode_command(&state, &target, cmd.clone()),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "{cmd:?} must be unsupported"
            );
        }
    }

    #[test]
    fn commands_for_keys_this_codec_does_not_own_are_rejected() {
        let state = ShellyState::default();
        let cases = [
            (
                ShellyCodec::switch(),
                ShellyCommand {
                    on: Some(true),
                    ..ShellyCommand::default()
                },
            ),
            (
                ShellyCodec::light(),
                ShellyCommand {
                    on: Some(true),
                    ..ShellyCommand::default()
                },
            ),
            (
                ShellyCodec::cover(),
                ShellyCommand {
                    action: Some("stop".to_string()),
                    ..ShellyCommand::default()
                },
            ),
        ];

        for (codec, cmd) in cases {
            let owned = format!("{}/0", codec.family().as_str());
            codec
                .encode_command(&state, &key(&owned), cmd.clone())
                .expect("the owned channel encodes");

            for raw in [
                "switch/0/power",
                "switch/0/level",
                "switch/00",
                "switch/abc",
                "switch/-1",
                "switch/65",
                "switch",
                "other/0",
                "Switch/0",
            ] {
                let foreign = key(raw);
                match codec.encode_command(&state, &foreign, cmd.clone()) {
                    Err(AlgebraError::UnknownThing { key: rejected }) => {
                        assert_eq!(rejected, foreign, "{raw}");
                    }
                    other => panic!("{raw} must be rejected, got {other:?}"),
                }
            }
        }

        // A key of another family is unknown to this codec even though it is a real channel.
        let on = ShellyCommand {
            on: Some(true),
            ..ShellyCommand::default()
        };
        let stop = ShellyCommand {
            action: Some("stop".to_string()),
            ..ShellyCommand::default()
        };
        assert!(matches!(
            ShellyCodec::switch().encode_command(&state, &key("light/0"), on.clone()),
            Err(AlgebraError::UnknownThing { .. })
        ));
        assert!(matches!(
            ShellyCodec::light().encode_command(&state, &key("cover/0"), on),
            Err(AlgebraError::UnknownThing { .. })
        ));
        assert!(matches!(
            ShellyCodec::cover().encode_command(&state, &key("switch/0"), stop),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn a_channel_the_device_never_reported_is_not_commandable_once_polled() {
        let codec = ShellyCodec::switch();
        let on = ShellyCommand {
            on: Some(true),
            ..ShellyCommand::default()
        };

        // Before any poll the codec knows nothing, so every key of its own family stays
        // commandable.
        codec
            .encode_command(&ShellyState::default(), &key("switch/1"), on.clone())
            .expect("an unpolled codec still encodes");

        let (state, _) = decode(
            &codec,
            &ShellyState::default(),
            br#"{"switch:0":{"output":true}}"#,
        );
        assert!(state.polled);

        // The reported channel is still commandable.
        codec
            .encode_command(&state, &key("switch/0"), on.clone())
            .expect("a reported channel encodes");

        // A channel this device never reported is not.
        for raw in ["switch/1", "switch/64"] {
            let never = key(raw);
            match codec.encode_command(&state, &never, on.clone()) {
                Err(AlgebraError::UnknownThing { key: rejected }) => {
                    assert_eq!(rejected, never, "{raw}");
                }
                other => panic!("{raw} must be unknown once polled, got {other:?}"),
            }
        }

        // A channel that vanishes stops being commandable too.
        let (next, _) = decode(&codec, &state, br#"{"switch:1":{"output":true}}"#);
        assert!(matches!(
            codec.encode_command(&next, &key("switch/0"), on),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn every_emitted_spec_passes_validation() {
        let state = ShellyState::default();
        let commands = [
            ShellyCommand {
                on: Some(true),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                on: Some(false),
                level: Some(0.0),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                level: Some(1.0),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                position: Some(0.0),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                position: Some(1.0),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                action: Some("open".to_string()),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                action: Some("close".to_string()),
                ..ShellyCommand::default()
            },
            ShellyCommand {
                action: Some("stop".to_string()),
                ..ShellyCommand::default()
            },
        ];

        for codec in [
            ShellyCodec::switch(),
            ShellyCodec::light(),
            ShellyCodec::cover(),
        ] {
            codec.poll_spec().validate().expect("poll spec is safe");
            let owned = format!("{}/0", codec.family().as_str());
            for index in [0_u32, 1, 63, MAX_CHANNEL_INDEX] {
                let target = key(&format!("{}/{index}", codec.family().as_str()));
                for cmd in &commands {
                    if let Ok(spec) = codec.encode_command(&state, &target, cmd.clone()) {
                        spec.validate().unwrap_or_else(|err| {
                            panic!("spec for {owned} is not host-safe: {err}")
                        });
                        assert!(spec.relative_path.starts_with("/rpc/"));
                        assert!(!spec.relative_path.contains("://"));
                        for (name, value) in &spec.query {
                            assert!(
                                name.bytes().all(|byte| byte.is_ascii_alphanumeric()),
                                "query name {name} is a fixed literal"
                            );
                            assert!(
                                value
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
                                "query value {value} is numeric or a fixed word"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_command_payload_with_extra_fields_never_deserializes() {
        assert!(serde_json::from_value::<ShellyCommand>(serde_json::json!({
            "on": true,
            "brightness": 50
        }))
        .is_err());
        assert!(serde_json::from_value::<ShellyCommand>(serde_json::json!({
            "Action": "close"
        }))
        .is_err());
        assert!(serde_json::from_value::<ShellyCommand>(serde_json::json!({
            "on": "true"
        }))
        .is_err());
        assert!(serde_json::from_value::<ShellyCommand>(serde_json::json!({
            "level": "0.5"
        }))
        .is_err());

        let parsed: ShellyCommand = serde_json::from_value(serde_json::json!({
            "on": true,
            "level": 0.5
        }))
        .expect("known fields deserialize");
        assert_eq!(parsed.on, Some(true));
        assert_eq!(parsed.level, Some(0.5));
        assert_eq!(parsed.position, None);
        assert_eq!(parsed.tilt, None);
        assert_eq!(parsed.action, None);

        // An empty payload is a valid command shape; the family decides whether it means
        // anything.
        let empty: ShellyCommand =
            serde_json::from_value(serde_json::json!({})).expect("empty payload deserializes");
        assert_eq!(empty, ShellyCommand::default());
        assert_eq!(
            serde_json::to_value(ShellyCommand::default()).expect("serializes"),
            serde_json::json!({})
        );
    }

    // -----------------------------------------------------------------------------------------
    // Command replies
    // -----------------------------------------------------------------------------------------

    #[test]
    fn decode_command_response_accepts_json_and_empty_bodies_but_returns_no_payload() {
        let codec = ShellyCodec::switch();
        let state = ShellyState {
            channels: vec![channel(ShellyFamily::Switch, 0)],
            polled: true,
        };
        let target = key("switch/0");

        // The parsed body is discarded: echoing device JSON as the command payload would write
        // it onto the request's retained schema, so a no-op command could poison the thing.
        let (next, deltas, payload) = codec
            .decode_command_response(&state, &target, 200, br#"{"was_on":false}"#)
            .expect("valid command response");
        assert_eq!(next, state);
        assert!(deltas.is_empty(), "a reply teaches the codec nothing");
        assert_eq!(payload, None, "a command reply never becomes a payload");

        // `null` is what most Shelly RPCs answer with; it is valid JSON and equally discarded.
        let (next, deltas, payload) = codec
            .decode_command_response(&state, &target, 200, b"null")
            .expect("a JSON null reply is fine");
        assert_eq!(next, state);
        assert!(deltas.is_empty());
        assert_eq!(payload, None);

        let (next, deltas, payload) = codec
            .decode_command_response(&state, &target, 204, b"")
            .expect("empty body is fine");
        assert_eq!(next, state);
        assert!(deltas.is_empty());
        assert_eq!(payload, None);
    }

    #[test]
    fn decode_command_response_rejects_failures_and_foreign_keys() {
        let codec = ShellyCodec::switch();
        let state = ShellyState::default();
        let target = key("switch/0");

        for status in [0_u16, 199, 300, 400, 401, 500] {
            match codec.decode_command_response(&state, &target, status, b"{}") {
                Err(AlgebraError::UnexpectedStatus {
                    status: seen,
                    message,
                }) => {
                    assert_eq!(seen, status);
                    assert!(message.contains(&status.to_string()), "{message}");
                }
                other => panic!("status {status} must be rejected, got {other:?}"),
            }
        }

        for body in [b"<html>".as_slice(), b"not json", b"{\"unclosed\":"] {
            assert!(
                matches!(
                    codec.decode_command_response(&state, &target, 200, body),
                    Err(AlgebraError::Decode { .. })
                ),
                "{body:?} must be a decode failure"
            );
        }

        for raw in [
            "light/0",
            "cover/0",
            "switch/0/power",
            "switch/65",
            "switch/00",
        ] {
            let foreign = key(raw);
            match codec.decode_command_response(&state, &foreign, 200, b"{}") {
                Err(AlgebraError::UnknownThing { key: rejected }) => assert_eq!(rejected, foreign),
                other => panic!("{raw} must be rejected, got {other:?}"),
            }
        }
    }
}
