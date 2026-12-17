//! The pure Aladdin cloud garage-door codec.
//!
//! Everything in this module is a function from values to values:
//!
//! ```text
//!   poll:         (status, bytes)                    -> [ThingDelta]
//!   command:      (ThingKey, CoverPayload)           -> HttpSpec
//!   reply:        (ThingKey, status, bytes)          -> [ThingDelta] + response payload
//!   verification: (ThingKey, plan, attempt, bytes)   -> VerificationStep
//! ```
//!
//! There is no request, no runtime, no credential, no clock and no lock here. The host owns
//! all of those: it performs the [`HttpSpec`] the codec describes, injects the credential of
//! its choice, applies the deltas that come back and measures how long a verification has been
//! waiting. The codec therefore replays exactly: the same bytes always produce the same deltas,
//! which is what the unit tests below assert.
//!
//! Door identifiers are validated at the boundary. A cloud that answers with a hostile id is
//! never turned into a key, and a key outside the adapter's own key space is never turned into
//! a request, so one malformed record can neither escape the adapter's owned prefix nor point
//! the request somewhere else.
//!
//! # Three wire surfaces
//!
//! | Mode | Poll | Command | Status read used to confirm a command |
//! | --- | --- | --- | --- |
//! | [`AladdinApiMode::LegacyRest`] | `GET /v1/doors` | `POST /v1/doors/<id>/command` with `{"action":…}` | — (no verification; see below) |
//! | [`AladdinApiMode::GenieOAuth2`] | `GET /devices` | `POST /devices/<device>/doors/<n>/command` with `{"command":"open"\|"close"}` | `GET /devices` |
//! | [`AladdinApiMode::GenieMobile`] | `GET /devices` | `POST /devices/<device>/door/<n>/command` with `{"command_key":"OpenDoor"\|"CloseDoor"}` | `GET /devices` |
//!
//! [`LegacyRest`](AladdinApiMode::LegacyRest) is **this crate's own placeholder surface**, kept
//! byte-for-byte as it was so existing deployments and tests are unchanged; it is explicitly
//! not a verified vendor path. The two Genie modes describe the vendor surfaces this crate was
//! pointed at: the Genie Partner API (`x-api-key` plus an OAuth2 bearer token) and the Aladdin
//! Connect mobile API Gateway (`x-api-key` plus a bearer token, integer door status and a
//! numeric fault code). The Partner API's paths, door fields and status words follow the
//! vendor's partner documentation (<https://partners.dev.smartgarage.systems/>); the mobile
//! mode's body, integer door status and fault code are not from any vendor document.
//!
//! # A command is accepted, then confirmed
//!
//! A 2xx reply to a door command means the cloud understood the request. It does not mean the
//! door moved. For both Genie modes an `open` or `close` command therefore also produces a
//! [`CommandVerification`]: a status request for the host to repeat, how often, and for how
//! long. [`AladdinCodec::decode_verification`] then decides — as a pure function of the observed
//! state and the host-measured wait — whether the requested end state was reached, whether the
//! wait continues, or whether something must stop the operation (an obstruction, a device fault,
//! a door that never left its starting position). A host that never observes the end state
//! reports a timeout; it never reports success.
//!
//! Genie can also return HTTP 400 when a door is already at its target. In that case the
//! host reads the door immediately. Only motion toward the target warrants another read.
//!
//! [`LegacyRest`](AladdinApiMode::LegacyRest) deliberately keeps the historical single-request
//! behaviour and declares no verification: its placeholder surface has no status read this crate
//! can describe, and changing it would silently alter every existing deployment.
//!
//! # A door that stopped part-way
//!
//! The Partner API reports `timeout_opening` and `timeout_closing`, and the mobile gateway
//! reports status `3` and `6`, when a door stopped before it reached its end position. All four
//! decode to the same two states, `open_timeout` and `closed_timeout`, with no position (the
//! cloud does not say where the door stopped) and a `fault` that repeats the state word. A
//! confirmation that observes one fails with that word as its code, so every client can say
//! "the door did not finish closing" instead of a generic fault.
//!
//! # Faults and obstructions
//!
//! `obstruction` is set only on an explicit obstruction signal. A numeric mobile `fault` code is
//! not one: no vendor document says what the codes mean, so a non-zero code is reported as a
//! `fault` naming the code and fails a confirmation as `device_fault`, never as an obstruction.
//!
//! # Doors that leave the account
//!
//! [`AladdinPollState`] remembers which doors the last complete list contained. When a later
//! successful, non-empty list no longer contains one, the poll emits [`ThingDelta::Remove`] for
//! it, so a door removed from the account stops looking live. A failed poll, an empty list, a
//! single-door status body and a list with any record the codec had to skip (an invalid id, a
//! missing door index, a device without its `doors` field) never remove anything: none of them
//! is evidence that a door is gone.
//!
//! This memory lives only in the running process. A door removed from the account while the hub
//! is down was never seen by this process, so it is not removed after a restart.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use wrath_adapter_sdk::pure::{
    AlgebraError, CommandVerification, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey,
    VerificationAttempt, VerificationStep,
};
use wrath_adapter_sdk::traits::{CoverAction, CoverState, UnitFloat};

/// Which cloud surface the codec speaks.
///
/// The three modes differ only in the requests they describe and the payloads they decode; the
/// `cover@1` values they emit, the safety rules and the verification logic are shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AladdinApiMode {
    /// This crate's own placeholder `/v1` REST surface, polled at [`LEGACY_DOORS_PATH`].
    #[default]
    LegacyRest,
    /// The Genie Partner API: `x-api-key` plus an OAuth2 bearer token, polled at
    /// [`GENIE_DEVICES_PATH`].
    ///
    /// The credential is brokered by `wrath-adapter-vault` and injected by the host as
    /// `Authorization: Bearer ...`; the codec never sees it.
    GenieOAuth2,
    /// The Aladdin Connect mobile API Gateway: `x-api-key` plus a bearer token, polled at
    /// [`GENIE_MOBILE_DEVICES_PATH`], with integer door status and a numeric fault code.
    GenieMobile,
}

impl AladdinApiMode {
    /// Whether this mode confirms a command's end state before answering it.
    ///
    /// Both Genie modes do; the placeholder [`LegacyRest`](AladdinApiMode::LegacyRest) surface
    /// keeps its historical single-request behaviour.
    #[must_use]
    pub const fn verifies_commands(self) -> bool {
        matches!(self, Self::GenieOAuth2 | Self::GenieMobile)
    }
}

/// Door-list poll path of this crate's own placeholder [`LegacyRest`](AladdinApiMode::LegacyRest)
/// surface.
///
/// This path is a placeholder chosen by this crate to exercise the mode; it is explicitly not a
/// verified vendor path.
pub const LEGACY_DOORS_PATH: &str = "/v1/doors";

/// Device-list poll path of the Genie Partner API ([`GenieOAuth2`](AladdinApiMode::GenieOAuth2)).
///
/// The Partner API is device-oriented: one `GET /devices` returns every device with its doors
/// nested. The host's `api_base_url` may already carry the version prefix (`…/v1`), so this path
/// is appended to it rather than replacing it.
pub const GENIE_DEVICES_PATH: &str = "/devices";

/// Device-list poll path of the Aladdin Connect mobile API Gateway
/// ([`GenieMobile`](AladdinApiMode::GenieMobile)).
pub const GENIE_MOBILE_DEVICES_PATH: &str = "/devices";

/// The canonical cover schema this adapter emits.
pub const COVER_SCHEMA_TAG: &str = "cover@1";

/// Upper bound on confirmation waits, matching the client response window.
pub const MAX_CONFIRM_TIMEOUT_SECS: u64 = 60;

/// How long a Genie command waits for its end state to be observed, in milliseconds.
pub const DEFAULT_CONFIRM_TIMEOUT_MS: u64 = 45_000;

/// How long the host waits between two status reads while confirming, in milliseconds.
pub const DEFAULT_CONFIRM_POLL_INTERVAL_MS: u64 = 2_000;

/// How many poll intervals a door may keep reporting its starting position before the codec
/// concludes the command did not take effect.
pub const STARTUP_GRACE_INTERVALS: u64 = 3;

/// Default startup grace period, in milliseconds.
///
/// Real Genie openers sound a UL-325 five second warning beep before they move, and the cloud
/// takes a further moment to report the new state. Three two-second poll intervals (six
/// seconds) are shorter than that, so a door that is opening or closing cleanly would otherwise
/// be reported as `door_reversed`. Twenty-five seconds covers the warning beep and the cloud's
/// polling lag.
pub const DEFAULT_STARTUP_GRACE_MS: u64 = 25_000;

/// Longest door number a key segment may encode. Real devices expose a handful of doors; the cap
/// exists so a hostile number can never make a key segment absurdly long.
pub const MAX_DOOR_NUMBER: u32 = 99;

/// One door as this crate's placeholder cloud surface reports it in a poll response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorStatus {
    /// Cloud-side door identifier.
    pub id: String,
    /// Optional human-readable label. Never used as an identifier.
    #[serde(default)]
    pub name: Option<String>,
    /// State word, as normalised by this crate: `open`, `opening`, `closed`, `closing` or
    /// `stopped`, with any other word kept verbatim as the unknown fallback. This is this
    /// crate's own vocabulary, explicitly not a verified vendor list.
    pub state: String,
}

/// Body of the door-list poll response, in this crate's placeholder shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorListResponse {
    /// Every door the credential can see.
    pub doors: Vec<CloudDoorStatus>,
}

/// Body of a door command request, in this crate's placeholder shape.
///
/// The `action` field name is this crate's own choice and is explicitly not a verified vendor
/// field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorCommandRequest {
    /// Command verb this crate's placeholder surface accepts (`open`, `close`, `stop`).
    pub action: String,
}

/// One door as the Genie Partner API reports it.
///
/// The field names follow the vendor's published door resource. `status` and `link_status` are
/// decoded from the vendor vocabulary and normalised by this crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenieDoor {
    /// Cloud-side device identifier.
    pub device_id: String,
    /// Door index on that device, starting at 1.
    pub door_number: u32,
    /// Optional human-readable label. Never used as an identifier.
    #[serde(default)]
    pub name: Option<String>,
    /// Vendor status word: `open`, `closed`, `opening`, `closing`, `timeout_opening`,
    /// `timeout_closing` or `unknown`.
    pub status: String,
    /// Vendor link word: `connected`, `paired` or `not_config`.
    #[serde(default)]
    pub link_status: Option<String>,
    /// Battery percentage reported for a wireless door sensor, when the device reports one.
    #[serde(default)]
    pub battery_level: Option<u8>,
}

/// Body of the Genie Partner API door-list response.
///
/// Kept for compatibility with the flat door list an earlier build of this crate expected; the
/// current Partner surface nests doors inside devices (see [`GenieDeviceListResponse`]) and both
/// shapes decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenieDoorListResponse {
    /// Every door the credential can see.
    pub doors: Vec<GenieDoor>,
}

/// One door as the Genie Partner API nests it inside a device.
///
/// The vendor names the door index `index` and the battery reading `batteryLevel`; both
/// `door_number`/`battery_level` spellings are accepted too so a recorded fixture from either
/// revision decodes identically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenieDeviceDoor {
    /// Door index on the device, starting at 1.
    #[serde(
        default,
        alias = "door_number",
        alias = "doorNumber",
        alias = "door_index"
    )]
    pub index: u32,
    /// Optional human-readable label. Never used as an identifier.
    #[serde(default)]
    pub name: Option<String>,
    /// Vendor status word: `open`, `closed`, `opening`, `closing`, `timeout_opening`,
    /// `timeout_closing` or `unknown`.
    #[serde(default)]
    pub status: Option<String>,
    /// Vendor link word: `connected`, `paired` or `not_config`.
    #[serde(default, alias = "linkStatus")]
    pub link_status: Option<String>,
    /// Battery percentage reported for a wireless door sensor, when the device reports one.
    #[serde(default, alias = "batteryLevel")]
    pub battery_level: Option<u8>,
}

/// One device as the Genie Partner API reports it, with its doors nested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenieDevice {
    /// Cloud-side device identifier.
    #[serde(default, alias = "device_id", alias = "deviceId")]
    pub id: String,
    /// Optional human-readable label. Never used as an identifier.
    #[serde(default)]
    pub name: Option<String>,
    /// Device-level status, used only when a nested door omits its own.
    #[serde(default)]
    pub status: Option<String>,
    /// Every door the device exposes. `None` when the body omits the field, which is not the
    /// same as an explicit empty list: a device without its door list makes the whole poll
    /// incomplete, so no door is removed on its account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doors: Option<Vec<GenieDeviceDoor>>,
}

/// Body of the Genie Partner API device-list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenieDeviceListResponse {
    /// Every device the credential can see.
    pub devices: Vec<GenieDevice>,
}

/// Body of a Genie Partner API door command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenieDoorCommandRequest {
    /// Vendor command verb: `open` or `close`.
    pub command: String,
}

/// One door as the Aladdin Connect mobile API Gateway reports it.
///
/// `door_status` and `fault` are the vendor's integers; [`mobile_door_to_cover`] maps them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDoor {
    /// Door index on the device, starting at 1.
    pub door_number: u32,
    /// Vendor integer status: `1` open, `2` opening, `3` open timeout, `4` closed, `5` closing,
    /// `6` closed timeout, `0` and `7` unknown.
    pub door_status: i64,
    /// Vendor numeric fault code; anything other than `0` is a fault. The codes are not from any
    /// vendor document, so none of them is read as an obstruction.
    #[serde(default)]
    pub fault: i64,
    /// Explicit obstruction signal, when the gateway reports one. This is the only input that
    /// makes a mobile door report an obstruction.
    #[serde(default, alias = "obstructed")]
    pub obstruction: bool,
    /// Optional human-readable label. Never used as an identifier.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional link word, when the gateway reports one.
    #[serde(default)]
    pub link_status: Option<String>,
    /// Optional battery percentage, when the device reports one.
    #[serde(default)]
    pub battery_level: Option<u8>,
}

/// One device as the Aladdin Connect mobile API Gateway reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDevice {
    /// Cloud-side device identifier.
    pub device_id: String,
    /// Optional human-readable label. Never used as an identifier.
    #[serde(default)]
    pub name: Option<String>,
    /// Every door the device exposes. `None` when the body omits the field, which is not the
    /// same as an explicit empty list: a device without its door list makes the whole poll
    /// incomplete, so no door is removed on its account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doors: Option<Vec<MobileDoor>>,
}

/// Body of the mobile API Gateway device-list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDeviceListResponse {
    /// Every device the credential can see.
    pub devices: Vec<MobileDevice>,
}

/// Body of a mobile API Gateway door command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDoorCommandRequest {
    /// Vendor command key: `OpenDoor` or `CloseDoor`.
    pub command_key: String,
}

/// The `cover@1` payload, in the shape the schema advertises.
///
/// Absent fields are omitted from the wire form so a fact never claims to know a position it
/// was not told. The safety fields (`obstruction`, `fault`, `confirmed`) and the diagnostic
/// fields (`link_status`, `battery_level`) are additive: a reader that only knows the original
/// four fields keeps working, because every one of them defaults to "not reported".
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverPayload {
    /// Normalized position: `1.0` fully open, `0.0` fully closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<f64>,
    /// Normalized tilt (unused by garage doors; rejected on command requests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tilt: Option<f64>,
    /// State word as reported, lowercased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Requested verb, when the payload is a command rather than a state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// The device reported something in the door's path.
    #[serde(
        default,
        rename = "obstructed",
        alias = "obstruction",
        skip_serializing_if = "is_false"
    )]
    pub obstruction: bool,
    /// The device reported a fault; the text names it without quoting vendor internals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault: Option<String>,
    /// Vendor link word (`connected`, `paired`, `not_config`), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_status: Option<String>,
    /// Battery percentage of a wireless door sensor, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_level: Option<u8>,
    /// The adapter observed the requested end state itself, rather than inferring it from an
    /// accepted command.
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirmed: bool,
}

/// Serde helper: a `false` boolean is "not reported" and stays off the wire.
fn is_false(value: &bool) -> bool {
    !*value
}

/// One door on one device, as the Genie surfaces address it.
///
/// Both Genie modes address a door by a device id plus a door number, while a bus key is a
/// single path segment. This type is the one place that translation happens: it builds the
/// segment and parses it back, and it validates both halves.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DoorRef {
    /// Cloud-side device identifier.
    pub device_id: String,
    /// Door index on that device, starting at 1.
    pub door_number: u32,
}

impl DoorRef {
    /// Builds a reference, validating the device id and the door number.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] when the device id is not one safe path segment or the door
    /// number is outside `1..=`[`MAX_DOOR_NUMBER`].
    pub fn new(device_id: impl Into<String>, door_number: u32) -> Result<Self, AlgebraError> {
        let device_id = device_id.into();
        validate_door_id(&device_id)?;
        if door_number == 0 || door_number > MAX_DOOR_NUMBER {
            return Err(invalid_id(
                &device_id,
                &format!("door number must be within 1..={MAX_DOOR_NUMBER}, got {door_number}"),
            ));
        }
        Ok(Self {
            device_id,
            door_number,
        })
    }

    /// The single path segment that names this door.
    ///
    /// The door number is appended after the last `-`, so parsing splits at the final `-` and
    /// the number is always the trailing digit run. A device id that itself ends in digits
    /// stays unambiguous (`dev-1` + door `2` is `dev-1-2`, which parses back to `dev-1` / `2`).
    #[must_use]
    pub fn key_segment(&self) -> String {
        format!("{}-{}", self.device_id, self.door_number)
    }

    /// Parses a key segment back into a reference.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] when the segment is not one safe path segment, carries no
    /// trailing `-<digits>`, or names a door number outside the accepted range.
    pub fn parse(segment: &str) -> Result<Self, AlgebraError> {
        validate_door_id(segment)?;
        let Some((device_id, number)) = segment.rsplit_once('-') else {
            return Err(invalid_id(
                segment,
                "door key segment must end with '-<door number>'",
            ));
        };
        if device_id.is_empty() || number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_id(
                segment,
                "door key segment must end with '-<door number>'",
            ));
        }
        let parsed: u32 = number
            .parse()
            .map_err(|_| invalid_id(segment, "door number is not a number"))?;
        Self::new(device_id, parsed)
    }
}

/// Checks that `id` is usable as the single variable path segment of a door key.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the id is empty, is `.` or `..`, or contains a byte
/// outside ASCII alphanumerics, `_` and `-`.
pub fn validate_door_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() {
        return Err(invalid_id(id, "door id must not be empty"));
    }
    if id == "." || id == ".." {
        return Err(invalid_id(id, "door id must not be '.' or '..'"));
    }
    if !id
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
    {
        return Err(invalid_id(
            id,
            "door id may only contain ASCII alphanumerics, '_' and '-'",
        ));
    }
    Ok(())
}

/// Preserve unrecognized vendor text without inferring a position.
#[must_use]
pub fn door_status_to_cover(status: &str) -> CoverPayload {
    match parse_state(status) {
        Some(state) => cover_from_state(state),
        None => CoverPayload {
            state: Some(status.to_ascii_lowercase()),
            ..CoverPayload::default()
        },
    }
}

fn parse_state(word: &str) -> Option<CoverState> {
    CoverState::parse(word).filter(|_| word.trim() == word)
}

fn cover_from_state(state: CoverState) -> CoverPayload {
    let (word, position, fault) = match state {
        CoverState::Open => ("open", Some(1.0), None),
        CoverState::Closed => ("closed", Some(0.0), None),
        CoverState::Opening => ("opening", Some(0.5), None),
        CoverState::Closing => ("closing", Some(0.5), None),
        CoverState::Stopped => ("stopped", Some(0.5), None),
        CoverState::OpenTimeout => (OPEN_TIMEOUT, None, Some(OPEN_TIMEOUT)),
        CoverState::ClosedTimeout => (CLOSED_TIMEOUT, None, Some(CLOSED_TIMEOUT)),
        CoverState::Unknown => ("unknown", None, None),
    };
    CoverPayload {
        position,
        state: Some(word.into()),
        fault: fault.map(str::to_owned),
        ..CoverPayload::default()
    }
}

/// State word for a door that stopped before it finished opening.
pub const OPEN_TIMEOUT: &str = "open_timeout";

/// State word for a door that stopped before it finished closing.
pub const CLOSED_TIMEOUT: &str = "closed_timeout";

/// Maps a Genie Partner API door onto a `cover@1` payload.
///
/// `status` is decoded through the shared vocabulary, so `unknown` keeps its text and claims no
/// position. The vendor's `timeout_opening` and `timeout_closing` mean the door stopped before
/// it reached its end position; they decode to [`OPEN_TIMEOUT`] and [`CLOSED_TIMEOUT`] with no
/// position and a `fault` naming the stop, exactly as the mobile timeout statuses do.
/// `link_status` and `battery_level` are carried through verbatim when the vendor reports them.
#[must_use]
pub fn genie_status_to_cover(
    status: &str,
    link_status: Option<&str>,
    battery_level: Option<u8>,
) -> CoverPayload {
    let mut cover = if status.eq_ignore_ascii_case("timeout_opening") {
        cover_from_state(CoverState::OpenTimeout)
    } else if status.eq_ignore_ascii_case("timeout_closing") {
        cover_from_state(CoverState::ClosedTimeout)
    } else {
        door_status_to_cover(status)
    };
    cover.link_status = link_status.map(|word| word.to_ascii_lowercase());
    cover.battery_level = battery_level;
    cover
}

/// Maps an Aladdin Connect mobile door onto a `cover@1` payload.
///
/// The vendor reports an integer status and a numeric fault code:
///
/// | `door_status` | state | position |
/// | --- | --- | --- |
/// | `1` | `open` | `1.0` |
/// | `2` | `opening` | `0.5` |
/// | `3` | `open_timeout` | none, and reported as a fault |
/// | `4` | `closed` | `0.0` |
/// | `5` | `closing` | `0.5` |
/// | `6` | `closed_timeout` | none, and reported as a fault |
/// | `0`, `7`, anything else | `unknown` | none |
///
/// A timeout status claims no position: the door stopped somewhere the cloud cannot describe,
/// and guessing a position for it would be exactly the kind of invented fact a safety-critical
/// cover must never carry. Its `fault` repeats the state word, so the stop is named.
///
/// A non-zero `fault` code is named in `fault` ("device reported fault code N") and is **not**
/// an obstruction: the codes are not from any vendor document, and telling a person something is
/// in the doorway because of an unexplained number would be a guess with a physical consequence.
/// This function never sets `obstruction`; only the gateway's explicit
/// [`MobileDoor::obstruction`] signal does, when a poll decodes a whole door.
#[must_use]
pub fn mobile_door_to_cover(
    door_status: i64,
    fault: i64,
    link_status: Option<&str>,
    battery_level: Option<u8>,
) -> CoverPayload {
    let mut cover = cover_from_state(match door_status {
        1 => CoverState::Open,
        2 => CoverState::Opening,
        3 => CoverState::OpenTimeout,
        4 => CoverState::Closed,
        5 => CoverState::Closing,
        6 => CoverState::ClosedTimeout,
        _ => CoverState::Unknown,
    });
    if fault != 0 {
        cover.fault = Some(format!("device reported fault code {fault}"));
    }
    cover.link_status = link_status.map(|word| word.to_ascii_lowercase());
    cover.battery_level = battery_level;
    cover
}

/// Maps one whole mobile door onto a `cover@1` payload, including its explicit obstruction
/// signal.
fn mobile_cover(door: &MobileDoor) -> CoverPayload {
    let mut cover = mobile_door_to_cover(
        door.door_status,
        door.fault,
        door.link_status.as_deref(),
        door.battery_level,
    );
    cover.obstruction = door.obstruction;
    cover
}

fn action_word(action: CoverAction) -> &'static str {
    match action {
        CoverAction::Open => "open",
        CoverAction::Close => "close",
        CoverAction::Stop => "stop",
    }
}

/// Resolves a `cover@1` request payload into the command verb this crate sends.
///
/// Garage doors have no tilt actuator, so any `tilt` field is rejected rather than silently
/// dropped. When `position` is supplied it must be finite and within `0.0..=1.0`, mapping
/// `>= 0.5` to `open` and `< 0.5` to `close`. When both `action` and `position` are supplied,
/// they must agree (`open` requires `position >= 0.5`; `close` requires `position < 0.5`) so an
/// ambiguous Critical command never actuates the door unexpectedly.
///
/// The safety fields are state, never intent: a request that asserts an `obstruction`, a `fault`
/// or its own `confirmed` flag is rejected instead of being acted on, so no caller can talk the
/// adapter into reporting a confirmation it never observed.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the payload supplies `tilt`, names no verb,
/// names an unknown verb, carries an out-of-range/non-finite position, contradicts itself, or
/// asserts one of the adapter-owned safety fields.
pub fn cover_request_to_action(cmd: &CoverPayload) -> Result<&'static str, AlgebraError> {
    requested_action(cmd).map(action_word)
}

fn requested_action(cmd: &CoverPayload) -> Result<CoverAction, AlgebraError> {
    if let Some(tilt) = cmd.tilt {
        return Err(unsupported(format!(
            "garage door covers do not support tilt actuation (got tilt={tilt})"
        )));
    }
    if cmd.obstruction {
        return Err(unsupported(
            "cover@1 request must not assert 'obstruction'; that field is reported by the adapter",
        ));
    }
    if cmd.fault.is_some() {
        return Err(unsupported(
            "cover@1 request must not assert 'fault'; that field is reported by the adapter",
        ));
    }
    if cmd.confirmed {
        return Err(unsupported(
            "cover@1 request must not assert 'confirmed'; only the adapter may confirm an end state",
        ));
    }

    let position_verb = if let Some(position) = cmd.position {
        let level = UnitFloat::try_new(position).ok_or_else(|| {
            unsupported(format!(
                "cover position must be a finite number within 0.0..=1.0, got {position}"
            ))
        })?;
        Some(if level.as_f64() >= 0.5 {
            CoverAction::Open
        } else {
            CoverAction::Close
        })
    } else {
        None
    };

    if let Some(action) = cmd.action.as_deref() {
        // Do not broaden the accepted command vocabulary to padded strings.
        let resolved = CoverAction::parse(action)
            .filter(|_| action.trim() == action)
            .ok_or_else(|| {
                unsupported(format!(
                    "unsupported cover action '{action}'; expected open, close, or stop"
                ))
            })?;
        if let Some(pos_verb) = position_verb {
            if resolved != CoverAction::Stop && pos_verb != resolved {
                return Err(unsupported(format!(
                    "contradictory cover command: action '{}' conflicts with position implying '{}'",
                    action_word(resolved), action_word(pos_verb)
                )));
            }
        }
        return Ok(resolved);
    }

    if let Some(verb) = position_verb {
        return Ok(verb);
    }

    Err(unsupported(
        "cover@1 request must specify either 'action' (open/close/stop) or 'position' (0.0..=1.0)",
    ))
}

/// What one observation means for a command that is waiting for its end state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverVerdict {
    /// The requested end state has not been observed yet; keep waiting.
    Pending,
    /// The device reported the requested end state.
    Confirmed,
    /// The device reported something in the door's path.
    Obstructed,
    /// The device reported a fault.
    Faulted,
    /// The door is still at (or back at) the opposite end state after the startup grace period.
    Reversed,
    /// The device is not configured, so no end state can ever be observed.
    NotConfigured,
    /// The door stopped before it finished opening (`open_timeout`).
    OpenTimeout,
    /// The door stopped before it finished closing (`closed_timeout`).
    ClosedTimeout,
}

/// Decides what one observation means for a command waiting for `target`.
///
/// Pure: the only inputs are the requested verb, the observed payload, the host-measured wait
/// and the startup grace period. The order of the checks is the safety order — a fault or an
/// obstruction wins over a position, so a door that reports both never gets confirmed.
///
/// `grace_ms` exists because a device legitimately still reports its starting position for a
/// moment after a command is accepted. Only after the grace period does the opposite end state
/// count as "the command did not take effect, or the door reversed".
///
/// A stopped door ([`OPEN_TIMEOUT`] or [`CLOSED_TIMEOUT`]) gets the same grace: closing a door
/// that is stuck part-way is exactly when a command matters, and until the cloud reports the new
/// motion it still reports the old stop. Inside the grace that is "not started yet"; after it,
/// the stop fails the command with its own verdict. A stopped door is never confirmed. A fault
/// other than the stop's own word still wins at once, as a fault.
#[must_use]
pub fn cover_verification_verdict(
    target: &str,
    observed: &CoverPayload,
    attempt: VerificationAttempt,
    grace_ms: u64,
) -> CoverVerdict {
    verification_verdict(
        CoverAction::parse(target)
            .filter(|action| action_word(*action) == target)
            .unwrap_or(CoverAction::Stop),
        observed_state(observed),
        observed,
        attempt,
        grace_ms,
    )
}

fn observed_state(observed: &CoverPayload) -> CoverState {
    observed
        .state
        .as_deref()
        .and_then(parse_state)
        .unwrap_or(CoverState::Unknown)
}

fn verification_verdict(
    target: CoverAction,
    state: CoverState,
    observed: &CoverPayload,
    attempt: VerificationAttempt,
    grace_ms: u64,
) -> CoverVerdict {
    if observed.obstruction {
        return CoverVerdict::Obstructed;
    }

    let stopped = match state {
        CoverState::OpenTimeout => Some(CoverVerdict::OpenTimeout),
        CoverState::ClosedTimeout => Some(CoverVerdict::ClosedTimeout),
        _ => None,
    };
    if let Some(fault) = observed.fault.as_deref() {
        if stopped.is_none() || Some(fault) != observed.state.as_deref() {
            return CoverVerdict::Faulted;
        }
    }
    if observed.link_status.as_deref() == Some("not_config") {
        return CoverVerdict::NotConfigured;
    }
    if let Some(verdict) = stopped {
        return if attempt.elapsed_ms <= grace_ms {
            CoverVerdict::Pending
        } else {
            verdict
        };
    }

    let (terminal, opposite) = match target {
        CoverAction::Open => (CoverState::Open, CoverState::Closed),
        CoverAction::Close => (CoverState::Closed, CoverState::Open),
        CoverAction::Stop => return CoverVerdict::Pending,
    };

    if state == terminal {
        return CoverVerdict::Confirmed;
    }
    if state == opposite {
        return if attempt.elapsed_ms <= grace_ms {
            CoverVerdict::Pending
        } else {
            CoverVerdict::Reversed
        };
    }
    CoverVerdict::Pending
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum CommandGate {
    #[default]
    Accepted,
    Rejected,
}

/// Door membership between polls and the command outcome needed during verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AladdinPollState {
    /// Relative thing keys seen in the last complete list, plus any seen since.
    seen: BTreeSet<String>,
    full_inventory: bool,
    /// Only exceptions to normal startup grace need storage. A successful poll resets them.
    gates: BTreeMap<String, CommandGate>,
}

impl AladdinPollState {
    /// The state before any poll: no door seen yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seen: BTreeSet::new(),
            full_inventory: false,
            gates: BTreeMap::new(),
        }
    }

    fn gate(&self, key: &ThingKey) -> CommandGate {
        self.gates.get(key.as_str()).copied().unwrap_or_default()
    }

    fn with_gate(&self, key: &ThingKey, gate: CommandGate) -> Self {
        let mut next = self.clone();
        match gate {
            CommandGate::Accepted => {
                next.gates.remove(key.as_str());
            }
            CommandGate::Rejected => {
                next.gates.insert(key.as_str().to_owned(), gate);
            }
        }
        next
    }

    /// Relative thing keys the codec currently believes the account contains, in key order.
    pub fn seen_doors(&self) -> impl Iterator<Item = &str> {
        self.seen.iter().map(String::as_str)
    }

    /// Folds the doors one successful poll contained into the next state.
    ///
    /// Only a complete, non-empty list removes a door: each door the previous state held that
    /// the list no longer contains gets a [`ThingDelta::Remove`], in key order. An empty list, a
    /// partial body (a single door) or a list with a skipped record removes nothing and only adds
    /// what it saw, because none of them is evidence that a door left the account.
    fn next(
        &self,
        mut present: BTreeSet<String>,
        complete: bool,
        deltas: &mut Vec<ThingDelta>,
    ) -> Result<Self, AlgebraError> {
        let authoritative = complete && !present.is_empty();
        if authoritative {
            for gone in self.seen.difference(&present) {
                deltas.push(ThingDelta::Remove {
                    key: ThingKey::new(gone.as_str())?,
                });
            }
        } else {
            present.extend(self.seen.iter().cloned());
        }
        Ok(Self {
            seen: present,
            full_inventory: self.full_inventory || authoritative,
            ..Self::new()
        })
    }
}

/// The pure Aladdin codec: a small copyable value implementing [`PollAdapter`].
///
/// It holds the [`AladdinApiMode`] it speaks, the confirmation timing the host should apply, and
/// an optional door-id-to-key mapping for deployments that want human-readable paths. It holds
/// no other state: everything a poll learns is expressed as deltas, and the associated
/// [`State`](PollAdapter::State) is only the set of doors the last complete list contained
/// ([`AladdinPollState`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AladdinCodec {
    /// Which mode the described requests belong to.
    mode: AladdinApiMode,
    /// How long a command may wait for its end state, in milliseconds.
    confirm_timeout_ms: u64,
    /// How long the host waits between two status reads, in milliseconds.
    confirm_poll_interval_ms: u64,
    /// Explicit startup grace period, in milliseconds. `None` means three poll intervals.
    startup_grace_ms: Option<u64>,
    /// Door id (a key segment) to the relative thing key it is mounted as, in declaration
    /// order. Empty means every door is mounted as `doors/<door id>`.
    friendly_paths: Vec<(String, String)>,
}

impl Default for AladdinCodec {
    /// The placeholder `/v1` surface with the default confirmation timing.
    fn default() -> Self {
        Self::new()
    }
}

impl AladdinCodec {
    /// Creates the codec for the placeholder `/v1` surface.
    ///
    /// This is the behaviour the adapter had before the Genie modes existed: every path is
    /// under [`LEGACY_DOORS_PATH`], this crate's own placeholder surface, and the default
    /// confirmation timing applies.
    #[must_use]
    pub fn new() -> Self {
        Self::with_mode(AladdinApiMode::LegacyRest)
    }

    /// Creates the codec for an explicit [`AladdinApiMode`].
    #[must_use]
    pub fn with_mode(mode: AladdinApiMode) -> Self {
        Self {
            mode,
            confirm_timeout_ms: DEFAULT_CONFIRM_TIMEOUT_MS,
            confirm_poll_interval_ms: DEFAULT_CONFIRM_POLL_INTERVAL_MS,
            startup_grace_ms: None,
            friendly_paths: Vec::new(),
        }
    }

    /// Creates the codec for the Genie Partner API mode.
    ///
    /// The credential is brokered by `wrath-adapter-vault` and injected by the host as
    /// `Authorization: Bearer ...`; the codec only ever describes a path.
    #[must_use]
    pub fn genie_oauth2() -> Self {
        Self::with_mode(AladdinApiMode::GenieOAuth2)
    }

    /// Creates the codec for the Aladdin Connect mobile API Gateway mode.
    #[must_use]
    pub fn genie_mobile() -> Self {
        Self::with_mode(AladdinApiMode::GenieMobile)
    }

    /// Sets the confirmation wait in milliseconds, capped at [`MAX_CONFIRM_TIMEOUT_SECS`].
    ///
    /// A value of zero means "confirm immediately or fail", which is a legitimate (if strict)
    /// policy; the host never treats an expired wait as a success.
    #[must_use]
    pub fn with_confirm_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.confirm_timeout_ms = timeout_ms.min(MAX_CONFIRM_TIMEOUT_SECS * 1_000);
        self
    }

    /// Sets how long the host waits between two status reads, in milliseconds.
    ///
    /// Values below one millisecond are raised to one millisecond by the host.
    #[must_use]
    pub fn with_confirm_poll_interval_ms(mut self, interval_ms: u64) -> Self {
        self.confirm_poll_interval_ms = interval_ms;
        self
    }

    /// Sets how long a door may keep reporting its starting position after a command was
    /// accepted, in milliseconds.
    ///
    /// Real Genie openers sound a UL-325 five second warning beep and the cloud reports a new
    /// state only after its next poll, so the historical three-poll-interval grace
    /// ([`STARTUP_GRACE_INTERVALS`]) is too short: a door that is opening or closing cleanly can
    /// still report its starting position and be mistaken for a reversal. The default is
    /// [`DEFAULT_STARTUP_GRACE_MS`] (25 seconds) at the host level; a codec that never calls this
    /// keeps three poll intervals.
    #[must_use]
    pub fn with_startup_grace_ms(mut self, grace_ms: u64) -> Self {
        self.startup_grace_ms = Some(grace_ms);
        self
    }

    /// Mounts doors under human-readable relative keys instead of `doors/<door id>`.
    ///
    /// Each pair is `(door id, relative thing key)`. The key must be a valid thing key and must
    /// not be claimed twice, and the door id must be one this codec can address. A door that is
    /// not listed keeps the default `doors/<door id>` key.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] for a door id that is not one safe segment or a relative key
    /// that is not a valid thing key, and [`AlgebraError::UnsupportedCommand`] when two doors
    /// claim the same key.
    pub fn with_friendly_paths<I, S, T>(mut self, paths: I) -> Result<Self, AlgebraError>
    where
        I: IntoIterator<Item = (S, T)>,
        S: Into<String>,
        T: Into<String>,
    {
        let mut validated: Vec<(String, String)> = Vec::new();
        for (door_id, key) in paths {
            let door_id = door_id.into();
            let key = key.into();
            validate_door_id(&door_id)?;
            // Validates the key text; the value is discarded because only the text matters here.
            ThingKey::new(key.as_str())?;
            if validated
                .iter()
                .any(|(existing_door, existing_key)| existing_key == &key || existing_door == &door_id)
            {
                return Err(unsupported(format!(
                    "friendly path '{key}' or door '{door_id}' is claimed twice"
                )));
            }
            validated.push((door_id, key));
        }
        self.friendly_paths = validated;
        Ok(self)
    }

    /// The mode this codec speaks.
    #[must_use]
    pub const fn mode(&self) -> AladdinApiMode {
        self.mode
    }

    /// How long a command may wait for its end state, in milliseconds.
    #[must_use]
    pub const fn confirm_timeout_ms(&self) -> u64 {
        self.confirm_timeout_ms
    }

    /// How long the host waits between two status reads, in milliseconds.
    #[must_use]
    pub const fn confirm_poll_interval_ms(&self) -> u64 {
        self.confirm_poll_interval_ms
    }

    /// The door-id-to-key mapping, in declaration order.
    #[must_use]
    pub fn friendly_paths(&self) -> &[(String, String)] {
        &self.friendly_paths
    }

    /// The door-list path this mode polls.
    #[must_use]
    pub const fn doors_path(&self) -> &'static str {
        match self.mode {
            AladdinApiMode::LegacyRest => LEGACY_DOORS_PATH,
            AladdinApiMode::GenieOAuth2 => GENIE_DEVICES_PATH,
            AladdinApiMode::GenieMobile => GENIE_MOBILE_DEVICES_PATH,
        }
    }

    /// The relative thing key one door id is mounted as.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] when the door id is not one safe segment or the mapped key
    /// is not a valid thing key.
    pub fn thing_key_for_door(&self, door_id: &str) -> Result<ThingKey, AlgebraError> {
        validate_door_id(door_id)?;
        let raw = self
            .friendly_paths
            .iter()
            .find(|(mapped_door, _)| mapped_door == door_id)
            .map_or_else(|| format!("doors/{door_id}"), |(_, key)| key.clone());
        ThingKey::new(raw)
    }

    /// The door id one relative thing key addresses.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] when the key is neither a mapped friendly key nor
    /// `doors/<door id>`.
    fn door_id_from_key(&self, key: &ThingKey) -> Result<String, AlgebraError> {
        for (door_id, friendly) in &self.friendly_paths {
            if friendly == key.as_str() {
                return Ok(door_id.clone());
            }
        }
        match key.segments().as_slice() {
            ["doors", id] => {
                validate_door_id(id).map_err(|_| AlgebraError::UnknownThing { key: key.clone() })?;
                Ok((*id).to_string())
            }
            _ => Err(AlgebraError::UnknownThing { key: key.clone() }),
        }
    }

    /// The command path for one already-validated door id in this mode.
    ///
    /// Crate-internal on purpose: `door_id` must already have passed [`validate_door_id`], and
    /// this helper only assembles text and never validates, so it is not part of the public API.
    /// [`PollAdapter::encode_command`] validates the id first, and the spec it returns is
    /// validated before it leaves the codec, so no caller outside this module needs the
    /// unvalidated form.
    fn command_path(&self, door_id: &str) -> String {
        format!("{}/{door_id}/command", self.doors_path())
    }

    /// The Genie-mode command path and body for one door reference.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] for a verb the vendor surface does not accept, and
    /// [`AlgebraError::Encode`] if the body cannot be serialized.
    fn genie_command_spec(
        &self,
        door: &DoorRef,
        action: CoverAction,
    ) -> Result<HttpSpec, AlgebraError> {
        match self.mode {
            AladdinApiMode::GenieOAuth2 => {
                if action == CoverAction::Stop {
                    return Err(unsupported(
                        "the Genie Partner API accepts only open and close",
                    ));
                }
                let path = format!(
                    "{GENIE_DEVICES_PATH}/{}/doors/{}/command",
                    door.device_id, door.door_number
                );
                let spec = HttpSpec::post_json(
                    path,
                    &GenieDoorCommandRequest {
                        command: action_word(action).to_string(),
                    },
                )?;
                spec.validate()?;
                Ok(spec)
            }
            AladdinApiMode::GenieMobile => {
                let command_key =
                    match action {
                        CoverAction::Open => "OpenDoor",
                        CoverAction::Close => "CloseDoor",
                        CoverAction::Stop => return Err(unsupported(
                            "the Aladdin Connect mobile API accepts only OpenDoor and CloseDoor",
                        )),
                    };
                let path = format!(
                    "{}/{}/door/{}/command",
                    GENIE_MOBILE_DEVICES_PATH, door.device_id, door.door_number
                );
                let spec = HttpSpec::post_json(
                    path,
                    &MobileDoorCommandRequest {
                        command_key: command_key.to_string(),
                    },
                )?;
                spec.validate()?;
                Ok(spec)
            }
            AladdinApiMode::LegacyRest => Err(unsupported(
                "legacy command paths are built by the placeholder surface",
            )),
        }
    }

    /// The status request a verification repeats for one door.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] when the key is not one this codec owns, and
    /// [`AlgebraError::InvalidHttpSpec`] if the described request would not be host-safe.
    fn status_spec(&self, key: &ThingKey) -> Result<HttpSpec, AlgebraError> {
        let door_id = self.door_id_from_key(key)?;
        let spec = match self.mode {
            AladdinApiMode::GenieOAuth2 => {
                DoorRef::parse(&door_id)
                    .map_err(|_| AlgebraError::UnknownThing { key: key.clone() })?;
                // Ownership check only; the Partner API confirms by re-reading `GET /devices`.
                HttpSpec::get(GENIE_DEVICES_PATH)
            }
            AladdinApiMode::GenieMobile => HttpSpec::get(GENIE_MOBILE_DEVICES_PATH),
            AladdinApiMode::LegacyRest => HttpSpec::get(LEGACY_DOORS_PATH),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// How long a door may keep reporting its starting position after a command was accepted.
    fn startup_grace_ms(&self) -> u64 {
        self.startup_grace_ms.unwrap_or_else(|| {
            self.confirm_poll_interval_ms
                .saturating_mul(STARTUP_GRACE_INTERVALS)
        })
    }

    /// Decodes one status response into the observed cover for `key`.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status, [`AlgebraError::Decode`] for a
    /// body that is not the expected shape, and [`AlgebraError::UnknownThing`] when the response
    /// does not describe the door that was asked about.
    fn observed_cover(
        &self,
        key: &ThingKey,
        status: u16,
        body: &[u8],
    ) -> Result<CoverPayload, AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("HTTP {status}"),
            });
        }
        let door_id = self.door_id_from_key(key)?;
        match self.mode {
            AladdinApiMode::LegacyRest => {
                let list: CloudDoorListResponse =
                    serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                        message: err.to_string(),
                    })?;
                let door = list
                    .doors
                    .into_iter()
                    .find(|door| door.id == door_id)
                    .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
                Ok(door_status_to_cover(&door.state))
            }
            AladdinApiMode::GenieOAuth2 => {
                let expected = DoorRef::parse(&door_id)
                    .map_err(|_| AlgebraError::UnknownThing { key: key.clone() })?;
                let (doors, _) = genie_doors_from_body(body)?;
                let cover = doors
                    .into_iter()
                    .find(|(door, _)| door == &expected)
                    .map(|(_, cover)| cover)
                    .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
                Ok(cover)
            }
            AladdinApiMode::GenieMobile => {
                let list: MobileDeviceListResponse =
                    serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                        message: err.to_string(),
                    })?;
                let expected = DoorRef::parse(&door_id)
                    .map_err(|_| AlgebraError::UnknownThing { key: key.clone() })?;
                for device in list.devices {
                    if device.device_id != expected.device_id {
                        continue;
                    }
                    for door in device.doors.into_iter().flatten() {
                        if door.door_number == expected.door_number {
                            return Ok(mobile_cover(&door));
                        }
                    }
                }
                Err(AlgebraError::UnknownThing { key: key.clone() })
            }
        }
    }

    /// The verb a verification plan is waiting for.
    ///
    /// The host hands the plan back untouched, so the requested end state travels in the plan's
    /// opaque context rather than in any state this codec would have to keep.
    fn verification_target(plan: &CommandVerification) -> Result<CoverAction, AlgebraError> {
        match CoverAction::parse(&plan.context) {
            Some(action @ (CoverAction::Open | CoverAction::Close))
                if action_word(action) == plan.context =>
            {
                Ok(action)
            }
            _ => Err(unsupported(format!(
                "verification plan carries no known end state ('{}')",
                plan.context
            ))),
        }
    }

    /// Builds the delta one observed cover implies.
    fn cover_delta(
        &self,
        key: &ThingKey,
        cover: &CoverPayload,
    ) -> Result<ThingDelta, AlgebraError> {
        Ok(ThingDelta::Upsert {
            key: key.clone(),
            schemas: vec![SchemaTag::new(COVER_SCHEMA_TAG)?],
            state: cover_value(cover)?,
        })
    }
}

impl PollAdapter for AladdinCodec {
    type State = AladdinPollState;
    type Command = CoverPayload;

    fn poll_spec(&self) -> HttpSpec {
        HttpSpec::get(self.doors_path())
    }

    fn decode_poll(
        &self,
        state: &Self::State,
        status: u16,
        body: &[u8],
    ) -> Result<(AladdinPollState, Vec<ThingDelta>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("HTTP {status}"),
            });
        }

        let mut deltas = Vec::new();
        let mut present = BTreeSet::new();
        // Whether this body is the whole door list, so a missing door really left the account.
        // Any record this poll had to skip (an invalid id, a missing index, a device without its
        // door list) clears it: an undecodable record is not evidence that its door is gone.
        let mut complete = true;
        match self.mode {
            AladdinApiMode::LegacyRest => {
                let list: CloudDoorListResponse =
                    serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                        message: err.to_string(),
                    })?;
                for door in list.doors {
                    if validate_door_id(&door.id).is_err() {
                        complete = false;
                        continue;
                    }
                    let key = self.thing_key_for_door(&door.id)?;
                    deltas.push(self.cover_delta(&key, &door_status_to_cover(&door.state))?);
                    present.insert(key.as_str().to_string());
                }
            }
            AladdinApiMode::GenieOAuth2 => {
                let (doors, whole_list) = genie_doors_from_body(body)?;
                complete = whole_list;
                for (door_ref, cover) in doors {
                    let key = self.thing_key_for_door(&door_ref.key_segment())?;
                    deltas.push(self.cover_delta(&key, &cover)?);
                    present.insert(key.as_str().to_string());
                }
            }
            AladdinApiMode::GenieMobile => {
                let list: MobileDeviceListResponse =
                    serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                        message: err.to_string(),
                    })?;
                for device in list.devices {
                    if validate_door_id(&device.device_id).is_err() {
                        complete = false;
                        continue;
                    }
                    let Some(device_doors) = device.doors else {
                        complete = false;
                        continue;
                    };
                    for door in device_doors {
                        let Ok(door_ref) = DoorRef::new(device.device_id.clone(), door.door_number)
                        else {
                            complete = false;
                            continue;
                        };
                        let key = self.thing_key_for_door(&door_ref.key_segment())?;
                        deltas.push(self.cover_delta(&key, &mobile_cover(&door))?);
                        present.insert(key.as_str().to_string());
                    }
                }
            }
        }

        complete &= status == 200 && present.len() == deltas.len();
        let next = state.next(present, complete, &mut deltas)?;
        Ok((next, deltas))
    }

    fn has_full_inventory(&self, state: &Self::State) -> bool {
        state.full_inventory
    }

    fn encode_command(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError> {
        let door_id = self.door_id_from_key(key)?;

        let action = requested_action(&cmd)?;
        let spec = if self.mode == AladdinApiMode::LegacyRest {
            let spec = HttpSpec::post_json(
                self.command_path(&door_id),
                &CloudDoorCommandRequest {
                    action: action_word(action).to_string(),
                },
            )?;
            spec.validate()?;
            spec
        } else {
            let door = DoorRef::parse(&door_id)
                .map_err(|_| AlgebraError::UnknownThing { key: key.clone() })?;
            self.genie_command_spec(&door, action)?
        };
        // The host validates again before it performs anything; checking here means a spec
        // this codec could never legally describe is reported as a value instead of escaping.
        spec.validate()?;
        Ok(spec)
    }

    fn decode_command_response(
        &self,
        state: &Self::State,
        key: &ThingKey,
        status: u16,
        body: &[u8],
    ) -> Result<(AladdinPollState, Vec<ThingDelta>, Option<serde_json::Value>), AlgebraError> {
        // Both Genie encoders accept only open and close, each with a status read. Never
        // infer a position from an error body or from the previous poll.
        if status == 400 && self.mode.verifies_commands() {
            self.status_spec(key)?;
            let next = state.with_gate(key, CommandGate::Rejected);
            return Ok((next, Vec::new(), None));
        }
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("HTTP {status}"),
            });
        }

        if self.mode.verifies_commands() {
            let next = state.with_gate(key, CommandGate::Accepted);
            // An accepted command is not a performed one. The reply may carry the door's current
            // state, may be an empty object, and is never the answer to the request: the
            // verification decides that. A parseable reply is still emitted as a progress fact,
            // and nothing else is claimed.
            let deltas = match self.observed_cover(key, status, body) {
                Ok(cover) => vec![self.cover_delta(key, &cover)?],
                Err(_) => Vec::new(),
            };
            return Ok((next, deltas, None));
        }

        let door: CloudDoorStatus =
            serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                message: err.to_string(),
            })?;

        let known = validate_door_id(&door.id).is_ok()
            && self.thing_key_for_door(&door.id).ok().as_ref() == Some(key);
        if !known {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }

        let cover = door_status_to_cover(&door.state);
        let delta = self.cover_delta(key, &cover)?;

        Ok((state.clone(), vec![delta], Some(cover_value(&cover)?)))
    }

    fn command_verification(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        cmd: &Self::Command,
    ) -> Option<CommandVerification> {
        if !self.mode.verifies_commands() {
            return None;
        }
        let action = requested_action(cmd).ok()?;
        if action == CoverAction::Stop {
            return None;
        }
        let spec = self.status_spec(key).ok()?;
        Some(CommandVerification {
            spec,
            interval_ms: self.confirm_poll_interval_ms,
            timeout_ms: self.confirm_timeout_ms,
            context: action_word(action).to_string(),
        })
    }

    fn decode_verification(
        &self,
        state: &Self::State,
        key: &ThingKey,
        plan: &CommandVerification,
        attempt: VerificationAttempt,
        status: u16,
        body: &[u8],
    ) -> Result<VerificationStep, AlgebraError> {
        let target = Self::verification_target(plan)?;
        // The interpreter owns the deadline. A transient read tells us nothing
        // about motion, so retry the status read without repeating the command.
        if matches!(status, 429 | 500..=599) {
            return Ok(VerificationStep::Pending { deltas: Vec::new() });
        }
        let observed = self.observed_cover(key, status, body)?;
        let reading = observed_state(&observed);
        let verdict =
            verification_verdict(target, reading, &observed, attempt, self.startup_grace_ms());
        let deltas = vec![self.cover_delta(key, &observed)?];
        let moving_toward_target = matches!(
            (target, reading),
            (CoverAction::Open, CoverState::Opening) | (CoverAction::Close, CoverState::Closing)
        );
        let target = action_word(target);

        Ok(match verdict {
            // A rejected command has no startup grace, even at elapsed_ms == 0.
            // Keep the usual safety failures and only wait for motion toward the target.
            CoverVerdict::Pending
            | CoverVerdict::Reversed
            | CoverVerdict::OpenTimeout
            | CoverVerdict::ClosedTimeout
                if state.gate(key) == CommandGate::Rejected && !moving_toward_target =>
            {
                VerificationStep::Failed {
                    deltas,
                    code: "unexpected_status".to_string(),
                    message: format!("HTTP 400: door did not reach the requested '{target}' state"),
                }
            }
            CoverVerdict::Pending => VerificationStep::Pending { deltas },
            CoverVerdict::Confirmed => {
                let mut confirmed = observed.clone();
                confirmed.confirmed = true;
                VerificationStep::Confirmed {
                    deltas,
                    payload: Some(cover_value(&confirmed)?),
                }
            }
            CoverVerdict::Obstructed => VerificationStep::Failed {
                deltas,
                code: "obstruction".to_string(),
                message: "device reported an obstruction before the requested end state"
                    .to_string(),
            },
            CoverVerdict::Faulted => VerificationStep::Failed {
                deltas,
                code: "device_fault".to_string(),
                message: observed
                    .fault
                    .clone()
                    .unwrap_or_else(|| "device reported a fault".to_string()),
            },
            CoverVerdict::Reversed => VerificationStep::Failed {
                deltas,
                code: "door_reversed".to_string(),
                message: format!(
                    "device still reports the opposite end state after the startup grace period; \
                     the '{target}' command did not take effect or the door reversed"
                ),
            },
            CoverVerdict::NotConfigured => VerificationStep::Failed {
                deltas,
                code: "device_not_configured".to_string(),
                message: "device reports link_status 'not_config', so no end state can be observed"
                    .to_string(),
            },
            CoverVerdict::OpenTimeout => VerificationStep::Failed {
                deltas,
                code: OPEN_TIMEOUT.to_string(),
                message: format!(
                    "device reports the door stopped before it finished opening; its position is \
                     unknown and the '{target}' command did not reach its end state"
                ),
            },
            CoverVerdict::ClosedTimeout => VerificationStep::Failed {
                deltas,
                code: CLOSED_TIMEOUT.to_string(),
                message: format!(
                    "device reports the door stopped before it finished closing; its position is \
                     unknown and the '{target}' command did not reach its end state"
                ),
            },
        })
    }
}

/// Decodes either Partner API list shape into `(door reference, cover)` pairs.
///
/// The current vendor surface is device-oriented: `{"devices":[{"id":…,"doors":[…]}]}`. A flat
/// `{"doors":[{…}]}` list from an earlier revision is still accepted, and so is a single door
/// object, so a recorded-shape fixture never has to be rewritten to keep decoding. A door with a
/// hostile device id or an out-of-range or missing index is skipped rather than aborting the
/// whole list.
///
/// The returned flag says whether the body is the whole door list. It is `true` only for a list
/// (either shape) in which every record decoded and every device carried its `doors` field. A
/// single door object, a list with a skipped record or a device without its door list gives
/// `false`, because none of them is evidence that a door missing from it left the account.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the body is none of the accepted shapes.
#[allow(clippy::type_complexity)]
fn genie_doors_from_body(
    body: &[u8],
) -> Result<(Vec<(DoorRef, CoverPayload)>, bool), AlgebraError> {
    if let Ok(list) = serde_json::from_slice::<GenieDeviceListResponse>(body) {
        let mut doors = Vec::new();
        let mut complete = true;
        for device in list.devices {
            let Some(device_doors) = device.doors else {
                complete = false;
                continue;
            };
            for door in device_doors {
                let Ok(door_ref) = DoorRef::new(device.id.clone(), door.index) else {
                    complete = false;
                    continue;
                };
                let status = door
                    .status
                    .as_deref()
                    .or(device.status.as_deref())
                    .unwrap_or("unknown");
                doors.push((
                    door_ref,
                    genie_status_to_cover(status, door.link_status.as_deref(), door.battery_level),
                ));
            }
        }
        return Ok((doors, complete));
    }

    if let Ok(list) = serde_json::from_slice::<GenieDoorListResponse>(body) {
        let mut doors = Vec::new();
        let mut complete = true;
        for door in list.doors {
            let Ok(door_ref) = DoorRef::new(door.device_id, door.door_number) else {
                complete = false;
                continue;
            };
            doors.push((
                door_ref,
                genie_status_to_cover(
                    &door.status,
                    door.link_status.as_deref(),
                    door.battery_level,
                ),
            ));
        }
        return Ok((doors, complete));
    }

    if let Ok(door) = serde_json::from_slice::<GenieDoor>(body) {
        let door_ref =
            DoorRef::new(door.device_id, door.door_number).map_err(|_| AlgebraError::Decode {
                message: "door status response carries an invalid door reference".to_string(),
            })?;
        return Ok((
            vec![(
                door_ref,
                genie_status_to_cover(
                    &door.status,
                    door.link_status.as_deref(),
                    door.battery_level,
                ),
            )],
            false,
        ));
    }

    Err(AlgebraError::Decode {
        message: "body is not a Genie device list, door list, or door status".to_string(),
    })
}

/// Builds the JSON state value for one cover payload.
fn cover_value(cover: &CoverPayload) -> Result<serde_json::Value, AlgebraError> {
    serde_json::to_value(cover).map_err(|err| AlgebraError::Encode {
        message: err.to_string(),
    })
}

fn invalid_id(id: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key: id.to_string(),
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

    /// The state before any poll.
    const NO_STATE: AladdinPollState = AladdinPollState::new();

    /// One recorded list response, replayed by several tests.
    const POLL_FIXTURE: &[u8] = br#"{
        "doors": [
            {"id": "bay-1", "name": "Main", "state": "closed"},
            {"id": "bay-2", "state": "Opening"},
            {"id": "bay-3", "state": "open"},
            {"id": "bay-4", "state": "stopped"},
            {"id": "bay-5", "state": "closing"},
            {"id": "bay-6", "state": "jammed"},
            {"id": "../escape", "state": "open"},
            {"id": "bad.id", "state": "open"},
            {"id": "", "state": "open"},
            {"id": "plus+", "state": "open"}
        ]
    }"#;

    /// One recorded Genie Partner API device list. Field names follow the vendor's device-oriented
    /// shape (`id`, `index`, `batteryLevel`).
    const GENIE_POLL_FIXTURE: &[u8] = br#"{
        "devices": [
            {"id": "dev-1", "name": "Main",
             "doors": [
                {"index": 1, "name": "Main", "status": "closed",
                 "link_status": "connected", "batteryLevel": 92},
                {"index": 2, "status": "Opening"}
             ]},
            {"id": "dev-2", "doors": [
                {"index": 1, "status": "open", "link_status": "paired"},
                {"door_number": 2, "status": "closing"}
            ]},
            {"id": "dev-3", "doors": [
                {"index": 1, "status": "unknown", "link_status": "not_config"}
            ]},
            {"id": "../escape", "doors": [{"index": 1, "status": "open"}]},
            {"id": "dev-4", "doors": [{"index": 0, "status": "open"}]},
            {"id": "dev-5", "doors": [{"index": 4000, "status": "open"}]}
        ]
    }"#;

    /// The flat `{"doors": […]}` list an earlier revision decoded, kept as a compatibility
    /// fixture.
    const GENIE_FLAT_POLL_FIXTURE: &[u8] = br#"{
        "doors": [
            {"device_id": "dev-1", "door_number": 1, "status": "closed",
             "link_status": "connected", "battery_level": 92}
        ]
    }"#;

    /// One recorded Aladdin Connect mobile device list.
    const MOBILE_POLL_FIXTURE: &[u8] = br#"{
        "devices": [
            {
                "device_id": "dev-1",
                "name": "Main",
                "doors": [
                    {"door_number": 1, "door_status": 4, "fault": 0, "battery_level": 88},
                    {"door_number": 2, "door_status": 2, "fault": 0}
                ]
            },
            {
                "device_id": "dev-2",
                "doors": [
                    {"door_number": 1, "door_status": 1, "fault": 0, "link_status": "connected"},
                    {"door_number": 2, "door_status": 5, "fault": 3}
                ]
            },
            {"device_id": "bad.id", "doors": [{"door_number": 1, "door_status": 1, "fault": 0}]},
            {"device_id": "dev-3", "doors": [{"door_number": 0, "door_status": 1, "fault": 0}]}
        ]
    }"#;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key is valid")
    }

    fn command(action: Option<&str>, position: Option<f64>, tilt: Option<f64>) -> CoverPayload {
        CoverPayload {
            position,
            tilt,
            state: None,
            action: action.map(str::to_string),
            ..CoverPayload::default()
        }
    }

    fn upserts(deltas: &[ThingDelta]) -> Vec<(String, serde_json::Value)> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { key, state, .. } => {
                    Some((key.as_str().to_string(), state.clone()))
                }
                _ => None,
            })
            .collect()
    }

    fn plan(context: &str) -> CommandVerification {
        CommandVerification {
            spec: HttpSpec::get(GENIE_DEVICES_PATH),
            interval_ms: DEFAULT_CONFIRM_POLL_INTERVAL_MS,
            timeout_ms: DEFAULT_CONFIRM_TIMEOUT_MS,
            context: context.to_string(),
        }
    }

    fn attempt(index: u32, elapsed_ms: u64) -> VerificationAttempt {
        VerificationAttempt { index, elapsed_ms }
    }

    #[test]
    fn poll_fixture_replays_to_identical_deltas() {
        let codec = AladdinCodec::new();
        let (_, first) = codec
            .decode_poll(&NO_STATE, 200, POLL_FIXTURE)
            .expect("valid poll");
        let (_, second) = codec
            .decode_poll(&NO_STATE, 200, POLL_FIXTURE)
            .expect("the same bytes decode again");

        assert_eq!(first, second, "the codec is a function: replay is exact");
        assert_eq!(
            upserts(&first),
            vec![
                (
                    "doors/bay-1".to_string(),
                    serde_json::json!({"position": 0.0, "state": "closed"})
                ),
                (
                    "doors/bay-2".to_string(),
                    serde_json::json!({"position": 0.5, "state": "opening"})
                ),
                (
                    "doors/bay-3".to_string(),
                    serde_json::json!({"position": 1.0, "state": "open"})
                ),
                (
                    "doors/bay-4".to_string(),
                    serde_json::json!({"position": 0.5, "state": "stopped"})
                ),
                (
                    "doors/bay-5".to_string(),
                    serde_json::json!({"position": 0.5, "state": "closing"})
                ),
                (
                    "doors/bay-6".to_string(),
                    serde_json::json!({"state": "jammed"})
                ),
            ],
            "only well-formed ids become things, and unknown states claim no position"
        );
    }

    #[test]
    fn poll_carries_the_cover_schema_on_every_delta() {
        for codec in [
            AladdinCodec::new(),
            AladdinCodec::genie_oauth2(),
            AladdinCodec::genie_mobile(),
        ] {
            let body: &[u8] = match codec.mode() {
                AladdinApiMode::LegacyRest => POLL_FIXTURE,
                AladdinApiMode::GenieOAuth2 => GENIE_POLL_FIXTURE,
                AladdinApiMode::GenieMobile => MOBILE_POLL_FIXTURE,
            };
            let (_, deltas) = codec.decode_poll(&NO_STATE, 200, body).expect("valid poll");
            assert!(!deltas.is_empty(), "{:?} decodes doors", codec.mode());
            for delta in &deltas {
                match delta {
                    ThingDelta::Upsert { schemas, .. } => assert_eq!(
                        schemas,
                        &vec![SchemaTag::new(COVER_SCHEMA_TAG).expect("schema tag")]
                    ),
                    other => panic!("poll only upserts: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn poll_rejects_non_2xx_and_malformed_bodies() {
        let codec = AladdinCodec::new();

        for status in [0, 199, 300, 404, 503] {
            match codec.decode_poll(&NO_STATE, status, b"{}") {
                Err(AlgebraError::UnexpectedStatus {
                    status: seen,
                    message,
                }) => {
                    assert_eq!(seen, status);
                    assert!(message.contains(&status.to_string()));
                }
                other => panic!("status {status} must be rejected, got {other:?}"),
            }
        }

        assert!(matches!(
            codec.decode_poll(&NO_STATE, 200, b"not json"),
            Err(AlgebraError::Decode { .. })
        ));
        assert!(matches!(
            codec.decode_poll(&NO_STATE, 200, br#"{"doors": {}}"#),
            Err(AlgebraError::Decode { .. })
        ));
        assert!(matches!(
            codec.decode_poll(&NO_STATE, 204, b""),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn door_ids_that_are_not_one_safe_segment_are_rejected() {
        for id in ["bay-1", "BAY_1", "9", "a-b_c"] {
            assert!(validate_door_id(id).is_ok(), "{id} should be accepted");
        }
        for id in [
            "",
            ".",
            "..",
            "../escape",
            "bay/1",
            "bad.id",
            "plus+",
            "bay 1",
            "bay\n1",
            "caf\u{e9}",
        ] {
            match validate_door_id(id) {
                Err(AlgebraError::InvalidKey { key, .. }) => assert_eq!(key, id),
                other => panic!("{id:?} must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn status_words_map_to_normalized_covers() {
        assert_eq!(
            door_status_to_cover("closed"),
            CoverPayload {
                position: Some(0.0),
                tilt: None,
                state: Some("closed".to_string()),
                action: None,
                ..CoverPayload::default()
            }
        );
        assert_eq!(door_status_to_cover("OPEN").position, Some(1.0));
        assert_eq!(door_status_to_cover("OPEN").state.as_deref(), Some("open"));
        for word in ["opening", "closing", "stopped", "CLOSING"] {
            let cover = door_status_to_cover(word);
            assert_eq!(cover.position, Some(0.5), "{word}");
            assert_eq!(cover.tilt, None);
            assert_eq!(cover.action, None);
        }
        let unknown = door_status_to_cover("Jammed");
        assert_eq!(unknown.position, None);
        assert_eq!(unknown.state.as_deref(), Some("jammed"));
    }

    #[test]
    fn actions_are_resolved_case_insensitively() {
        for action in ["open", "OPEN", "Open"] {
            assert_eq!(
                cover_request_to_action(&command(Some(action), None, None)),
                Ok("open")
            );
        }
        assert_eq!(
            cover_request_to_action(&command(Some("close"), None, None)),
            Ok("close")
        );
        assert_eq!(
            cover_request_to_action(&command(Some("STOP"), None, None)),
            Ok("stop")
        );

        for action in ["explode", "", "open all", "stop!"] {
            assert!(matches!(
                cover_request_to_action(&command(Some(action), None, None)),
                Err(AlgebraError::UnsupportedCommand { .. })
            ));
        }
    }

    #[test]
    fn positions_are_normalized_and_out_of_range_positions_are_rejected() {
        for (position, expected) in [
            (0.0, "close"),
            (0.49, "close"),
            (0.5, "open"),
            (1.0, "open"),
        ] {
            assert_eq!(
                cover_request_to_action(&command(None, Some(position), None)),
                Ok(expected),
                "position {position}"
            );
        }

        for position in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(
                cover_request_to_action(&command(None, Some(position), None)),
                Err(AlgebraError::UnsupportedCommand { .. })
            ));
        }
    }

    #[test]
    fn cover_enums_round_trip_across_both_genie_surfaces() {
        for (code, partner, state) in [
            (1, "open", CoverState::Open),
            (2, "opening", CoverState::Opening),
            (3, "timeout_opening", CoverState::OpenTimeout),
            (4, "closed", CoverState::Closed),
            (5, "closing", CoverState::Closing),
            (6, "timeout_closing", CoverState::ClosedTimeout),
            (7, "unknown", CoverState::Unknown),
        ] {
            let mobile = mobile_door_to_cover(code, 0, None, None);
            assert_eq!(mobile, genie_status_to_cover(partner, None, None));
            assert_eq!(
                cover_value(&mobile).unwrap()["state"],
                serde_json::json!(state)
            );
        }
        for action in [CoverAction::Open, CoverAction::Close, CoverAction::Stop] {
            let cmd = command(Some(action_word(action)), None, None);
            assert_eq!(requested_action(&cmd), Ok(action));
            assert_eq!(serde_json::json!(action), action_word(action));
        }
        assert!(requested_action(&command(Some(" open "), None, None)).is_err());
    }

    #[test]
    fn tilt_and_contradictory_or_unknown_fields_reject_the_request() {
        for tilt in [0.0, 0.5, 1.0, -0.01, 1.01, f64::NAN, f64::INFINITY] {
            assert!(
                matches!(
                    cover_request_to_action(&command(Some("open"), None, Some(tilt))),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "tilt {tilt} must be rejected before any request exists"
            );
        }

        // Contradictory or out-of-range position paired with an action is rejected.
        assert!(matches!(
            cover_request_to_action(&command(Some("open"), Some(0.0), None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        assert!(matches!(
            cover_request_to_action(&command(Some("close"), Some(1.0), None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        assert!(matches!(
            cover_request_to_action(&command(Some("open"), Some(5.0), None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        assert_eq!(
            cover_request_to_action(&command(Some("open"), Some(1.0), None)),
            Ok("open")
        );
        assert_eq!(
            cover_request_to_action(&command(Some("close"), Some(0.0), None)),
            Ok("close")
        );

        // Typos in field names fail deserialization instead of actuating on another field.
        assert!(
            serde_json::from_str::<CoverPayload>(r#"{"Action":"close","position":1.0}"#).is_err()
        );
    }

    #[test]
    fn adapter_owned_safety_fields_are_rejected_on_a_command() {
        let obstruction = CoverPayload {
            action: Some("close".to_string()),
            obstruction: true,
            ..CoverPayload::default()
        };
        assert!(matches!(
            cover_request_to_action(&obstruction),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));

        let fault = CoverPayload {
            action: Some("close".to_string()),
            fault: Some("jammed".to_string()),
            ..CoverPayload::default()
        };
        assert!(matches!(
            cover_request_to_action(&fault),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));

        let confirmed = CoverPayload {
            action: Some("close".to_string()),
            confirmed: true,
            ..CoverPayload::default()
        };
        assert!(matches!(
            cover_request_to_action(&confirmed),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));

        // Reporting fields a request may legitimately echo are simply ignored.
        let echoed = CoverPayload {
            action: Some("close".to_string()),
            link_status: Some("connected".to_string()),
            battery_level: Some(80),
            ..CoverPayload::default()
        };
        assert_eq!(cover_request_to_action(&echoed), Ok("close"));
    }

    #[test]
    fn a_payload_without_verb_or_position_is_unsupported() {
        assert!(matches!(
            cover_request_to_action(&command(None, None, None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        let state_only = CoverPayload {
            state: Some("open".to_string()),
            ..CoverPayload::default()
        };
        assert!(matches!(
            cover_request_to_action(&state_only),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }

    #[test]
    fn encode_command_emits_a_validated_relative_post() {
        let codec = AladdinCodec::new();
        let spec = codec
            .encode_command(
                &NO_STATE,
                &key("doors/bay-1"),
                command(Some("open"), None, None),
            )
            .expect("command encodes");

        assert_eq!(spec.relative_path, "/v1/doors/bay-1/command");
        assert_eq!(spec.method.as_str(), "POST");
        assert_eq!(
            spec.body.as_deref(),
            Some(br#"{"action":"open"}"#.as_slice())
        );
        spec.validate().expect("the host will accept this spec");

        let from_position = codec
            .encode_command(
                &NO_STATE,
                &key("doors/bay-1"),
                command(None, Some(0.9), None),
            )
            .expect("position command encodes");
        assert_eq!(
            from_position.body.as_deref(),
            Some(br#"{"action":"open"}"#.as_slice())
        );
        from_position.validate().expect("valid spec");
    }

    #[test]
    fn commands_for_keys_this_adapter_does_not_own_are_rejected() {
        let codec = AladdinCodec::new();
        for raw in [
            "elsewhere/bay-1",
            "doors/bay-1/extra",
            "doors/bad.id",
            "doors",
        ] {
            let foreign = key(raw);
            match codec.encode_command(&NO_STATE, &foreign, command(Some("open"), None, None)) {
                Err(AlgebraError::UnknownThing { key: rejected }) => assert_eq!(rejected, foreign),
                other => panic!("{raw} must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn command_response_is_correlated_and_normalized() {
        let codec = AladdinCodec::new();
        let door = key("doors/bay-1");
        let body = br#"{"id":"bay-1","name":"Main","state":"open"}"#;

        let (_, deltas, payload) = codec
            .decode_command_response(&NO_STATE, &door, 200, body)
            .expect("valid command response");
        assert_eq!(
            upserts(&deltas),
            vec![(
                "doors/bay-1".to_string(),
                serde_json::json!({"position": 1.0, "state": "open"})
            )]
        );
        assert_eq!(
            payload,
            Some(serde_json::json!({"position": 1.0, "state": "open"}))
        );

        // Replay: the same reply produces the same values.
        assert_eq!(
            codec.decode_command_response(&NO_STATE, &door, 200, body),
            Ok((NO_STATE, deltas, payload))
        );
    }

    #[test]
    fn command_response_for_another_door_is_rejected() {
        let codec = AladdinCodec::new();
        let requested = key("doors/bay-1");
        for body in [
            br#"{"id":"bay-2","state":"open"}"#.as_slice(),
            br#"{"id":"../escape","state":"open"}"#.as_slice(),
            br#"{"id":"","state":"open"}"#.as_slice(),
        ] {
            match codec.decode_command_response(&NO_STATE, &requested, 200, body) {
                Err(AlgebraError::UnknownThing { key: rejected }) => {
                    assert_eq!(rejected, requested);
                }
                other => panic!("mismatched reply must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn command_response_rejects_non_2xx_and_malformed_bodies() {
        let codec = AladdinCodec::new();
        let door = key("doors/bay-1");

        match codec.decode_command_response(&NO_STATE, &door, 401, b"") {
            Err(AlgebraError::UnexpectedStatus { status, .. }) => assert_eq!(status, 401),
            other => panic!("401 must be rejected, got {other:?}"),
        }
        assert!(matches!(
            codec.decode_command_response(&NO_STATE, &door, 200, b"<html>"),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn every_emitted_spec_is_safe_for_the_host() {
        let codec = AladdinCodec::new();

        let poll = codec.poll_spec();
        assert_eq!(poll.relative_path, "/v1/doors");
        assert_eq!(poll.method.as_str(), "GET");
        poll.validate().expect("poll spec is safe");

        for id in ["bay-1", "BAY_2", "9"] {
            for cmd in [
                command(Some("open"), None, None),
                command(Some("close"), None, None),
                command(Some("stop"), None, None),
                command(None, Some(0.0), None),
                command(None, Some(1.0), None),
            ] {
                let spec = codec
                    .encode_command(&NO_STATE, &key(&format!("doors/{id}")), cmd)
                    .expect("command encodes");
                spec.validate()
                    .unwrap_or_else(|err| panic!("spec for {id} is not host-safe: {err}"));
                assert!(!spec.relative_path.contains("://"));
                assert!(spec.relative_path.starts_with("/v1/doors/"));
            }
        }
    }

    #[test]
    fn cover_payload_serializes_only_what_it_knows() {
        let empty = serde_json::to_value(CoverPayload::default()).expect("serializes");
        assert_eq!(empty, serde_json::json!({}));

        let closed = serde_json::to_value(door_status_to_cover("closed")).expect("serializes");
        assert_eq!(
            closed,
            serde_json::json!({"position": 0.0, "state": "closed"})
        );

        let parsed: CoverPayload =
            serde_json::from_value(serde_json::json!({"action": "Open"})).expect("deserializes");
        assert_eq!(parsed.action.as_deref(), Some("Open"));
        assert_eq!(parsed.position, None);
        assert!(!parsed.obstruction);
        assert!(!parsed.confirmed);
    }

    #[test]
    fn safety_fields_are_additive_for_existing_readers() {
        // A reader that only knows the original four fields still parses a payload that carries
        // the new ones, and a payload without them parses with every new field defaulted.
        let full: CoverPayload = serde_json::from_value(serde_json::json!({
            "position": 0.0,
            "state": "closed",
            "obstruction": true,
            "fault": "device reported fault code 3",
            "link_status": "connected",
            "battery_level": 42,
            "confirmed": true
        }))
        .expect("deserializes");
        assert!(full.obstruction);
        assert_eq!(full.fault.as_deref(), Some("device reported fault code 3"));
        assert_eq!(full.link_status.as_deref(), Some("connected"));
        assert_eq!(full.battery_level, Some(42));
        assert!(full.confirmed);

        let legacy: CoverPayload =
            serde_json::from_value(serde_json::json!({"position": 1.0, "state": "open"}))
                .expect("deserializes");
        assert!(!legacy.obstruction);
        assert_eq!(legacy.fault, None);
        assert_eq!(legacy.link_status, None);
        assert_eq!(legacy.battery_level, None);
        assert!(!legacy.confirmed);
    }

    /// Every mode the codec can speak, with the door-list path each one polls.
    const MODES: [(AladdinApiMode, &str); 3] = [
        (AladdinApiMode::LegacyRest, LEGACY_DOORS_PATH),
        (AladdinApiMode::GenieOAuth2, GENIE_DEVICES_PATH),
        (AladdinApiMode::GenieMobile, GENIE_MOBILE_DEVICES_PATH),
    ];

    #[test]
    fn each_mode_polls_and_commands_its_own_surface() {
        assert_eq!(LEGACY_DOORS_PATH, "/v1/doors");
        assert_eq!(GENIE_DEVICES_PATH, "/devices");
        assert_eq!(GENIE_MOBILE_DEVICES_PATH, "/devices");

        let legacy = AladdinCodec::new();
        assert_eq!(legacy.mode(), AladdinApiMode::LegacyRest);
        assert_eq!(legacy.doors_path(), "/v1/doors");
        assert_eq!(legacy.poll_spec().relative_path, "/v1/doors");
        assert_eq!(
            legacy
                .encode_command(
                    &NO_STATE,
                    &key("doors/bay-1"),
                    command(Some("open"), None, None)
                )
                .expect("command encodes")
                .relative_path,
            "/v1/doors/bay-1/command"
        );

        let partner = AladdinCodec::genie_oauth2();
        assert_eq!(partner.mode(), AladdinApiMode::GenieOAuth2);
        assert_eq!(partner.doors_path(), "/devices");
        assert_eq!(partner.poll_spec().relative_path, "/devices");
        let open = partner
            .encode_command(&NO_STATE, &key("doors/dev-1-1"), command(Some("open"), None, None))
            .expect("command encodes");
        assert_eq!(open.relative_path, "/devices/dev-1/doors/1/command");
        assert_eq!(open.method.as_str(), "POST");
        assert_eq!(
            open.body.as_deref(),
            Some(br#"{"command":"open"}"#.as_slice())
        );
        let close = partner
            .encode_command(
                &NO_STATE,
                &key("doors/dev-1-1"),
                command(None, Some(0.0), None),
            )
            .expect("command encodes");
        assert_eq!(close.relative_path, "/devices/dev-1/doors/1/command");
        assert_eq!(
            close.body.as_deref(),
            Some(br#"{"command":"close"}"#.as_slice())
        );

        let mobile = AladdinCodec::genie_mobile();
        assert_eq!(mobile.mode(), AladdinApiMode::GenieMobile);
        assert_eq!(mobile.doors_path(), "/devices");
        assert_eq!(mobile.poll_spec().relative_path, "/devices");
        let mobile_open = mobile
            .encode_command(&NO_STATE, &key("doors/dev-1-1"), command(Some("open"), None, None))
            .expect("command encodes");
        assert_eq!(mobile_open.relative_path, "/devices/dev-1/door/1/command");
        assert_eq!(
            mobile_open.body.as_deref(),
            Some(br#"{"command_key":"OpenDoor"}"#.as_slice())
        );
        let mobile_close = mobile
            .encode_command(&NO_STATE, &key("doors/dev-1-1"), command(Some("close"), None, None))
            .expect("command encodes");
        assert_eq!(
            mobile_close.body.as_deref(),
            Some(br#"{"command_key":"CloseDoor"}"#.as_slice())
        );

        for codec in [legacy, partner, mobile] {
            let poll = codec.poll_spec();
            assert_eq!(poll.method.as_str(), "GET");
            poll.validate().expect("poll spec is host-safe");
        }
    }

    #[test]
    fn genie_modes_refuse_a_stop_and_a_key_that_is_not_a_door_reference() {
        for codec in [AladdinCodec::genie_oauth2(), AladdinCodec::genie_mobile()] {
            let door = key("doors/dev-1-1");
            assert!(
                matches!(
                    codec.encode_command(&NO_STATE, &door, command(Some("stop"), None, None)),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "{:?} has no stop",
                codec.mode()
            );

            // A single-segment key that carries no `-<door number>` suffix names no door on
            // either Genie surface, so it is refused instead of being addressed to door zero.
            let unnumbered = key("doors/BAY_1");
            match codec.encode_command(&NO_STATE, &unnumbered, command(Some("open"), None, None)) {
                Err(AlgebraError::UnknownThing { key: rejected }) => {
                    assert_eq!(rejected, unnumbered)
                }
                other => panic!("a key that is not a door reference must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn every_mode_emits_specs_the_host_accepts() {
        for (mode, path) in MODES {
            let codec = AladdinCodec::with_mode(mode);

            let poll = codec.poll_spec();
            poll.validate()
                .unwrap_or_else(|err| panic!("{mode:?} poll spec is not host-safe: {err}"));
            assert_eq!(poll.relative_path, path);

            let ids: &[&str] = match mode {
                AladdinApiMode::LegacyRest => &["bay-1", "BAY_2", "9", "a-b_c"],
                _ => &["dev-1-1", "DEV_2-3", "9-1", "a-b_c-2"],
            };
            for id in ids {
                for cmd in [
                    command(Some("open"), None, None),
                    command(Some("close"), None, None),
                    command(None, Some(0.0), None),
                    command(None, Some(1.0), None),
                ] {
                    let spec = codec
                        .encode_command(&NO_STATE, &key(&format!("doors/{id}")), cmd)
                        .expect("command encodes");
                    spec.validate().unwrap_or_else(|err| {
                        panic!("{mode:?} spec for {id} is not host-safe: {err}")
                    });
                    assert!(spec.relative_path.starts_with(path), "{mode:?} {id}");
                    assert!(!spec.relative_path.contains("://"), "{mode:?} {id}");
                }
            }
        }
    }

    #[test]
    fn the_normalised_status_vocabulary_is_fully_covered() {
        for (word, position) in [
            ("open", 1.0),
            ("opening", 0.5),
            ("closed", 0.0),
            ("closing", 0.5),
            ("stopped", 0.5),
        ] {
            let cover = door_status_to_cover(word);
            assert_eq!(cover.position, Some(position), "{word}");
            assert_eq!(cover.state.as_deref(), Some(word), "{word}");
            assert_eq!(cover.tilt, None, "{word}");
            assert_eq!(cover.action, None, "{word}");
        }

        // A word outside the vocabulary keeps its lowercased text and claims no position.
        for word in ["Jammed", "unknown", ""] {
            let cover = door_status_to_cover(word);
            let lowered = word.to_ascii_lowercase();
            assert_eq!(cover.position, None, "{word}");
            assert_eq!(cover.state.as_deref(), Some(lowered.as_str()), "{word}");
            assert_eq!(cover.tilt, None, "{word}");
            assert_eq!(cover.action, None, "{word}");
        }

        // The Partner API's stop words decode to the shared stopped states, with no position and
        // a fault that names the stop.
        for (word, stopped) in [
            ("timeout_opening", OPEN_TIMEOUT),
            ("Timeout_Closing", CLOSED_TIMEOUT),
        ] {
            let cover = genie_status_to_cover(word, Some("connected"), Some(50));
            assert_eq!(cover.state.as_deref(), Some(stopped), "{word}");
            assert_eq!(cover.position, None, "{word}");
            assert_eq!(cover.fault.as_deref(), Some(stopped), "{word}");
            assert!(!cover.obstruction, "{word}");
            assert_eq!(cover.link_status.as_deref(), Some("connected"));
            assert_eq!(cover.battery_level, Some(50));
        }

        // The Partner API decodes the same words to the same positions and carries the vendor's
        // link and battery words through unchanged.
        let (_, partner) = AladdinCodec::genie_oauth2()
            .decode_poll(&NO_STATE, 200, GENIE_POLL_FIXTURE)
            .expect("valid poll");
        let seen = upserts(&partner);
        assert_eq!(
            seen[0],
            (
                "doors/dev-1-1".to_string(),
                serde_json::json!({
                    "position": 0.0,
                    "state": "closed",
                    "link_status": "connected",
                    "battery_level": 92
                })
            )
        );
        assert_eq!(
            seen[1],
            (
                "doors/dev-1-2".to_string(),
                serde_json::json!({"position": 0.5, "state": "opening"})
            )
        );
        assert_eq!(
            seen[2],
            (
                "doors/dev-2-1".to_string(),
                serde_json::json!({"position": 1.0, "state": "open", "link_status": "paired"})
            )
        );
        assert_eq!(
            seen[4],
            (
                "doors/dev-3-1".to_string(),
                serde_json::json!({"state": "unknown", "link_status": "not_config"})
            ),
            "an unknown status claims no position"
        );
        assert_eq!(
            seen.len(),
            5,
            "a hostile device id, a zero door number and an absurd door number are all dropped"
        );
    }

    #[test]
    fn genie_decodes_both_the_nested_device_shape_and_the_flat_door_list() {
        let codec = AladdinCodec::genie_oauth2();

        let (_, nested) = codec
            .decode_poll(&NO_STATE, 200, GENIE_POLL_FIXTURE)
            .expect("the device-oriented list decodes");
        assert_eq!(
            upserts(&nested)[0],
            (
                "doors/dev-1-1".to_string(),
                serde_json::json!({
                    "position": 0.0,
                    "state": "closed",
                    "link_status": "connected",
                    "battery_level": 92
                })
            )
        );

        let (_, flat) = codec
            .decode_poll(&NO_STATE, 200, GENIE_FLAT_POLL_FIXTURE)
            .expect("the flat door list still decodes");
        assert_eq!(
            upserts(&flat),
            vec![(
                "doors/dev-1-1".to_string(),
                serde_json::json!({
                    "position": 0.0,
                    "state": "closed",
                    "link_status": "connected",
                    "battery_level": 92
                })
            )]
        );

        // `batteryLevel`/`battery_level`, `index`/`door_number` and camel-case aliases all decode.
        let aliases: &[u8] = br#"{"devices":[{"deviceId":"dev-1","doors":[
            {"doorNumber":2,"status":"open","linkStatus":"connected","battery_level":7}
        ]}]}"#;
        let (_, deltas) = codec
            .decode_poll(&NO_STATE, 200, aliases)
            .expect("aliases decode");
        assert_eq!(
            upserts(&deltas),
            vec![(
                "doors/dev-1-2".to_string(),
                serde_json::json!({
                    "position": 1.0,
                    "state": "open",
                    "link_status": "connected",
                    "battery_level": 7
                })
            )]
        );

        // A body that is none of the accepted shapes is a decode failure, not an empty poll.
        assert!(matches!(
            codec.decode_poll(&NO_STATE, 200, b"{}"),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn the_mobile_integer_status_table_is_fully_covered() {
        for (code, state, position) in [
            (1_i64, "open", Some(1.0)),
            (2, "opening", Some(0.5)),
            (3, "open_timeout", None),
            (4, "closed", Some(0.0)),
            (5, "closing", Some(0.5)),
            (6, "closed_timeout", None),
            (0, "unknown", None),
            (7, "unknown", None),
            (99, "unknown", None),
        ] {
            let cover = mobile_door_to_cover(code, 0, None, None);
            assert_eq!(cover.state.as_deref(), Some(state), "status {code}");
            assert_eq!(cover.position, position, "status {code}");
            assert!(!cover.obstruction, "status {code} with no fault");
        }

        // A timeout status is a fault, and claims no position.
        for code in [3_i64, 6] {
            let cover = mobile_door_to_cover(code, 0, None, None);
            assert!(cover.fault.is_some(), "status {code} is a timeout fault");
            assert_eq!(cover.position, None, "status {code}");
        }

        // A timeout names itself in `fault`, and is not an obstruction.
        assert_eq!(
            mobile_door_to_cover(3, 0, None, None).fault.as_deref(),
            Some(OPEN_TIMEOUT)
        );
        assert_eq!(
            mobile_door_to_cover(6, 0, None, None).fault.as_deref(),
            Some(CLOSED_TIMEOUT)
        );

        // A non-zero fault code is named, and is never an obstruction on its own.
        for code in [1_i64, 3, 255] {
            let cover = mobile_door_to_cover(4, code, None, None);
            assert!(!cover.obstruction, "fault {code} is not an obstruction");
            assert_eq!(
                cover.fault.as_deref(),
                Some(format!("device reported fault code {code}").as_str())
            );
            assert_eq!(cover.position, Some(0.0), "the reported status still decodes");
        }

        let (_, deltas) = AladdinCodec::genie_mobile()
            .decode_poll(&NO_STATE, 200, MOBILE_POLL_FIXTURE)
            .expect("valid poll");
        let seen = upserts(&deltas);
        assert_eq!(
            seen[0],
            (
                "doors/dev-1-1".to_string(),
                serde_json::json!({"position": 0.0, "state": "closed", "battery_level": 88})
            )
        );
        assert_eq!(
            seen[3],
            (
                "doors/dev-2-2".to_string(),
                serde_json::json!({
                    "position": 0.5,
                    "state": "closing",
                    "fault": "device reported fault code 3"
                })
            )
        );
        assert_eq!(
            seen.len(),
            4,
            "a hostile device id and a zero door number are dropped"
        );
    }

    #[test]
    fn door_refs_round_trip_and_reject_malformed_segments() {
        for (device, number) in [("dev-1", 1), ("DEV_2", 3), ("9", 1), ("a-b_c", 12)] {
            let door = DoorRef::new(device, number).expect("valid door");
            let segment = door.key_segment();
            assert_eq!(
                DoorRef::parse(&segment).expect("parses back"),
                door,
                "{segment}"
            );
        }

        // A device id that itself ends in digits stays unambiguous.
        assert_eq!(
            DoorRef::parse("dev-1-2").expect("parses"),
            DoorRef::new("dev-1", 2).expect("valid")
        );

        // A segment with no trailing digit run, an empty half, an out-of-range number or a byte
        // outside the safe set never becomes a door reference.
        for segment in [
            "dev-", "-1", "dev-x", "dev-1-", "dev-0", "dev-100", "bad.id-1", "dev-1.5", "dev 1-2",
        ] {
            assert!(
                DoorRef::parse(segment).is_err(),
                "{segment:?} must not parse as a door reference"
            );
        }
        for (device, number) in [("dev-1", 0), ("dev-1", MAX_DOOR_NUMBER + 1), ("bad.id", 1)] {
            assert!(
                DoorRef::new(device, number).is_err(),
                "{device}/{number} must be rejected"
            );
        }
    }

    #[test]
    fn modes_round_trip_and_the_default_is_the_original_surface() {
        assert_eq!(AladdinApiMode::default(), AladdinApiMode::LegacyRest);
        assert_eq!(AladdinCodec::default(), AladdinCodec::new());
        assert_eq!(AladdinCodec::default().mode(), AladdinApiMode::LegacyRest);
        assert_eq!(
            AladdinCodec::default().poll_spec().relative_path,
            LEGACY_DOORS_PATH
        );

        for mode in [
            AladdinApiMode::LegacyRest,
            AladdinApiMode::GenieOAuth2,
            AladdinApiMode::GenieMobile,
        ] {
            let codec = AladdinCodec::with_mode(mode);
            assert_eq!(codec.mode(), mode);
            assert_eq!(AladdinCodec::with_mode(codec.mode()), codec);
            // The codec is cloneable, so handing it around by value keeps the mode.
            let copied = codec.clone();
            assert_eq!(copied.mode(), mode);
            assert_eq!(copied, codec);
        }

        assert_ne!(
            AladdinCodec::genie_oauth2().poll_spec(),
            AladdinCodec::new().poll_spec()
        );
        assert_ne!(AladdinCodec::genie_oauth2(), AladdinCodec::new());
        // Both Genie modes read the same device-oriented list path; their command shapes differ.
        assert_eq!(
            AladdinCodec::genie_mobile().poll_spec(),
            AladdinCodec::genie_oauth2().poll_spec()
        );
        assert!(!AladdinApiMode::LegacyRest.verifies_commands());
        assert!(AladdinApiMode::GenieOAuth2.verifies_commands());
        assert!(AladdinApiMode::GenieMobile.verifies_commands());
    }

    #[test]
    fn the_codec_carries_no_credential_clock_or_io() {
        for (mode, _) in MODES {
            let codec = AladdinCodec::with_mode(mode);

            // No credential: the poll sets no header, no query pair and no body at all, and the
            // command sets only its content type. Validation, which rejects every host-owned
            // header and any opaque vault handle text, passes on both.
            let poll = codec.poll_spec();
            assert!(poll.headers.is_empty(), "{mode:?} poll sets no header");
            assert!(poll.query.is_empty(), "{mode:?} poll sets no query pair");
            assert!(poll.body.is_none(), "{mode:?} poll sends no body");
            poll.validate().expect("poll spec is host-safe");

            let door_key = match mode {
                AladdinApiMode::LegacyRest => key("doors/bay-1"),
                _ => key("doors/dev-1-1"),
            };
            let encoded = codec
                .encode_command(&NO_STATE, &door_key, command(Some("open"), None, None))
                .expect("command encodes");
            assert_eq!(
                encoded.headers,
                vec![("Content-Type".to_string(), "application/json".to_string())],
                "{mode:?} command sets only its content type"
            );
            assert!(
                encoded.query.is_empty(),
                "{mode:?} command sets no query pair"
            );
            encoded.validate().expect("command spec is host-safe");

            // No clock and no I/O: nothing is remembered between calls and nothing depends on
            // when or how often a call happens, so every value is reproduced exactly.
            let body: &[u8] = match mode {
                AladdinApiMode::LegacyRest => POLL_FIXTURE,
                AladdinApiMode::GenieOAuth2 => GENIE_POLL_FIXTURE,
                AladdinApiMode::GenieMobile => MOBILE_POLL_FIXTURE,
            };
            let (first_state, first) = codec.decode_poll(&NO_STATE, 200, body).expect("valid poll");
            let (second_state, second) =
                codec.decode_poll(&NO_STATE, 200, body).expect("valid poll");
            assert_eq!(
                first_state, second_state,
                "{mode:?} remembers the same doors"
            );
            assert_eq!(first, second, "{mode:?} decodes the same bytes identically");
            assert_eq!(
                codec.encode_command(&NO_STATE, &door_key, command(Some("open"), None, None)),
                codec.encode_command(&NO_STATE, &door_key, command(Some("open"), None, None)),
                "{mode:?} encodes the same command identically"
            );
        }
    }

    #[test]
    fn friendly_paths_remap_a_door_in_both_directions() {
        let codec = AladdinCodec::new()
            .with_friendly_paths([("bay-1", "garage/garage_door")])
            .expect("valid mapping");
        assert_eq!(
            codec
                .thing_key_for_door("bay-1")
                .expect("mapped key")
                .as_str(),
            "garage/garage_door"
        );
        assert_eq!(
            codec
                .thing_key_for_door("bay-2")
                .expect("unmapped door keeps the default")
                .as_str(),
            "doors/bay-2"
        );

        let (_, deltas) = codec
            .decode_poll(&NO_STATE, 200, POLL_FIXTURE)
            .expect("valid poll");
        let seen = upserts(&deltas);
        assert_eq!(seen[0].0, "garage/garage_door");
        assert_eq!(seen[1].0, "doors/bay-2");

        // A command arriving on the friendly path still addresses the right door.
        let spec = codec
            .encode_command(
                &NO_STATE,
                &key("garage/garage_door"),
                command(Some("close"), None, None),
            )
            .expect("command encodes");
        assert_eq!(spec.relative_path, "/v1/doors/bay-1/command");

        // Mapping a door twice, or an invalid key, is refused.
        assert!(AladdinCodec::new()
            .with_friendly_paths([("bay-1", "a"), ("bay-1", "b")])
            .is_err());
        assert!(AladdinCodec::new()
            .with_friendly_paths([("bay-1", "a"), ("bay-2", "a")])
            .is_err());
        assert!(AladdinCodec::new()
            .with_friendly_paths([("bay-1", "../escape")])
            .is_err());
        assert!(AladdinCodec::new()
            .with_friendly_paths([("bad.id", "a")])
            .is_err());
    }

    #[test]
    fn only_the_genie_modes_declare_a_verification_plan() {
        let door = key("doors/dev-1-1");
        let legacy_door = key("doors/bay-1");

        assert!(
            AladdinCodec::new()
                .command_verification(&NO_STATE, &legacy_door, &command(Some("close"), None, None))
                .is_none(),
            "the placeholder surface keeps its single-request behaviour"
        );

        let partner = AladdinCodec::genie_oauth2();
        let plan = partner
            .command_verification(&NO_STATE, &door, &command(Some("close"), None, None))
            .expect("a close declares a plan");
        assert_eq!(plan.spec.relative_path, "/devices");
        assert_eq!(plan.spec.method.as_str(), "GET");
        assert_eq!(plan.context, "close");
        assert_eq!(plan.timeout_ms, DEFAULT_CONFIRM_TIMEOUT_MS);
        assert_eq!(plan.interval_ms, DEFAULT_CONFIRM_POLL_INTERVAL_MS);
        plan.spec.validate().expect("host-safe status read");

        let mobile = AladdinCodec::genie_mobile();
        let mobile_plan = mobile
            .command_verification(&NO_STATE, &door, &command(Some("open"), None, None))
            .expect("an open declares a plan");
        assert_eq!(mobile_plan.spec.relative_path, "/devices");
        assert_eq!(mobile_plan.context, "open");

        // A command the codec cannot express declares no plan, so the encode error is the answer.
        assert!(partner
            .command_verification(&NO_STATE, &door, &command(Some("stop"), None, None))
            .is_none());
        assert!(partner
            .command_verification(&NO_STATE, &door, &command(None, None, None))
            .is_none());

        // Timing is host policy expressed as a value.
        let tuned = AladdinCodec::genie_oauth2()
            .with_confirm_timeout_ms(1_000)
            .with_confirm_poll_interval_ms(100);
        let tuned_plan = tuned
            .command_verification(&NO_STATE, &door, &command(Some("close"), None, None))
            .expect("plan");
        assert_eq!(tuned_plan.timeout_ms, 1_000);
        assert_eq!(tuned_plan.interval_ms, 100);
        assert_eq!(tuned.confirm_timeout_ms(), 1_000);
        assert_eq!(tuned.confirm_poll_interval_ms(), 100);
    }

    #[test]
    fn verification_confirms_only_the_requested_end_state() {
        let codec = AladdinCodec::genie_oauth2();
        let door = key("doors/dev-1-1");
        let close = plan("close");

        let closing = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(1, 4_000),
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"closing"}"#,
            )
            .expect("decodes");
        match closing {
            VerificationStep::Pending { deltas } => assert_eq!(
                upserts(&deltas),
                vec![(
                    "doors/dev-1-1".to_string(),
                    serde_json::json!({"position": 0.5, "state": "closing"})
                )],
                "a door in motion emits a progress fact and keeps waiting"
            ),
            other => panic!("a moving door is pending, got {other:?}"),
        }

        let confirmed = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(2, 6_000),
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"closed"}"#,
            )
            .expect("decodes");
        match confirmed {
            VerificationStep::Confirmed { deltas, payload } => {
                assert_eq!(
                    upserts(&deltas),
                    vec![(
                        "doors/dev-1-1".to_string(),
                        serde_json::json!({"position": 0.0, "state": "closed"})
                    )]
                );
                assert_eq!(
                    payload,
                    Some(serde_json::json!({
                        "position": 0.0,
                        "state": "closed",
                        "confirmed": true
                    })),
                    "only an observed end state is confirmed"
                );
            }
            other => panic!("the requested end state confirms, got {other:?}"),
        }

        // The opposite end state is never a confirmation of an open.
        let opened = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &plan("open"),
                attempt(0, 2_000),
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"open"}"#,
            )
            .expect("decodes");
        assert!(matches!(opened, VerificationStep::Confirmed { .. }));
        let wrong = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &plan("open"),
                attempt(0, 2_000),
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"closed"}"#,
            )
            .expect("decodes");
        assert!(
            matches!(wrong, VerificationStep::Pending { .. }),
            "a closed door is not an observed open"
        );
    }

    #[test]
    fn verification_stops_on_obstruction_fault_reversal_and_misconfiguration() {
        let codec = AladdinCodec::genie_mobile();
        let door = key("doors/dev-1-1");
        let close = plan("close");

        let obstructed = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(1, 4_000),
                200,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":5,"fault":0,"obstruction":true}]}]}"#,
            )
            .expect("decodes");
        match obstructed {
            VerificationStep::Failed { deltas, code, .. } => {
                assert_eq!(code, "obstruction");
                assert_eq!(
                    upserts(&deltas)[0].1["obstructed"],
                    serde_json::Value::Bool(true),
                    "the obstruction fact is emitted before the failure"
                );
            }
            other => panic!("an obstruction signal is an obstruction, got {other:?}"),
        }

        let faulted = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(1, 4_000),
                200,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":5,"fault":2}]}]}"#,
            )
            .expect("decodes");
        match faulted {
            VerificationStep::Failed {
                deltas,
                code,
                message,
            } => {
                assert_eq!(code, "device_fault");
                assert!(message.contains("fault code 2"), "{message}");
                assert!(
                    upserts(&deltas)[0].1.get("obstruction").is_none(),
                    "a fault code is never reported as an obstruction"
                );
            }
            other => panic!("a fault code is a device fault, got {other:?}"),
        }

        let timed_out = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(9, 30_000),
                200,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":6,"fault":0}]}]}"#,
            )
            .expect("decodes");
        match timed_out {
            VerificationStep::Failed {
                code,
                message,
                deltas,
            } => {
                assert_eq!(code, CLOSED_TIMEOUT);
                assert!(
                    message.contains("stopped before it finished closing"),
                    "{message}"
                );
                assert!(upserts(&deltas)[0].1.get("position").is_none());
            }
            other => panic!("a stopped door fails with its own code, got {other:?}"),
        }

        // A stop that names a fault code as well is reported as the fault, with its code.
        let stopped_and_faulted = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(9, 30_000),
                200,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":6,"fault":9}]}]}"#,
            )
            .expect("decodes");
        match stopped_and_faulted {
            VerificationStep::Failed { code, message, .. } => {
                assert_eq!(code, "device_fault");
                assert!(message.contains("fault code 9"), "{message}");
            }
            other => panic!("a fault code wins over the stop, got {other:?}"),
        }

        // A door that keeps reporting its starting position past the grace period did not close.
        let reversed = codec
            .decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(9, 30_000),
                200,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":1,"fault":0}]}]}"#,
            )
            .expect("decodes");
        match reversed {
            VerificationStep::Failed { code, .. } => assert_eq!(code, "door_reversed"),
            other => panic!("a door still open after the grace period fails, got {other:?}"),
        }

        let partner = AladdinCodec::genie_oauth2();
        let not_configured = partner
            .decode_verification(
                &NO_STATE,
                &door,
                &plan("open"),
                attempt(0, 2_000),
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"unknown","link_status":"not_config"}"#,
            )
            .expect("decodes");
        match not_configured {
            VerificationStep::Failed { code, .. } => assert_eq!(code, "device_not_configured"),
            other => panic!("an unconfigured device can never confirm, got {other:?}"),
        }

        // A status read that is not about this door is a decode failure, never a confirmation.
        assert!(matches!(
            codec.decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(0, 2_000),
                200,
                br#"{"devices":[{"device_id":"other","doors":[{"door_number":1,"door_status":4,"fault":0}]}]}"#,
            ),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn verification_retries_only_transient_status_reads_without_emitting_facts() {
        let codec = AladdinCodec::genie_oauth2();
        let door = key("doors/dev-1-1");
        let close = plan("close");
        for status in [429, 500, 503, 599] {
            assert!(
                matches!(
                    codec.decode_verification(&NO_STATE, &door, &close, attempt(0, 2_000), status, b"busy"),
                    Ok(VerificationStep::Pending { deltas }) if deltas.is_empty()
                ),
                "HTTP {status}"
            );
        }
        for status in [400, 401, 403, 404, 499] {
            assert!(
                matches!(
                    codec.decode_verification(
                        &NO_STATE,
                        &door,
                        &close,
                        attempt(1, 4_000),
                        status,
                        b""
                    ),
                    Err(AlgebraError::UnexpectedStatus { .. })
                ),
                "HTTP {status}"
            );
        }
        assert!(matches!(
            codec.decode_verification(
                &NO_STATE,
                &door,
                &close,
                attempt(2, 6_000),
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"closed"}"#,
            ),
            Ok(VerificationStep::Confirmed { .. })
        ));
    }

    #[test]
    fn the_verdict_is_a_pure_function_of_the_observation_and_the_wait() {
        let open = CoverPayload {
            state: Some("open".to_string()),
            position: Some(1.0),
            ..CoverPayload::default()
        };
        let closing = CoverPayload {
            state: Some("closing".to_string()),
            position: Some(0.5),
            ..CoverPayload::default()
        };
        let closed = CoverPayload {
            state: Some("closed".to_string()),
            position: Some(0.0),
            ..CoverPayload::default()
        };
        let grace = DEFAULT_CONFIRM_POLL_INTERVAL_MS * STARTUP_GRACE_INTERVALS;

        // Replay: the same inputs always produce the same verdict.
        for _ in 0..3 {
            assert_eq!(
                cover_verification_verdict("close", &closing, attempt(1, 4_000), grace),
                CoverVerdict::Pending
            );
            assert_eq!(
                cover_verification_verdict("close", &closed, attempt(1, 4_000), grace),
                CoverVerdict::Confirmed
            );
            assert_eq!(
                cover_verification_verdict("open", &closed, attempt(1, 4_000), grace),
                CoverVerdict::Pending,
                "inside the grace period the starting position is still plausible"
            );
            assert_eq!(
                cover_verification_verdict("open", &closed, attempt(9, grace + 1), grace),
                CoverVerdict::Reversed
            );
        }

        // Safety order: a fault or an obstruction wins over any position.
        let obstructed = CoverPayload {
            obstruction: true,
            ..closed.clone()
        };
        assert_eq!(
            cover_verification_verdict("close", &obstructed, attempt(0, 0), grace),
            CoverVerdict::Obstructed
        );
        let faulted = CoverPayload {
            fault: Some("jammed".to_string()),
            ..closed.clone()
        };
        assert_eq!(
            cover_verification_verdict("close", &faulted, attempt(0, 0), grace),
            CoverVerdict::Faulted
        );

        // A stopped door waits out the grace (it may be the state before the command), then
        // fails with its own verdict; it is never confirmed, whichever verb was asked for.
        for (word, verdict) in [
            (OPEN_TIMEOUT, CoverVerdict::OpenTimeout),
            (CLOSED_TIMEOUT, CoverVerdict::ClosedTimeout),
        ] {
            let stopped = door_status_to_cover(word);
            for target in ["open", "close"] {
                assert_eq!(
                    cover_verification_verdict(target, &stopped, attempt(0, grace), grace),
                    CoverVerdict::Pending,
                    "{word} inside the grace for {target}"
                );
                assert_eq!(
                    cover_verification_verdict(target, &stopped, attempt(9, grace + 1), grace),
                    verdict,
                    "{word} after the grace for {target}"
                );
            }
            // An obstruction still wins at once.
            let blocked = CoverPayload {
                obstruction: true,
                ..door_status_to_cover(word)
            };
            assert_eq!(
                cover_verification_verdict("close", &blocked, attempt(0, 0), grace),
                CoverVerdict::Obstructed
            );
        }

        // An unknown state never confirms and never fails on its own.
        let unknown = CoverPayload {
            state: Some("unknown".to_string()),
            ..CoverPayload::default()
        };
        assert_eq!(
            cover_verification_verdict("close", &unknown, attempt(0, 0), grace),
            CoverVerdict::Pending
        );
        assert_eq!(
            cover_verification_verdict("stop", &closed, attempt(0, 0), grace),
            CoverVerdict::Pending,
            "a stop has no end state to confirm"
        );
        assert_eq!(
            cover_verification_verdict("close", &open, attempt(0, 0), grace),
            CoverVerdict::Pending
        );
    }

    #[test]
    fn startup_grace_defaults_to_three_intervals_and_can_be_overridden() {
        // The codec keeps its historical three-poll-interval grace unless a host configures one,
        // so every existing codec unit test is unchanged.
        let codec = AladdinCodec::genie_oauth2();
        assert_eq!(
            codec.startup_grace_ms(),
            DEFAULT_CONFIRM_POLL_INTERVAL_MS * STARTUP_GRACE_INTERVALS
        );

        // Three intervals follow a tuned poll interval, and an explicit grace wins outright.
        let tuned = AladdinCodec::genie_oauth2().with_confirm_poll_interval_ms(1_000);
        assert_eq!(tuned.startup_grace_ms(), 3_000);
        let explicit = tuned.with_startup_grace_ms(DEFAULT_STARTUP_GRACE_MS);
        assert_eq!(explicit.startup_grace_ms(), DEFAULT_STARTUP_GRACE_MS);
        assert_eq!(DEFAULT_STARTUP_GRACE_MS, 25_000);

        // The default grace is not a delay in the end-state check: it changes how long the
        // starting position stays plausible. A real opener still reports `closed` while its
        // UL-325 warning beep sounds, which is exactly the false reversal this fixes.
        let closed = CoverPayload {
            state: Some("closed".to_string()),
            position: Some(0.0),
            ..CoverPayload::default()
        };
        assert_eq!(
            cover_verification_verdict("open", &closed, attempt(3, 7_000), 6_000),
            CoverVerdict::Reversed,
            "the historical six-second grace calls a cleanly opening door reversed"
        );
        assert_eq!(
            cover_verification_verdict("open", &closed, attempt(3, 7_000), 25_000),
            CoverVerdict::Pending,
            "twenty-five seconds keeps waiting through the beep and the cloud poll"
        );
    }

    #[test]
    fn genie_bad_request_requires_fresh_evidence_of_the_requested_state() {
        let door = key("doors/dev-1-1");
        let open = plan("open");
        for (codec, opened, closed) in [
            (
                AladdinCodec::genie_oauth2(),
                br#"{"device_id":"dev-1","door_number":1,"status":"open"}"#.as_slice(),
                br#"{"device_id":"dev-1","door_number":1,"status":"closed"}"#.as_slice(),
            ),
            (
                AladdinCodec::genie_mobile(),
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":1,"fault":0}]}]}"#,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4,"fault":0}]}]}"#,
            ),
        ] {
            let (state, deltas, payload) = codec
                .decode_command_response(&NO_STATE, &door, 400, opened)
                .expect("verify a Genie 400");
            assert!(deltas.is_empty(), "ignore even a plausible error body");
            assert!(payload.is_none());
            let check = |state, body| {
                codec
                    .decode_verification(state, &door, &open, attempt(0, 0), 200, body)
                    .expect("status read")
            };
            assert!(matches!(
                check(&state, opened),
                VerificationStep::Confirmed { deltas, payload: Some(value) }
                    if value["confirmed"] == true && upserts(&deltas)[0].1["state"] == "open"
            ));
            assert!(matches!(
                check(&state, closed),
                VerificationStep::Failed { code, message, .. }
                    if code == "unexpected_status" && message.contains("400")
            ));
            let (accepted, _, _) = codec
                .decode_command_response(&state, &door, 200, b"{}")
                .expect("next command accepted");
            assert!(matches!(
                check(&accepted, closed),
                VerificationStep::Pending { .. }
            ));
        }
        assert!(matches!(
            AladdinCodec::new().decode_command_response(&NO_STATE, &door, 400, b"{}"),
            Err(AlgebraError::UnexpectedStatus { status: 400, .. })
        ));
    }

    #[test]
    fn rejection_only_affects_the_commanded_door_until_the_next_poll() {
        let codec = AladdinCodec::genie_oauth2();
        let first = key("doors/dev-1-1");
        let second = key("doors/dev-1-2");
        let closed = br#"{"devices":[{"id":"dev-1","doors":[
            {"index":1,"status":"closed"},{"index":2,"status":"closed"}
        ]}]}"#;
        let check = |state, door| {
            codec
                .decode_verification(state, door, &plan("open"), attempt(0, 0), 200, closed)
                .unwrap()
        };
        let (state, _, _) = codec
            .decode_command_response(&NO_STATE, &first, 400, b"")
            .unwrap();
        assert!(matches!(check(&state, &second), VerificationStep::Pending { .. }));
        let (state, _, _) = codec
            .decode_command_response(&state, &second, 200, b"")
            .unwrap();
        assert!(matches!(check(&state, &first), VerificationStep::Failed { .. }));
        let (state, _) = codec.decode_poll(&state, 200, closed).unwrap();
        assert!(matches!(check(&state, &first), VerificationStep::Pending { .. }));
    }

    #[test]
    fn genie_bad_request_waits_only_for_safe_motion_toward_the_target() {
        let codec = AladdinCodec::genie_mobile();
        let door = key("doors/dev-1-1");
        let (state, _, _) = codec
            .decode_command_response(&NO_STATE, &door, 400, b"")
            .expect("verify a Genie 400");
        let check = |status, fault, obstruction| {
            let body = serde_json::json!({"devices": [{"device_id": "dev-1", "doors": [{
                "door_number": 1, "door_status": status, "fault": fault, "obstruction": obstruction
            }]}]});
            codec
                .decode_verification(
                    &state,
                    &door,
                    &plan("open"),
                    attempt(0, 0),
                    200,
                    body.to_string().as_bytes(),
                )
                .expect("status read")
        };
        assert!(matches!(
            check(2, 0, false),
            VerificationStep::Pending { .. }
        ));
        for (status, fault, obstruction, expected) in [
            (5, 0, false, "unexpected_status"),
            (0, 0, false, "unexpected_status"),
            (1, 0, true, "obstruction"),
            (1, 2, false, "device_fault"),
        ] {
            assert!(matches!(
                check(status, fault, obstruction),
                VerificationStep::Failed { code, .. } if code == expected
            ));
        }
    }

    #[test]
    fn an_accepted_genie_command_reply_never_claims_an_end_state() {
        for codec in [AladdinCodec::genie_oauth2(), AladdinCodec::genie_mobile()] {
            let door = key("doors/dev-1-1");
            // A reply that already reports the requested end state is still not a confirmation:
            // the verification decides, and the reply carries no `confirmed` flag.
            let body: &[u8] = match codec.mode() {
                AladdinApiMode::GenieOAuth2 => {
                    br#"{"device_id":"dev-1","door_number":1,"status":"closed"}"#
                }
                _ => br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4,"fault":0}]}]}"#,
            };
            let (_, deltas, payload) = codec
                .decode_command_response(&NO_STATE, &door, 200, body)
                .expect("accepted command");
            assert_eq!(payload, None, "{:?} reply is not the answer", codec.mode());
            for (_, state) in upserts(&deltas) {
                assert!(
                    state.get("confirmed").is_none(),
                    "an accepted command never claims a confirmation"
                );
            }

            // An unparseable but accepted reply is tolerated: the verification still decides.
            let (_, deltas, payload) = codec
                .decode_command_response(&NO_STATE, &door, 200, b"{}")
                .expect("accepted command with an empty object");
            assert!(deltas.is_empty());
            assert_eq!(payload, None);

            // A rejected command is still a rejection.
            assert!(matches!(
                codec.decode_command_response(&NO_STATE, &door, 409, b"{}"),
                Err(AlgebraError::UnexpectedStatus { .. })
            ));
        }
    }

    #[test]
    fn a_verification_plan_without_a_known_end_state_is_refused() {
        let codec = AladdinCodec::genie_oauth2();
        let door = key("doors/dev-1-1");
        assert!(matches!(
            codec.decode_verification(
                &NO_STATE,
                &door,
                &plan("stop"),
                attempt(0, 0),
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"closed"}"#,
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }

    #[test]
    fn a_door_that_leaves_a_complete_list_is_removed_in_every_mode() {
        let cases: [(AladdinCodec, &[u8], &[u8], &str); 3] = [
            (
                AladdinCodec::new(),
                br#"{"doors":[{"id":"bay-1","state":"closed"},{"id":"bay-2","state":"open"}]}"#,
                br#"{"doors":[{"id":"bay-1","state":"closed"}]}"#,
                "doors/bay-2",
            ),
            (
                AladdinCodec::genie_oauth2(),
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"},{"index":2,"status":"open"}]}]}"#,
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"}]}]}"#,
                "doors/dev-1-2",
            ),
            (
                AladdinCodec::genie_mobile(),
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4},{"door_number":2,"door_status":1}]}]}"#,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4}]}]}"#,
                "doors/dev-1-2",
            ),
        ];
        for (codec, both, one, gone) in cases {
            let mode = codec.mode();
            let (state, first) = codec.decode_poll(&NO_STATE, 200, both).expect("decodes");
            assert!(
                !first
                    .iter()
                    .any(|delta| matches!(delta, ThingDelta::Remove { .. })),
                "{mode:?}: the first poll removes nothing"
            );
            assert_eq!(state.seen_doors().count(), 2, "{mode:?}");

            let (state, second) = codec.decode_poll(&state, 200, one).expect("decodes");
            assert_eq!(
                second.last(),
                Some(&ThingDelta::Remove { key: key(gone) }),
                "{mode:?}: the missing door is removed after the doors that remain"
            );
            assert_eq!(upserts(&second).len(), 1, "{mode:?}");
            assert_eq!(state.seen_doors().collect::<Vec<_>>().len(), 1, "{mode:?}");

            // A failed poll changes nothing, so it can never remove a door.
            assert!(codec.decode_poll(&state, 503, one).is_err(), "{mode:?}");
        }
    }

    #[test]
    fn an_empty_or_partial_body_never_removes_a_door() {
        let codec = AladdinCodec::genie_oauth2();
        let (state, _) = codec
            .decode_poll(&NO_STATE, 200, GENIE_POLL_FIXTURE)
            .expect("decodes");
        let before: Vec<String> = state.seen_doors().map(str::to_string).collect();

        let (state, deltas) = codec
            .decode_poll(&state, 200, br#"{"devices":[]}"#)
            .expect("an empty list decodes");
        assert!(deltas.is_empty(), "{deltas:?}");
        assert_eq!(
            state.seen_doors().map(str::to_string).collect::<Vec<_>>(),
            before
        );

        let (state, deltas) = codec
            .decode_poll(
                &state,
                200,
                br#"{"device_id":"dev-1","door_number":1,"status":"closed"}"#,
            )
            .expect("a single door decodes");
        assert_eq!(upserts(&deltas).len(), 1);
        assert!(!deltas
            .iter()
            .any(|delta| matches!(delta, ThingDelta::Remove { .. })));
        assert_eq!(
            state.seen_doors().map(str::to_string).collect::<Vec<_>>(),
            before
        );

        // A command reply never changes what the poll remembers.
        let (after, _, _) = codec
            .decode_command_response(&state, &key("doors/dev-1-1"), 200, b"")
            .expect("an accepted command decodes");
        assert_eq!(after, state);
    }

    /// Polls `first` then `second` and asserts the second removes nothing, still reports
    /// `upserted` doors and still remembers every door the first one saw.
    fn assert_skipped_record_removes_nothing(
        codec: &AladdinCodec,
        first: &[u8],
        second: &[u8],
        upserted: usize,
        why: &str,
    ) -> AladdinPollState {
        let mode = codec.mode();
        let (state, _) = codec.decode_poll(&NO_STATE, 200, first).expect("decodes");
        let before: Vec<String> = state.seen_doors().map(str::to_string).collect();
        assert_eq!(before.len(), 2, "{mode:?} {why}: baseline sees two doors");

        let (state, deltas) = codec
            .decode_poll(&state, 200, second)
            .unwrap_or_else(|err| panic!("{mode:?} {why}: {err:?}"));
        assert!(
            !deltas
                .iter()
                .any(|delta| matches!(delta, ThingDelta::Remove { .. })),
            "{mode:?} {why}: a skipped record removes nothing: {deltas:?}"
        );
        assert_eq!(upserts(&deltas).len(), upserted, "{mode:?} {why}");
        assert_eq!(
            state.seen_doors().map(str::to_string).collect::<Vec<_>>(),
            before,
            "{mode:?} {why}: every door is still remembered"
        );
        state
    }

    #[test]
    fn a_partner_door_without_an_index_never_removes_a_door() {
        let codec = AladdinCodec::genie_oauth2();
        let both: &[u8] = br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"},{"index":2,"status":"open"}]}]}"#;
        for (second, why) in [
            (
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"},{"status":"open"}]}]}"#.as_slice(),
                "missing index",
            ),
            (
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"},{"idx":2,"status":"open"}]}]}"#.as_slice(),
                "renamed index",
            ),
            (
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"},{"index":4000,"status":"open"}]}]}"#.as_slice(),
                "out-of-range index",
            ),
        ] {
            assert_skipped_record_removes_nothing(&codec, both, second, 1, why);
        }

        // Once the list is whole again, a door that really left is still removed.
        let state = assert_skipped_record_removes_nothing(
            &codec,
            both,
            br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"},{"status":"open"}]}]}"#,
            1,
            "missing index",
        );
        let (_, deltas) = codec
            .decode_poll(
                &state,
                200,
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"}]}]}"#,
            )
            .expect("decodes");
        assert_eq!(
            deltas.last(),
            Some(&ThingDelta::Remove {
                key: key("doors/dev-1-2")
            })
        );
    }

    #[test]
    fn a_device_without_its_doors_field_never_removes_a_door() {
        let partner = AladdinCodec::genie_oauth2();
        let partner_both: &[u8] = br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"}]},{"id":"dev-2","doors":[{"index":1,"status":"open"}]}]}"#;
        assert_skipped_record_removes_nothing(
            &partner,
            partner_both,
            br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"}]},{"id":"dev-2","status":"open"}]}"#,
            1,
            "partner device without doors",
        );

        let mobile = AladdinCodec::genie_mobile();
        let mobile_both: &[u8] = br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4}]},{"device_id":"dev-2","doors":[{"door_number":1,"door_status":1}]}]}"#;
        assert_skipped_record_removes_nothing(
            &mobile,
            mobile_both,
            br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4}]},{"device_id":"dev-2"}]}"#,
            1,
            "mobile device without doors",
        );

        // An explicit empty door list is the device saying it has no doors, so the list is
        // still whole and the door it lost is removed.
        for (codec, both, emptied) in [
            (
                partner,
                partner_both,
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"}]},{"id":"dev-2","doors":[]}]}"#.as_slice(),
            ),
            (
                mobile,
                mobile_both,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4}]},{"device_id":"dev-2","doors":[]}]}"#.as_slice(),
            ),
        ] {
            let (state, _) = codec.decode_poll(&NO_STATE, 200, both).expect("decodes");
            let (_, deltas) = codec.decode_poll(&state, 200, emptied).expect("decodes");
            assert_eq!(
                deltas.last(),
                Some(&ThingDelta::Remove {
                    key: key("doors/dev-2-1")
                }),
                "{:?}",
                codec.mode()
            );
        }
    }

    #[test]
    fn an_invalid_id_next_to_a_valid_door_never_removes_a_door() {
        let cases: [(AladdinCodec, &[u8], &[u8], &str); 5] = [
            (
                AladdinCodec::new(),
                br#"{"doors":[{"id":"bay-1","state":"closed"},{"id":"bay-2","state":"open"}]}"#,
                br#"{"doors":[{"id":"bay-1","state":"closed"},{"id":"bad.id","state":"open"}]}"#,
                "legacy door id",
            ),
            (
                AladdinCodec::genie_oauth2(),
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"}]},{"id":"dev-2","doors":[{"index":1,"status":"open"}]}]}"#,
                br#"{"devices":[{"id":"dev-1","doors":[{"index":1,"status":"closed"}]},{"id":"../escape","doors":[{"index":1,"status":"open"}]}]}"#,
                "partner device id",
            ),
            (
                AladdinCodec::genie_oauth2(),
                br#"{"doors":[{"device_id":"dev-1","door_number":1,"status":"closed"},{"device_id":"dev-2","door_number":1,"status":"open"}]}"#,
                br#"{"doors":[{"device_id":"dev-1","door_number":1,"status":"closed"},{"device_id":"bad.id","door_number":1,"status":"open"}]}"#,
                "flat partner device id",
            ),
            (
                AladdinCodec::genie_mobile(),
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4}]},{"device_id":"dev-2","doors":[{"door_number":1,"door_status":1}]}]}"#,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4}]},{"device_id":"bad.id","doors":[{"door_number":1,"door_status":1}]}]}"#,
                "mobile device id",
            ),
            (
                AladdinCodec::genie_mobile(),
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4},{"door_number":2,"door_status":1}]}]}"#,
                br#"{"devices":[{"device_id":"dev-1","doors":[{"door_number":1,"door_status":4},{"door_number":0,"door_status":1}]}]}"#,
                "mobile door number",
            ),
        ];
        for (codec, both, second, why) in cases {
            assert_skipped_record_removes_nothing(&codec, both, second, 1, why);
        }
    }
}
