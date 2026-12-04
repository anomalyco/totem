//! Versioned Totem Schemas and typed payloads for the alarm panel adapter.
//!
//! `security_system@1` is **`SafetyClass::Critical`** because arming or disarming a panel is a
//! physical security action; its `state` and `target_state` strings are exactly the normalized
//! values the HomeKit Bridge's Security System (`7E`) projection reads (`armed_home`,
//! `armed_away`, `armed_night`, `disarmed`, `triggered`). `armed_vacation`, `arming`, `pending`
//! and `panic` are carried in the extra `mode` field so the internal state is never lost while
//! HomeKit still sees a valid HAP value.
//!
//! Every watched sensor schema is `SafetyClass::Standard` and read-only. `alarm.event@1` is a
//! non-retained Fact so a Flow can trigger on one transition without replaying a stale alarm to
//! a future subscriber.
//!
//! This module is pure: no clock, no I/O, no locks and no async.

use serde::{Deserialize, Serialize};
#[cfg(feature = "host")]
use serde_json::json;
#[cfg(feature = "host")]
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Maximum accepted `body` length in the notify request, matching the Notify adapter.
pub const MAX_NOTIFY_BODY_BYTES: usize = 8192;
/// Maximum accepted `title` length in the notify request, matching the Notify adapter.
pub const MAX_NOTIFY_TITLE_BYTES: usize = 256;
/// Maximum accepted `channel` name length, matching the Notify adapter.
pub const MAX_NOTIFY_CHANNEL_BYTES: usize = 64;
/// Maximum accepted `click_url` length, matching the Notify adapter.
pub const MAX_NOTIFY_CLICK_URL_BYTES: usize = 2048;
/// Maximum accepted `dedup_key` length, matching the Notify adapter.
pub const MAX_NOTIFY_DEDUP_KEY_BYTES: usize = 128;
/// Maximum number of notify tags, matching the Notify adapter.
pub const MAX_NOTIFY_TAGS: usize = 16;
/// Maximum accepted length of one notify tag, matching the Notify adapter.
pub const MAX_NOTIFY_TAG_BYTES: usize = 64;

/// Canonical schema name for `security_system@1`.
#[cfg(feature = "host")]
pub fn security_system() -> SchemaName {
    SchemaName::parse("security_system@1").expect("static schema valid")
}

/// Canonical schema name for `security_system.request@1`.
#[cfg(feature = "host")]
pub fn security_system_request() -> SchemaName {
    SchemaName::parse("security_system.request@1").expect("static schema valid")
}

/// Canonical schema name for `alarm.control@1`.
#[cfg(feature = "host")]
pub fn alarm_control() -> SchemaName {
    SchemaName::parse("alarm.control@1").expect("static schema valid")
}

/// Canonical schema name for `alarm.event@1`.
#[cfg(feature = "host")]
pub fn alarm_event() -> SchemaName {
    SchemaName::parse("alarm.event@1").expect("static schema valid")
}

/// Canonical schema name for `contact@1`.
#[cfg(feature = "host")]
pub fn contact() -> SchemaName {
    SchemaName::parse("contact@1").expect("static schema valid")
}

/// Canonical schema name for `motion@1`.
#[cfg(feature = "host")]
pub fn motion() -> SchemaName {
    SchemaName::parse("motion@1").expect("static schema valid")
}

/// Canonical schema name for `occupancy@1`.
#[cfg(feature = "host")]
pub fn occupancy() -> SchemaName {
    SchemaName::parse("occupancy@1").expect("static schema valid")
}

/// Canonical schema name for `smoke@1`.
#[cfg(feature = "host")]
pub fn smoke() -> SchemaName {
    SchemaName::parse("smoke@1").expect("static schema valid")
}

/// Canonical schema name for `leak@1`.
#[cfg(feature = "host")]
pub fn leak() -> SchemaName {
    SchemaName::parse("leak@1").expect("static schema valid")
}

/// Canonical schema name for `co@1`.
#[cfg(feature = "host")]
pub fn co() -> SchemaName {
    SchemaName::parse("co@1").expect("static schema valid")
}

/// Canonical schema name for `notify.send.request@1`.
#[cfg(feature = "host")]
pub fn notify_send_request() -> SchemaName {
    SchemaName::parse("notify.send.request@1").expect("static schema valid")
}

/// Canonical schema name for `switch@1` (re-exported by name for siren targets).
#[cfg(feature = "host")]
pub fn switch() -> SchemaName {
    SchemaName::parse("switch@1").expect("static schema valid")
}

/// Descriptor for `security_system@1` (retained, **`SafetyClass::Critical`**).
#[cfg(feature = "host")]
pub fn security_system_schema() -> Schema {
    Schema::new(
        security_system(),
        json!({
            "type": "object",
            "required": ["state", "mode"],
            "properties": {
                "state": {
                    "type": "string",
                    "enum": ["disarmed", "armed_home", "armed_away", "armed_night", "triggered"]
                },
                "target_state": {
                    "type": "string",
                    "enum": ["disarmed", "armed_home", "armed_away", "armed_night"]
                },
                "mode": {
                    "type": "string",
                    "enum": [
                        "disarmed", "armed_home", "armed_away", "armed_night",
                        "armed_vacation", "arming", "pending", "triggered", "panic"
                    ]
                },
                "alarm_type": {
                    "type": "string",
                    "enum": ["intrusion", "panic", "smoke", "leak", "co", "arming_failed"]
                },
                "open_sensors": { "type": "array", "items": { "type": "string" } },
                "bypassed_sensors": { "type": "array", "items": { "type": "string" } },
                "exit_deadline_secs": { "type": ["integer", "null"] },
                "entry_deadline_secs": { "type": ["integer", "null"] },
                "changed_by": { "type": ["integer", "null"], "minimum": 1, "maximum": 255 },
                "last_changed_at_secs": { "type": ["integer", "null"] },
                "sequence": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description(
        "Normalized security-system arm state and control, HomeKit Security System 7E compatible (SafetyClass::Critical)",
    )
}

/// Descriptor for `security_system.request@1` (non-retained, **`SafetyClass::Critical`**).
#[cfg(feature = "host")]
pub fn security_system_request_schema() -> Schema {
    Schema::new(
        security_system_request(),
        json!({
            "type": "object",
            "anyOf": [
                { "required": ["target_state"] },
                { "required": ["state"] }
            ],
            "properties": {
                "target_state": {
                    "type": ["string", "integer"],
                    "enum": [
                        "disarmed", "armed_home", "armed_away", "armed_night",
                        "armed_vacation", 0, 1, 2, 3
                    ]
                },
                "state": { "type": "string" },
                "pin": { "type": "string", "minLength": 4, "maxLength": 32 },
                "user_slot": { "type": "integer", "minimum": 1, "maximum": 32 },
                "force_arm": { "type": "boolean" },
                "bypass_open_sensors": { "type": "boolean" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Critical)
    .with_description("HomeKit Security System 7E write to arm or disarm a security_system@1 Thing (SafetyClass::Critical)")
}

/// Descriptor for `alarm.control@1` (non-retained, **`SafetyClass::Critical`**).
#[cfg(feature = "host")]
pub fn alarm_control_schema() -> Schema {
    Schema::new(
        alarm_control(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["arm", "disarm", "panic", "bypass", "unbypass"]
                },
                "mode": {
                    "type": "string",
                    "enum": ["armed_home", "armed_away", "armed_night", "armed_vacation"]
                },
                "target_state": { "type": "string" },
                "pin": { "type": "string", "minLength": 4, "maxLength": 32 },
                "user_slot": { "type": "integer", "minimum": 1, "maximum": 32 },
                "force_arm": { "type": "boolean" },
                "bypass_open_sensors": { "type": "boolean" },
                "sensor": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Critical)
    .with_description(
        "Validated arm/disarm/panic/bypass control for an alarm panel (SafetyClass::Critical)",
    )
}

/// Descriptor for `alarm.event@1` (non-retained, `SafetyClass::Standard`).
#[cfg(feature = "host")]
pub fn alarm_event_schema() -> Schema {
    Schema::new(
        alarm_event(),
        json!({
            "type": "object",
            "required": ["kind", "mode", "at_secs", "sequence"],
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["armed", "disarmed", "triggered", "failed_pin", "open_sensor_refused"]
                },
                "mode": {
                    "type": "string",
                    "enum": [
                        "disarmed", "armed_home", "armed_away", "armed_night",
                        "armed_vacation", "arming", "pending", "triggered", "panic"
                    ]
                },
                "arm_mode": {
                    "type": "string",
                    "enum": ["armed_home", "armed_away", "armed_night", "armed_vacation"]
                },
                "alarm_type": {
                    "type": "string",
                    "enum": ["intrusion", "panic", "smoke", "leak", "co", "arming_failed"]
                },
                "at_secs": { "type": "integer" },
                "user_slot": { "type": "integer", "minimum": 1, "maximum": 255 },
                "sensor": { "type": "string" },
                "sensors": { "type": "array", "items": { "type": "string" } },
                "locked_out": { "type": "boolean" },
                "reason": { "type": "string" },
                "sequence": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("One non-retained alarm transition, PIN failure or refused arm event")
}

/// Descriptor for `contact@1` (retained, `SafetyClass::Standard`, read-only).
#[cfg(feature = "host")]
pub fn contact_schema() -> Schema {
    Schema::new(
        contact(),
        json!({
            "type": "object",
            "required": ["contact", "open"],
            "properties": {
                "contact": { "type": "boolean" },
                "open": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized dry-contact state (`contact` closed, `open` ajar)")
}

/// Descriptor for `motion@1` (retained, `SafetyClass::Standard`, read-only).
#[cfg(feature = "host")]
pub fn motion_schema() -> Schema {
    Schema::new(
        motion(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": { "detected": { "type": "boolean" } }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized motion detection reading")
}

/// Descriptor for `occupancy@1` (retained, `SafetyClass::Standard`, read-only).
#[cfg(feature = "host")]
pub fn occupancy_schema() -> Schema {
    Schema::new(
        occupancy(),
        json!({
            "type": "object",
            "required": ["occupied"],
            "properties": { "occupied": { "type": "boolean" } }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized area occupancy or presence detection reading")
}

/// Descriptor for `smoke@1` (retained, `SafetyClass::Standard`, read-only).
#[cfg(feature = "host")]
pub fn smoke_schema() -> Schema {
    Schema::new(
        smoke(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": { "detected": { "type": "boolean" } }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized smoke detection reading")
}

/// Descriptor for `leak@1` (retained, `SafetyClass::Standard`, read-only).
#[cfg(feature = "host")]
pub fn leak_schema() -> Schema {
    Schema::new(
        leak(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": { "detected": { "type": "boolean" } }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized water/gas leak detection reading")
}

/// Descriptor for `co@1` (retained, `SafetyClass::Standard`, read-only).
#[cfg(feature = "host")]
pub fn co_schema() -> Schema {
    Schema::new(
        co(),
        json!({
            "type": "object",
            "properties": {
                "detected": { "type": "boolean" },
                "level": { "type": "number", "minimum": 0.0 },
                "peak_level": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized carbon-monoxide detection and concentration reading")
}

/// Descriptor for `notify.send.request@1`, byte-identical to the Notify adapter's descriptor so
/// registration is idempotent whether or not that adapter has already registered it.
#[cfg(feature = "host")]
pub fn notify_send_request_schema() -> Schema {
    Schema::new(
        notify_send_request(),
        json!({
            "type": "object",
            "required": ["body"],
            "additionalProperties": false,
            "properties": {
                "channel": { "type": ["string", "null"], "maxLength": MAX_NOTIFY_CHANNEL_BYTES },
                "title": { "type": ["string", "null"], "maxLength": MAX_NOTIFY_TITLE_BYTES },
                "body": { "type": "string", "minLength": 1, "maxLength": MAX_NOTIFY_BODY_BYTES },
                "priority": {
                    "type": "string",
                    "enum": ["min", "low", "default", "high", "urgent"]
                },
                "tags": {
                    "type": "array",
                    "maxItems": MAX_NOTIFY_TAGS,
                    "items": { "type": "string", "maxLength": MAX_NOTIFY_TAG_BYTES }
                },
                "click_url": { "type": ["string", "null"], "maxLength": MAX_NOTIFY_CLICK_URL_BYTES },
                "dedup_key": { "type": ["string", "null"], "maxLength": MAX_NOTIFY_DEDUP_KEY_BYTES }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Request to deliver one notification through a configured Adapter channel")
}

/// Returns every schema descriptor this adapter registers.
#[cfg(feature = "host")]
pub fn all_schemas() -> Vec<Schema> {
    vec![
        security_system_schema(),
        security_system_request_schema(),
        alarm_control_schema(),
        alarm_event_schema(),
        contact_schema(),
        motion_schema(),
        occupancy_schema(),
        smoke_schema(),
        leak_schema(),
        co_schema(),
        notify_send_request_schema(),
    ]
}

/// Internal alarm mode, mirrored into `security_system@1` as a HAP-compatible `state` plus a
/// full-fidelity `mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmMode {
    /// No protection; sensors are still watched for 24-hour hazards.
    Disarmed,
    /// Perimeter armed; interior sensors are ignored.
    ArmedHome,
    /// Perimeter and interior armed.
    ArmedAway,
    /// Perimeter armed; interior sensors are ignored.
    ArmedNight,
    /// Perimeter and interior armed for an extended absence.
    ArmedVacation,
    /// Exit delay running.
    Arming,
    /// Entry delay running.
    Pending,
    /// An intrusion or hazard alarm is active.
    Triggered,
    /// A panic alarm is active.
    Panic,
}

impl AlarmMode {
    /// Full internal wire name.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Disarmed => "disarmed",
            Self::ArmedHome => "armed_home",
            Self::ArmedAway => "armed_away",
            Self::ArmedNight => "armed_night",
            Self::ArmedVacation => "armed_vacation",
            Self::Arming => "arming",
            Self::Pending => "pending",
            Self::Triggered => "triggered",
            Self::Panic => "panic",
        }
    }

    /// HomeKit Security System (`7E`) current-state value.
    ///
    /// HAP has no vacation, arming, pending or panic value; vacation is reported as away and
    /// the other transient/internal modes are mapped to the closest safe HAP state.
    pub const fn hap_state(self) -> &'static str {
        match self {
            Self::Disarmed => "disarmed",
            Self::ArmedHome => "armed_home",
            Self::ArmedAway | Self::ArmedVacation => "armed_away",
            Self::ArmedNight => "armed_night",
            Self::Arming | Self::Pending => "armed_away",
            Self::Triggered | Self::Panic => "triggered",
        }
    }
}

/// Target arm mode of an arm request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmMode {
    /// Stay / perimeter only.
    ArmedHome,
    /// Full protection.
    ArmedAway,
    /// Night / perimeter only.
    ArmedNight,
    /// Full protection for an extended absence.
    ArmedVacation,
}

impl ArmMode {
    /// Full internal wire name.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::ArmedHome => "armed_home",
            Self::ArmedAway => "armed_away",
            Self::ArmedNight => "armed_night",
            Self::ArmedVacation => "armed_vacation",
        }
    }

    /// HomeKit Security System (`7E`) target-state value.
    pub const fn hap_state(self) -> &'static str {
        match self {
            Self::ArmedHome => "armed_home",
            Self::ArmedAway | Self::ArmedVacation => "armed_away",
            Self::ArmedNight => "armed_night",
        }
    }

    /// The corresponding internal mode.
    pub const fn mode(self) -> AlarmMode {
        match self {
            Self::ArmedHome => AlarmMode::ArmedHome,
            Self::ArmedAway => AlarmMode::ArmedAway,
            Self::ArmedNight => AlarmMode::ArmedNight,
            Self::ArmedVacation => AlarmMode::ArmedVacation,
        }
    }

    /// Parses a HomeKit or Totem target string.
    ///
    /// Accepts `armed_home`, `armed_away`, `armed_night`, `armed_vacation` and the common HAP
    /// aliases `stay`, `away`, `night` and `vacation`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "armed_home" | "home" | "stay" | "stay_arm" => Some(Self::ArmedHome),
            "armed_away" | "away" | "away_arm" => Some(Self::ArmedAway),
            "armed_night" | "night" | "night_arm" => Some(Self::ArmedNight),
            "armed_vacation" | "vacation" => Some(Self::ArmedVacation),
            _ => None,
        }
    }

    /// Parses a HAP `TargetSecuritySystemState` numeric value (`0` stay, `1` away, `2` night,
    /// `3` disarmed).
    pub const fn from_hap_target(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::ArmedHome),
            1 => Some(Self::ArmedAway),
            2 => Some(Self::ArmedNight),
            _ => None,
        }
    }
}

/// Alarm cause carried by `security_system@1` and `alarm.event@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmType {
    /// A zone sensor tripped while armed.
    Intrusion,
    /// A panic request.
    Panic,
    /// A smoke detector tripped.
    Smoke,
    /// A leak detector tripped.
    Leak,
    /// A carbon-monoxide detector tripped.
    Co,
    /// A contact was still open when the exit delay expired.
    ArmingFailed,
}

impl AlarmType {
    /// Wire name used in payloads.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Intrusion => "intrusion",
            Self::Panic => "panic",
            Self::Smoke => "smoke",
            Self::Leak => "leak",
            Self::Co => "co",
            Self::ArmingFailed => "arming_failed",
        }
    }
}

/// Payload for `security_system@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySystemState {
    /// HAP-compatible current state string.
    pub state: String,
    /// HAP-compatible target state string.
    pub target_state: String,
    /// Full internal mode, including vacation, arming, pending and panic.
    pub mode: AlarmMode,
    /// Active alarm cause, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm_type: Option<AlarmType>,
    /// Configured sensor paths currently reporting open/hazard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_sensors: Vec<String>,
    /// Configured sensor paths explicitly bypassed for this arm session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypassed_sensors: Vec<String>,
    /// Epoch-second deadline of a running exit delay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_deadline_secs: Option<i64>,
    /// Epoch-second deadline of a running entry delay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_deadline_secs: Option<i64>,
    /// User slot that caused the last change, when one was authenticated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_by: Option<u8>,
    /// Epoch second of the last state change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_changed_at_secs: Option<i64>,
    /// Monotonic transition counter.
    pub sequence: u64,
}

impl SecuritySystemState {
    /// Builds a disarmed initial state with no sensors and no history.
    pub fn initial() -> Self {
        Self {
            state: AlarmMode::Disarmed.hap_state().to_owned(),
            target_state: "disarmed".to_owned(),
            mode: AlarmMode::Disarmed,
            alarm_type: None,
            open_sensors: Vec::new(),
            bypassed_sensors: Vec::new(),
            exit_deadline_secs: None,
            entry_deadline_secs: None,
            changed_by: None,
            last_changed_at_secs: None,
            sequence: 0,
        }
    }
}

impl Default for SecuritySystemState {
    fn default() -> Self {
        Self::initial()
    }
}

/// `TypedSchema` implementation for the retained panel state.
#[cfg(feature = "host")]
impl totem_adapter_sdk::TypedSchema for SecuritySystemState {
    fn schema_name() -> SchemaName {
        security_system()
    }

    fn schema_descriptor() -> Schema {
        security_system_schema()
    }
}

/// Kind of one `alarm.event@1` transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmEventKind {
    /// The exit delay completed and the panel is armed.
    Armed,
    /// The panel was disarmed.
    Disarmed,
    /// An intrusion, hazard or panic alarm fired.
    Triggered,
    /// A PIN was missing, wrong, forbidden or locked out.
    FailedPin,
    /// Arming was refused because a contact sensor was open.
    OpenSensorRefused,
}

impl AlarmEventKind {
    /// Wire name used in payloads.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Armed => "armed",
            Self::Disarmed => "disarmed",
            Self::Triggered => "triggered",
            Self::FailedPin => "failed_pin",
            Self::OpenSensorRefused => "open_sensor_refused",
        }
    }
}

/// Payload for `alarm.event@1`.
///
/// No field can carry a PIN. `reason` is always a fixed crate string, never caller text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmEvent {
    /// Transition kind.
    pub kind: AlarmEventKind,
    /// Alarm mode after the transition.
    pub mode: AlarmMode,
    /// Target arm mode for `armed`, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_mode: Option<ArmMode>,
    /// Alarm cause for `triggered`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm_type: Option<AlarmType>,
    /// Epoch second of the transition.
    pub at_secs: i64,
    /// Authenticated user slot, when one was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_slot: Option<u8>,
    /// One sensor path for a failed arm or single-sensor event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor: Option<String>,
    /// Every sensor path involved in a refused arm.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensors: Vec<String>,
    /// True when this failed PIN attempt also locked the slot out.
    #[serde(default)]
    pub locked_out: bool,
    /// Fixed reason code for a PIN or state rejection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Monotonic transition counter.
    pub sequence: u64,
}

#[cfg(feature = "host")]
impl totem_adapter_sdk::TypedSchema for AlarmEvent {
    fn schema_name() -> SchemaName {
        alarm_event()
    }

    fn schema_descriptor() -> Schema {
        alarm_event_schema()
    }
}

/// Notification urgency accepted by `notify.send.request@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyPriority {
    /// Minimum importance.
    Min,
    /// Low importance.
    Low,
    /// Provider default importance.
    #[default]
    Default,
    /// High importance.
    High,
    /// Urgent importance.
    Urgent,
}

impl NotifyPriority {
    /// Wire name used in payloads.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Min => "min",
            Self::Low => "low",
            Self::Default => "default",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }
}

/// Payload for one `notify.send.request@1` sent by the alarm shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyMessage {
    /// Notification title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Short alarm description built from fixed crate text.
    pub body: String,
    /// Urgency.
    pub priority: NotifyPriority,
}

#[cfg(feature = "host")]
impl totem_adapter_sdk::TypedSchema for NotifyMessage {
    fn schema_name() -> SchemaName {
        notify_send_request()
    }

    fn schema_descriptor() -> Schema {
        notify_send_request_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_state_and_control_are_critical() {
        assert_eq!(security_system_schema().safety, SafetyClass::Critical);
        assert_eq!(
            security_system_request_schema().safety,
            SafetyClass::Critical
        );
        assert_eq!(alarm_control_schema().safety, SafetyClass::Critical);
    }

    #[test]
    fn sensor_and_event_schemas_are_standard() {
        for schema in [
            contact_schema(),
            motion_schema(),
            occupancy_schema(),
            smoke_schema(),
            leak_schema(),
            co_schema(),
            alarm_event_schema(),
            notify_send_request_schema(),
        ] {
            assert_eq!(schema.safety, SafetyClass::Standard, "{}", schema.name);
        }
    }

    #[test]
    fn state_and_sensor_schemas_are_retained_but_requests_are_not() {
        assert!(security_system_schema().retained);
        for schema in [
            security_system_request_schema(),
            alarm_control_schema(),
            alarm_event_schema(),
            notify_send_request_schema(),
        ] {
            assert!(!schema.retained, "{}", schema.name);
        }
        for schema in [
            contact_schema(),
            motion_schema(),
            occupancy_schema(),
            smoke_schema(),
            leak_schema(),
            co_schema(),
        ] {
            assert!(schema.retained, "{}", schema.name);
        }
    }

    #[test]
    fn the_security_state_serializes_to_hap_compatible_strings() {
        let state = SecuritySystemState {
            state: AlarmMode::ArmedVacation.hap_state().to_owned(),
            target_state: ArmMode::ArmedVacation.hap_state().to_owned(),
            mode: AlarmMode::ArmedVacation,
            alarm_type: None,
            open_sensors: Vec::new(),
            bypassed_sensors: Vec::new(),
            exit_deadline_secs: None,
            entry_deadline_secs: None,
            changed_by: None,
            last_changed_at_secs: Some(1_700_000_000),
            sequence: 4,
        };
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(value["state"], json!("armed_away"));
        assert_eq!(value["target_state"], json!("armed_away"));
        assert_eq!(value["mode"], json!("armed_vacation"));
        assert!(value.get("alarm_type").is_none());
        let round: SecuritySystemState = serde_json::from_value(value).unwrap();
        assert_eq!(round, state);
    }

    #[test]
    fn an_alarm_event_never_serializes_a_pin() {
        let event = AlarmEvent {
            kind: AlarmEventKind::FailedPin,
            mode: AlarmMode::Disarmed,
            arm_mode: None,
            alarm_type: None,
            at_secs: 1_700_000_000,
            user_slot: Some(2),
            sensor: None,
            sensors: vec!["/security/front_door".to_owned()],
            locked_out: true,
            reason: Some("invalid_pin".to_owned()),
            sequence: 9,
        };
        let text = serde_json::to_string(&event).unwrap();
        assert!(!text.contains("pin_value"));
        assert!(!text.contains("1234"));
        assert!(text.contains("\"kind\":\"failed_pin\""));
        assert!(text.contains("\"locked_out\":true"));
    }

    #[test]
    fn arm_mode_parses_hap_and_totem_strings() {
        assert_eq!(ArmMode::parse("stay"), Some(ArmMode::ArmedHome));
        assert_eq!(ArmMode::parse("AWAY"), Some(ArmMode::ArmedAway));
        assert_eq!(ArmMode::parse("armed_night"), Some(ArmMode::ArmedNight));
        assert_eq!(ArmMode::parse("vacation"), Some(ArmMode::ArmedVacation));
        assert_eq!(ArmMode::parse("triggered"), None);
        assert_eq!(ArmMode::from_hap_target(0), Some(ArmMode::ArmedHome));
        assert_eq!(ArmMode::from_hap_target(3), None);
        assert_eq!(ArmMode::from_hap_target(9), None);
    }

    #[test]
    fn notify_priority_uses_the_notify_adapter_wire_names() {
        assert_eq!(NotifyPriority::Urgent.wire_name(), "urgent");
        assert_eq!(
            serde_json::to_value(NotifyPriority::High).unwrap(),
            json!("high")
        );
    }
}
