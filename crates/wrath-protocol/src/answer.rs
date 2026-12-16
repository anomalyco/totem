//! What a device's answer to a request means for the person who asked.
//!
//! An integration answers every request it handles. When it could not do what was asked it
//! still answers, with a payload that says `"ok": false` and a short code (`adapter.error@1`).
//! Every client reads that answer the same way: as a refusal, never as done.

use serde::Deserialize;
use serde_json::Value;

use crate::DeviceKind;

/// Why a device did not do what was asked: the one definition every reader of answers uses.
pub use wrath_core::answer::Refusal;

/// A scene can report individual settings even when none succeeded. Lookup and
/// authorization errors use the same response schema but both counts are zero.
#[must_use]
pub fn has_scene_results(answer: &crate::Event) -> bool {
    #[derive(Deserialize)]
    struct Counts {
        #[serde(default, deserialize_with = "crate::optional_field")]
        requested: Option<u64>,
        #[serde(default, deserialize_with = "crate::optional_field")]
        unresolved: Option<u64>,
    }
    answer.schema.as_str() == "scene.activate.response@1"
        && Counts::deserialize(&answer.payload).is_ok_and(|counts| {
            counts.requested.unwrap_or_default() > 0 || counts.unresolved.unwrap_or_default() > 0
        })
}

/// Per-member responses are meaningful even when the group itself refused.
#[derive(Debug, Deserialize)]
pub struct GroupAnswer<'a> {
    pub member_count: u64,
    #[serde(borrow)]
    pub results: Vec<MemberAnswer<'a>>,
}

#[derive(Debug, Deserialize)]
pub struct MemberAnswer<'a> {
    #[serde(default, borrow, deserialize_with = "crate::optional_field")]
    pub path: Option<&'a str>,
    #[serde(default, deserialize_with = "crate::optional_field")]
    pub ok: Option<bool>,
    #[serde(default, deserialize_with = "crate::optional_field")]
    pub answered: Option<bool>,
    #[serde(default, borrow, deserialize_with = "crate::optional_field")]
    pub error: Option<&'a str>,
}

/// A response decoded once at the boundary. Successful state reports may omit
/// `ok`; only an explicit refusal overrides the reported state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAnswer<'a> {
    Accepted { payload: &'a Value },
    Refused(RefusalDetail<'a>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusalDetail<'a> {
    pub class: Refusal,
    pub code: RefusalCode<'a>,
    /// Untrusted integration text. Only display it for errors with a public message.
    pub message: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode<'a> {
    NotKept,
    OutOfRange,
    SentUnconfirmed,
    PossiblyUnconfirmed,
    Obstruction,
    DeviceFault,
    OpenTimeout,
    ClosedTimeout,
    NotConfigured,
    StateUnknown,
    NotAllowed,
    Busy,
    CannotToggle,
    UnknownDevice,
    TooManyChanges,
    LoopStopped,
    InvalidTransition,
    UnknownOption,
    MissingValue,
    InvalidRequest,
    DeviceReplaced,
    Other(Option<&'a str>),
}

impl<'a> DeviceAnswer<'a> {
    #[must_use]
    pub fn parse(payload: &'a Value) -> Self {
        let Some(class) = Refusal::of(payload) else {
            return Self::Accepted { payload };
        };
        #[derive(Default, Deserialize)]
        struct Details<'a> {
            #[serde(default, borrow, deserialize_with = "crate::optional_field")]
            code: Option<&'a str>,
            #[serde(default, borrow, deserialize_with = "crate::optional_field")]
            fault: Option<&'a str>,
            #[serde(default, borrow, deserialize_with = "crate::optional_field")]
            message: Option<&'a str>,
        }
        let details = Details::deserialize(payload).unwrap_or_default();
        let code = match details.code {
            Some("not_kept") => RefusalCode::NotKept,
            Some("out_of_range") => RefusalCode::OutOfRange,
            Some("confirmation_timeout" | "door_reversed") => RefusalCode::SentUnconfirmed,
            Some("device_timeout" | "timeout" | "not_confirmed" | "device_unreachable") => {
                RefusalCode::PossiblyUnconfirmed
            }
            Some("obstruction" | "obstructed") => RefusalCode::Obstruction,
            Some("device_fault") => match details.fault {
                Some("open_timeout") => RefusalCode::OpenTimeout,
                Some("closed_timeout") => RefusalCode::ClosedTimeout,
                _ => RefusalCode::DeviceFault,
            },
            Some("open_timeout") => RefusalCode::OpenTimeout,
            Some("closed_timeout") => RefusalCode::ClosedTimeout,
            Some("device_not_configured") => RefusalCode::NotConfigured,
            Some("state_unknown") => RefusalCode::StateUnknown,
            Some("not_allowed") => RefusalCode::NotAllowed,
            Some("busy") => RefusalCode::Busy,
            Some("cannot_toggle") => RefusalCode::CannotToggle,
            Some("unknown_device") => RefusalCode::UnknownDevice,
            Some("too_many_changes") => RefusalCode::TooManyChanges,
            Some("loop_stopped") => RefusalCode::LoopStopped,
            Some("invalid_transition") => RefusalCode::InvalidTransition,
            Some("unknown_option") => RefusalCode::UnknownOption,
            Some("missing_value") => RefusalCode::MissingValue,
            Some("invalid_request") => RefusalCode::InvalidRequest,
            Some("device_replaced") => RefusalCode::DeviceReplaced,
            other => RefusalCode::Other(other),
        };
        Self::Refused(RefusalDetail { class, code, message: details.message })
    }
}

/// A device whose change takes time to finish, so a change that was not confirmed in time
/// may still be happening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowChange {
    /// A garage door, cover or blind: it moves.
    Moves,
    /// A lock, valve or alarm: it changes.
    Changes,
}

impl SlowChange {
    /// The slow change a device of this kind makes, or `None` for one that answers at once.
    #[must_use]
    pub const fn of(kind: DeviceKind) -> Option<Self> {
        match kind {
            DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => Some(Self::Moves),
            DeviceKind::Lock | DeviceKind::Valve | DeviceKind::Alarm => Some(Self::Changes),
            _ => None,
        }
    }

    /// The slow change a request schema makes when only the schema is known, or `None` for one
    /// that answers at once.
    #[must_use]
    pub fn of_schema(schema: &str) -> Option<Self> {
        Self::of(kind_of_schema(schema))
    }

    /// "Garage Door may still be moving. Check it before trying again."
    #[must_use]
    pub fn may_still_be_going(self, name: &str) -> String {
        match self {
            Self::Moves => format!("{name} may still be moving. Check it before trying again."),
            Self::Changes => format!("{name} may still be changing. Check it before trying again."),
        }
    }
}

/// Best-effort [`DeviceKind`] inferred from a request schema name when only the schema is known.
#[must_use]
pub fn kind_of_schema(schema: &str) -> DeviceKind {
    let family = schema.split_once('@').map_or(schema, |(family, _)| family);
    let root = family.split('.').next().unwrap_or_default();
    match root {
        "garage" | "garage_door" => DeviceKind::GarageDoor,
        "blind" => DeviceKind::Blind,
        "cover" | "door" | "window" | "gate" => DeviceKind::Cover,
        "lock" => DeviceKind::Lock,
        "valve" | "irrigation" => DeviceKind::Valve,
        "alarm" | "security" | "security_system" => DeviceKind::Alarm,
        _ => DeviceKind::Other,
    }
}

/// The [`DeviceKind`] to use for safety wording on a request carrying `schema`.
///
/// If `kind` is not already a slow-changing kind (for example a multi-trait camera-doorbell
/// that also accepts `lock@1`, or an unlisted device with `DeviceKind::Other`), falls back to
/// [`kind_of_schema`].
#[must_use]
pub fn effective_kind(kind: DeviceKind, schema: &str) -> DeviceKind {
    if SlowChange::of(kind).is_some() {
        kind
    } else {
        match kind_of_schema(schema) {
            DeviceKind::Other => kind,
            schema_kind => schema_kind,
        }
    }
}

/// A door's, cover's or lock's own answer, in words, when it says more than a [`Refusal`]:
/// the code a client reports and one plain sentence for the device called `name`.
///
/// A change that was sent and not confirmed is never "nothing changed": the device may still
/// be moving. A door's own codes (obstruction, fault, stopped part way, not set up) get their
/// own sentences, the same ones the app shows. `None` means the ordinary [`RefusalWords`]
/// apply.
#[must_use]
pub fn device_answer_words(payload: &Value, name: &str, kind: DeviceKind) -> Option<(&'static str, String)> {
    let DeviceAnswer::Refused(detail) = DeviceAnswer::parse(payload) else {
        return None;
    };
    let (code, message) = match detail.code {
        RefusalCode::SentUnconfirmed | RefusalCode::PossiblyUnconfirmed => {
            let slow = SlowChange::of(kind)
                .or_else(|| (detail.code == RefusalCode::SentUnconfirmed).then_some(SlowChange::Moves))?;
            return Some(("not_confirmed", slow.may_still_be_going(name)));
        }
        RefusalCode::Obstruction => (
            "obstruction",
            format!("{name} stopped because something is in the way. Check it before trying again."),
        ),
        RefusalCode::DeviceFault => ("device_fault", format!("{name} reported a fault. Check it before trying again.")),
        RefusalCode::OpenTimeout => (
            "open_timeout",
            format!("{name} didn't finish opening. Check it before trying again."),
        ),
        RefusalCode::ClosedTimeout => (
            "closed_timeout",
            format!("{name} didn't finish closing. Check it before trying again."),
        ),
        RefusalCode::NotConfigured => (
            "device_not_configured",
            format!(
                "{name} isn't fully set up in its maker's app. Finish setting it up there, then check \
                 it before trying again."
            ),
        ),
        RefusalCode::NotKept | RefusalCode::OutOfRange | RefusalCode::Other(_)
        | RefusalCode::StateUnknown
        | RefusalCode::NotAllowed
        | RefusalCode::Busy
        | RefusalCode::CannotToggle
        | RefusalCode::UnknownDevice
        | RefusalCode::TooManyChanges
        | RefusalCode::LoopStopped
        | RefusalCode::InvalidTransition
        | RefusalCode::UnknownOption
        | RefusalCode::MissingValue
        | RefusalCode::InvalidRequest
        | RefusalCode::DeviceReplaced => return None,
    };
    Some((code, message))
}

/// How a client says a [`Refusal`].
pub trait RefusalWords {
    /// The code a client reports it under.
    fn code(self) -> &'static str;
    /// One plain sentence about it, for the device called `name`.
    fn message(self, name: &str) -> String;
}

impl RefusalWords for Refusal {
    fn code(self) -> &'static str {
        match self {
            Self::Unreachable => "device_unreachable",
            Self::NotAccepted => "not_accepted",
            Self::Failed => "device_failed",
        }
    }

    fn message(self, name: &str) -> String {
        match self {
            Self::Unreachable => format!(
                "{name} didn't answer, so nothing changed. Check that it is powered and on the \
                 network, then try again."
            ),
            Self::NotAccepted => format!(
                "{name} didn't accept that, so nothing changed. Run `wrath devices` to see what \
                 it can do."
            ),
            Self::Failed => format!(
                "{name} could not do that, so nothing changed. Run `wrath status` to see whether \
                 its integration has a problem."
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::DeviceKind;
    use serde_json::json;

    #[test]
    fn reports_and_unknown_refusals_keep_their_wire_meaning() {
        for payload in [json!({"on": true}), json!({"ok": true, "code": "not_kept"}), json!(null)] {
            assert_eq!(DeviceAnswer::parse(&payload), DeviceAnswer::Accepted { payload: &payload });
        }
        for (code, expected, class) in [
            ("out_of_range", RefusalCode::OutOfRange, Refusal::NotAccepted),
            ("not_kept", RefusalCode::NotKept, Refusal::Failed),
            ("not_allowed", RefusalCode::NotAllowed, Refusal::Failed),
            ("invalid_request", RefusalCode::InvalidRequest, Refusal::NotAccepted),
            ("device_replaced", RefusalCode::DeviceReplaced, Refusal::Failed),
            ("offline", RefusalCode::Other(Some("offline")), Refusal::Unreachable),
            ("new", RefusalCode::Other(Some("new")), Refusal::Failed),
        ] {
            let payload = json!({"ok": false, "code": code, "message": "detail"});
            assert_eq!(DeviceAnswer::parse(&payload), DeviceAnswer::Refused(RefusalDetail {
                class, code: expected, message: Some("detail"),
            }));
        }
        assert!(matches!(DeviceAnswer::parse(&json!({"ok": false, "code":"busy", "message": 1})),
            DeviceAnswer::Refused(RefusalDetail { code: RefusalCode::Busy, message: None, .. })));
        assert!(matches!(DeviceAnswer::parse(&json!({"ok": false, "code": 1})),
            DeviceAnswer::Refused(RefusalDetail { class: Refusal::Failed, code: RefusalCode::Other(None), .. })));
    }

    fn words(payload: serde_json::Value, kind: DeviceKind) -> Option<(&'static str, String)> {
        device_answer_words(&payload, "Garage Door", kind)
    }

    #[test]
    fn a_door_that_timed_out_after_it_was_sent_may_still_be_moving() {
        for code in ["confirmation_timeout", "device_timeout", "timeout", "door_reversed"] {
            for kind in [DeviceKind::GarageDoor, DeviceKind::Cover, DeviceKind::Blind] {
                let (status, message) =
                    words(json!({"ok": false, "code": code}), kind).expect("a door's own words");
                assert_eq!(status, "not_confirmed", "{code}");
                assert_eq!(message, "Garage Door may still be moving. Check it before trying again.");
                assert!(!message.contains("nothing changed"), "{message}");
            }
        }
    }

    #[test]
    fn a_lock_that_timed_out_after_it_was_sent_may_still_be_changing() {
        for code in ["confirmation_timeout", "device_timeout", "timeout", "not_confirmed", "device_unreachable"] {
            let (status, message) = device_answer_words(&json!({"ok": false, "code": code}), "Front Door", DeviceKind::Lock)
                .expect("a lock's own words");
            assert_eq!(status, "not_confirmed", "{code}");
            assert_eq!(message, "Front Door may still be changing. Check it before trying again.");
            assert!(!message.contains("nothing changed"), "{message}");
        }
    }

    #[test]
    fn plugin_unconfirmed_and_unreachable_on_all_protected_kinds_never_say_nothing_changed() {
        for code in ["not_confirmed", "device_unreachable"] {
            for (kind, name, expected) in [
                (DeviceKind::GarageDoor, "Garage Door", "Garage Door may still be moving. Check it before trying again."),
                (DeviceKind::Cover, "Hall Blind", "Hall Blind may still be moving. Check it before trying again."),
                (DeviceKind::Lock, "Front Door", "Front Door may still be changing. Check it before trying again."),
                (DeviceKind::Valve, "Garden Valve", "Garden Valve may still be changing. Check it before trying again."),
                (DeviceKind::Alarm, "Alarm", "Alarm may still be changing. Check it before trying again."),
            ] {
                let (status, message) = device_answer_words(&json!({"ok": false, "code": code}), name, kind)
                    .unwrap_or_else(|| panic!("{kind:?} with {code} must not fall back to nothing changed"));
                assert_eq!(status, "not_confirmed", "{kind:?} {code}");
                assert_eq!(message, expected, "{kind:?} {code}");
                assert!(!message.contains("nothing changed"), "{message}");
            }
            // Non-protected devices keep ordinary unreachable/failed wording.
            assert_eq!(device_answer_words(&json!({"ok": false, "code": code}), "Lamp", DeviceKind::Light), None);
        }
    }

    #[test]
    fn a_light_that_timed_out_keeps_the_ordinary_words() {
        assert_eq!(words(json!({"ok": false, "code": "device_timeout"}), DeviceKind::Light), None);
        assert_eq!(words(json!({"on": true}), DeviceKind::GarageDoor), None);
        assert_eq!(words(json!({"ok": true, "code": "timeout"}), DeviceKind::GarageDoor), None);
    }

    #[test]
    fn a_confirmation_that_never_came_is_never_nothing_changed_whatever_the_kind() {
        // An adapter only answers these after it sent the change.
        for code in ["confirmation_timeout", "door_reversed"] {
            let (_, message) = words(json!({"ok": false, "code": code}), DeviceKind::Other).unwrap();
            assert_eq!(message, "Garage Door may still be moving. Check it before trying again.");
        }
    }

    #[test]
    fn a_doors_own_codes_get_their_own_sentences() {
        let cases = [
            ("obstruction", "Garage Door stopped because something is in the way. Check it before trying again."),
            ("device_fault", "Garage Door reported a fault. Check it before trying again."),
            ("open_timeout", "Garage Door didn't finish opening. Check it before trying again."),
            ("closed_timeout", "Garage Door didn't finish closing. Check it before trying again."),
            (
                "device_not_configured",
                "Garage Door isn't fully set up in its maker's app. Finish setting it up there, then \
                 check it before trying again.",
            ),
        ];
        for (code, sentence) in cases {
            let (status, message) = words(json!({"ok": false, "code": code}), DeviceKind::GarageDoor).unwrap();
            assert_eq!(status, code);
            assert_eq!(message, sentence);
            assert!(!message.contains("nothing changed"), "{message}");
            assert!(!message.contains('\u{2014}') && !message.contains('\u{00b7}'), "{message}");
        }
    }

    #[test]
    fn a_fault_that_names_a_stopped_door_says_which_way_it_stopped() {
        let (status, message) = words(
            json!({"ok": false, "code": "device_fault", "fault": "closed_timeout"}),
            DeviceKind::GarageDoor,
        )
        .unwrap();
        assert_eq!(status, "closed_timeout");
        assert_eq!(message, "Garage Door didn't finish closing. Check it before trying again.");
    }

    #[test]
    fn a_refusal_never_repeats_the_integrations_own_words() {
        for refusal in [Refusal::Unreachable, Refusal::NotAccepted, Refusal::Failed] {
            let message = refusal.message("Strip");
            assert!(message.starts_with("Strip "), "{message}");
            assert!(message.contains("nothing changed"), "{message}");
        }
    }

    #[test]
    fn kind_of_schema_covers_all_protected_command_schemas_and_skips_unrelated_ones() {
        for (schema, expected) in [
            ("garage_door@1", DeviceKind::GarageDoor),
            ("garage_door.request@1", DeviceKind::GarageDoor),
            ("cover@1", DeviceKind::Cover),
            ("cover.request@1", DeviceKind::Cover),
            ("cover.command.request@1", DeviceKind::Cover),
            ("blind@1", DeviceKind::Blind),
            ("door@1", DeviceKind::Cover),
            ("window@1", DeviceKind::Cover),
            ("gate@1", DeviceKind::Cover),
            ("lock@1", DeviceKind::Lock),
            ("lock.request@1", DeviceKind::Lock),
            ("lock.command.request@1", DeviceKind::Lock),
            ("valve@1", DeviceKind::Valve),
            ("valve.request@1", DeviceKind::Valve),
            ("irrigation.control@1", DeviceKind::Valve),
            ("alarm.control@1", DeviceKind::Alarm),
            ("security_system@1", DeviceKind::Alarm),
            ("security_system.request@1", DeviceKind::Alarm),
            ("switch@1", DeviceKind::Other),
            ("doorbell.ring@1", DeviceKind::Other),
            ("locksmith@1", DeviceKind::Other),
            ("windows_update@1", DeviceKind::Other),
        ] {
            assert_eq!(kind_of_schema(schema), expected, "{schema}");
        }
    }

    #[test]
    fn effective_kind_falls_back_to_protected_schema_on_multi_trait_devices() {
        assert_eq!(effective_kind(DeviceKind::Camera, "lock@1"), DeviceKind::Lock);
        assert_eq!(effective_kind(DeviceKind::Camera, "cover.command.request@1"), DeviceKind::Cover);
        assert_eq!(effective_kind(DeviceKind::Camera, "switch@1"), DeviceKind::Camera);
        assert_eq!(effective_kind(DeviceKind::Other, "irrigation.control@1"), DeviceKind::Valve);
        assert_eq!(effective_kind(DeviceKind::GarageDoor, "cover@1"), DeviceKind::GarageDoor);
        assert_eq!(effective_kind(DeviceKind::Light, "switch@1"), DeviceKind::Light);
    }
}
