//! What a device's answer to a request means for the person who asked.
//!
//! An integration answers every request it handles. When it could not do what was asked it
//! still answers, with a payload that says `"ok": false` and a short code (`adapter.error@1`).
//! Every client reads that answer the same way: as a refusal, never as done.

use serde_json::Value;

use crate::DeviceKind;

/// Why a device did not do what was asked: the one definition every reader of answers uses.
pub use totem_core::answer::Refusal;

/// Codes an adapter answers with when a change may have been sent and its end was not seen.
const NOT_CONFIRMED: &[&str] = &["confirmation_timeout", "device_timeout", "timeout", "door_reversed"];

/// Of [`NOT_CONFIRMED`], the codes only an adapter that already sent the change answers with.
const SENT_THEN_UNCONFIRMED: &[&str] = &["confirmation_timeout", "door_reversed"];

/// A device whose change takes time to finish, so a change that was not confirmed in time
/// may still be happening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowChange {
    /// A garage door or cover: it moves.
    Moves,
    /// A lock: it changes.
    Changes,
}

impl SlowChange {
    /// The slow change a device of this kind makes, or `None` for one that answers at once.
    #[must_use]
    pub const fn of(kind: DeviceKind) -> Option<Self> {
        match kind {
            DeviceKind::GarageDoor | DeviceKind::Cover => Some(Self::Moves),
            DeviceKind::Lock => Some(Self::Changes),
            _ => None,
        }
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

/// A door's, cover's or lock's own answer, in words, when it says more than a [`Refusal`]:
/// the code a client reports and one plain sentence for the device called `name`.
///
/// A change that was sent and not confirmed is never "nothing changed": the device may still
/// be moving. A door's own codes (obstruction, fault, stopped part way, not set up) get their
/// own sentences, the same ones the app shows. `None` means the ordinary [`RefusalWords`]
/// apply.
#[must_use]
pub fn device_answer_words(payload: &Value, name: &str, kind: DeviceKind) -> Option<(&'static str, String)> {
    if payload.get("ok").and_then(Value::as_bool) != Some(false) {
        return None;
    }
    let code = payload.get("code").and_then(Value::as_str).unwrap_or_default();
    let fault = payload.get("fault").and_then(Value::as_str).unwrap_or_default();
    let code = if code == "device_fault" && matches!(fault, "open_timeout" | "closed_timeout") { fault } else { code };
    if NOT_CONFIRMED.contains(&code) {
        let slow = SlowChange::of(kind)
            .or_else(|| SENT_THEN_UNCONFIRMED.contains(&code).then_some(SlowChange::Moves))?;
        return Some(("not_confirmed", slow.may_still_be_going(name)));
    }
    let (code, message) = match code {
        "obstruction" | "obstructed" => (
            "obstruction",
            format!("{name} stopped because something is in the way. Check it before trying again."),
        ),
        "device_fault" => ("device_fault", format!("{name} reported a fault. Check it before trying again.")),
        "open_timeout" => (
            "open_timeout",
            format!("{name} didn't finish opening. Check it before trying again."),
        ),
        "closed_timeout" => (
            "closed_timeout",
            format!("{name} didn't finish closing. Check it before trying again."),
        ),
        "device_not_configured" => (
            "device_not_configured",
            format!(
                "{name} isn't fully set up in its maker's app. Finish setting it up there, then check \
                 it before trying again."
            ),
        ),
        _ => return None,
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
                "{name} didn't accept that, so nothing changed. Run `totem devices` to see what \
                 it can do."
            ),
            Self::Failed => format!(
                "{name} could not do that, so nothing changed. Run `totem status` to see whether \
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

    fn words(payload: serde_json::Value, kind: DeviceKind) -> Option<(&'static str, String)> {
        device_answer_words(&payload, "Garage Door", kind)
    }

    #[test]
    fn a_door_that_timed_out_after_it_was_sent_may_still_be_moving() {
        for code in ["confirmation_timeout", "device_timeout", "timeout", "door_reversed"] {
            for kind in [DeviceKind::GarageDoor, DeviceKind::Cover] {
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
        for code in ["confirmation_timeout", "device_timeout", "timeout"] {
            let (status, message) = device_answer_words(&json!({"ok": false, "code": code}), "Front Door", DeviceKind::Lock)
                .expect("a lock's own words");
            assert_eq!(status, "not_confirmed");
            assert_eq!(message, "Front Door may still be changing. Check it before trying again.");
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
}
