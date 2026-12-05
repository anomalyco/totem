//! What a device's answer to a request means for the person who asked.
//!
//! An integration answers every request it handles. When it could not do what was asked it
//! still answers, with a payload that says `"ok": false` and a short code (`adapter.error@1`).
//! Every client reads that answer the same way: as a refusal, never as done.

use serde_json::Value;

/// Why a device did not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The device could not be reached: it is off, unplugged or off the network.
    Unreachable,
    /// The device was reached but does not take that request, or not with those values.
    NotAccepted,
    /// The device or its integration tried and failed.
    Failed,
}

/// Codes an integration answers with when it could not reach its device.
const UNREACHABLE: &[&str] = &[
    "http_transport",
    "http_status",
    "timeout",
    "disconnected",
    "tls_error",
    "io_error",
    "egress_denied",
    "unreachable",
    "offline",
    "device_unreachable",
    "not_connected",
    "device_timeout",
];

/// Codes an integration answers with when the request itself was not one it takes.
const NOT_ACCEPTED: &[&str] = &[
    "unsupported_command",
    "invalid_payload",
    "invalid_command",
    "invalid_request",
    "bad_request",
    "out_of_range",
    "unsupported",
    "not_supported",
];

impl Refusal {
    /// The refusal an answer's payload carries, or `None` when the device did it.
    ///
    /// Only an explicit `"ok": false` is a refusal; a payload without `ok` is a state report.
    pub fn of(payload: &Value) -> Option<Self> {
        if payload.get("ok").and_then(Value::as_bool) != Some(false) {
            return None;
        }
        let code = payload.get("code").and_then(Value::as_str).unwrap_or_default();
        Some(if UNREACHABLE.contains(&code) {
            Self::Unreachable
        } else if NOT_ACCEPTED.contains(&code) {
            Self::NotAccepted
        } else {
            Self::Failed
        })
    }

    /// The code a client reports it under.
    pub fn code(self) -> &'static str {
        match self {
            Self::Unreachable => "device_unreachable",
            Self::NotAccepted => "not_accepted",
            Self::Failed => "device_failed",
        }
    }

    /// One plain sentence about it, for the device called `name`.
    pub fn message(self, name: &str) -> String {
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
    use serde_json::json;

    #[test]
    fn only_an_explicit_no_is_a_refusal() {
        assert_eq!(Refusal::of(&json!({"on": true})), None);
        assert_eq!(Refusal::of(&json!({"ok": true})), None);
        assert_eq!(Refusal::of(&json!(null)), None);
        assert_eq!(
            Refusal::of(&json!({"ok": false, "code": "http_transport", "message": "x"})),
            Some(Refusal::Unreachable)
        );
        assert_eq!(
            Refusal::of(&json!({"ok": false, "code": "unsupported_command"})),
            Some(Refusal::NotAccepted)
        );
        assert_eq!(Refusal::of(&json!({"ok": false})), Some(Refusal::Failed));
    }

    #[test]
    fn a_light_that_did_not_answer_in_time_did_not_answer() {
        assert_eq!(
            Refusal::of(&json!({"ok": false, "code": "device_timeout", "message": "x"})),
            Some(Refusal::Unreachable)
        );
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
