//! What the Response to a Request says about whether its Thing did what was asked.
//!
//! An Adapter answers every Request it handles. When it could not do what was asked it still
//! answers, with a payload that says `"ok": false` and a short code (`adapter.error@1`).
//! Everything that reads Responses (flows, scenes, clients) reads them through this one
//! definition, so none counts a Thing that did not do it as done.

use serde_json::Value;

/// Why a Thing did not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The Thing could not be reached: it is off, unplugged or off the network.
    Unreachable,
    /// The Thing was reached but does not take that Request, or not with those values.
    NotAccepted,
    /// The Thing or its Adapter tried and failed.
    Failed,
}

/// Codes an Adapter answers with when it could not reach its Thing.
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

/// Codes an Adapter answers with when the Request itself was not one it takes.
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
    /// The refusal a Response's payload carries, or `None` when the Thing did it.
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
        assert_eq!(Refusal::of(&json!({"ok": false, "code": "unsupported_command"})), Some(Refusal::NotAccepted));
        assert_eq!(Refusal::of(&json!({"ok": false})), Some(Refusal::Failed));
    }

    #[test]
    fn a_light_that_did_not_answer_in_time_did_not_answer() {
        assert_eq!(
            Refusal::of(&json!({"ok": false, "code": "device_timeout", "message": "x"})),
            Some(Refusal::Unreachable)
        );
    }
}
