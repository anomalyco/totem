//! Plain-language errors for everything that can go wrong between the app and the hub.
//!
//! Transports classify a failure into a [`HubError`]; [`describe`] turns it into one sentence
//! saying what happened and one saying what to do next. Nothing here formats a status code,
//! an error code, a URL with an OS error number, or quoted JSON for a person to read.

use serde_json::Value;

/// What went wrong talking to the hub, independent of the transport that noticed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubError {
    /// The address does not parse as an `http://` or `https://` address.
    BadAddress,
    /// No connection could be opened: refused, unknown host, or no route.
    Unreachable,
    /// The hub took too long to answer.
    TimedOut,
    /// The access token is missing or was not accepted (HTTP 401).
    Unauthorized,
    /// The access token was accepted but is not allowed to do this (HTTP 403); `message` is
    /// the hub's own plain sentence when it sent one (a refused change says why).
    Forbidden { message: Option<String> },
    /// The hub does not offer an endpoint this app relies on (HTTP 404).
    NotFound,
    /// The hub refused the request; `message` is its own plain sentence when it sent one.
    Refused {
        server_fault: bool,
        message: Option<String>,
    },
    /// Something answered, but not with what a Wrath hub sends.
    UnexpectedReply,
    /// The live update stream ended.
    StreamEnded,
    /// The hub ended this session (for example the access token was revoked).
    SessionEnded,
}

impl HubError {
    /// `true` when the only fix is a different access token.
    pub fn needs_new_token(&self) -> bool {
        matches!(self, Self::Unauthorized | Self::SessionEnded)
    }

    /// `true` when retrying the same request later can succeed on its own.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Unreachable
                | Self::TimedOut
                | Self::StreamEnded
                | Self::Refused {
                    server_fault: true,
                    ..
                }
        )
    }
}

/// A failure told in the user's terms: what happened, then what to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plain {
    pub what: String,
    pub next: String,
}

impl Plain {
    /// Both halves as one line, for places with room for a single message.
    pub fn sentence(&self) -> String {
        if self.next.is_empty() {
            self.what.clone()
        } else {
            format!("{} {}", self.what, self.next)
        }
    }
}

/// Classifies a non-success HTTP answer from the hub.
///
/// Reads the universal envelope `{"error": {"code", "message"}}` and the older flat
/// `{"code", "message"}` shape; the code itself is never shown, only used to pick a sentence.
pub fn classify_status(status: u16, body: &str) -> HubError {
    let message = envelope_message(body).and_then(|m| plain_server_message(&m));
    match status {
        401 => HubError::Unauthorized,
        403 => HubError::Forbidden { message },
        404 => HubError::NotFound,
        500..=599 => HubError::Refused {
            server_fault: true,
            message,
        },
        _ => HubError::Refused {
            server_fault: false,
            message,
        },
    }
}

/// Classifies a transport failure from its text, for transports that only report a string
/// (the browser's `fetch` rejects with a bare `TypeError`).
pub fn classify_transport_text(text: &str) -> HubError {
    let lower = text.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        HubError::TimedOut
    } else if lower.contains("invalid url")
        || lower.contains("relative url")
        || lower.contains("unsupported scheme")
        || lower.contains("bad url")
    {
        HubError::BadAddress
    } else if lower.contains("json")
        || lower.contains("expected")
        || lower.contains("invalid type")
        || lower.contains("missing field")
    {
        HubError::UnexpectedReply
    } else {
        // "Connection refused", DNS failures, "Failed to fetch", "NetworkError", resets.
        HubError::Unreachable
    }
}

/// Describes `err` for a person. `host` is the hub's address without its scheme.
pub fn describe(err: &HubError, host: &str) -> Plain {
    let (what, next) = match err {
        HubError::BadAddress => (
            "That address doesn't look right.".to_owned(),
            "Enter it like http://127.0.0.1:8787.".to_owned(),
        ),
        HubError::Unreachable => (
            format!("Can't reach the hub at {host}."),
            "Check that the hub is running and the address is right.".to_owned(),
        ),
        HubError::TimedOut => (
            format!("The hub at {host} didn't answer in time."),
            "Check the network connection, then try again.".to_owned(),
        ),
        HubError::Unauthorized => (
            "The hub didn't accept this access token.".to_owned(),
            "Run wrathd token on the hub's computer and paste the token it prints.".to_owned(),
        ),
        HubError::Forbidden { message: Some(message) } => (message.clone(), String::new()),
        HubError::Forbidden { message: None } => (
            "This access token isn't allowed to do that.".to_owned(),
            "Ask the person who runs the hub for more access.".to_owned(),
        ),
        HubError::NotFound => (
            format!("The hub at {host} doesn't support this app."),
            "Check the address, and update the hub if it is older than this app.".to_owned(),
        ),
        HubError::Refused {
            server_fault: true,
            message,
        } => (
            message
                .clone()
                .unwrap_or_else(|| "The hub ran into a problem.".to_owned()),
            "Try again in a moment. If it keeps happening, check the hub's log.".to_owned(),
        ),
        HubError::Refused {
            server_fault: false,
            message,
        } => (
            message
                .clone()
                .unwrap_or_else(|| "The hub turned down that request.".to_owned()),
            "Try again.".to_owned(),
        ),
        HubError::UnexpectedReply => (
            format!("Something answered at {host}, but it isn't a Wrath hub."),
            "Check the address and port. The hub uses port 8787 unless it was changed.".to_owned(),
        ),
        HubError::StreamEnded => (
            "Lost the live connection to the hub.".to_owned(),
            "Reconnecting.".to_owned(),
        ),
        HubError::SessionEnded => (
            "The hub ended this session.".to_owned(),
            "Sign in again with your access token.".to_owned(),
        ),
    };
    Plain { what, next }
}

/// A device whose change takes time to finish, so a change that was sent and not confirmed in
/// time may still be happening. Mirrors `wrath_protocol::answer::SlowChange`: the app has no
/// dependency on `wrath-protocol`, so the words are kept the same by tests on both sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowChange {
    /// A garage door, cover or blind: it moves.
    Moves,
    /// A lock, valve or alarm: it changes.
    Changes,
}

impl SlowChange {
    /// The slow change a device of this kind makes, or `None` for one that answers at once.
    pub const fn of_kind(kind: crate::devices::model::DeviceKind) -> Option<Self> {
        use crate::devices::model::DeviceKind;
        match kind {
            DeviceKind::GarageDoor | DeviceKind::Cover | DeviceKind::Blind => Some(Self::Moves),
            DeviceKind::Lock | DeviceKind::Valve | DeviceKind::SecuritySystem => Some(Self::Changes),
            _ => None,
        }
    }

    /// "Main Door may still be moving. Check it before trying again."
    pub fn may_still_be_going(self, device: &str) -> String {
        match self {
            Self::Moves => format!("{device} may still be moving. Check it before trying again."),
            Self::Changes => format!("{device} may still be changing. Check it before trying again."),
        }
    }
}

/// Codes that mean a change may have been sent and its end was not seen.
const NOT_CONFIRMED: &[&str] = &[
    "not_confirmed",
    "confirmation_timeout",
    "device_timeout",
    "timeout",
    "door_reversed",
    "deadline_exceeded",
    "device_unreachable",
];

/// For a protected or actuating device that was sent a change and did not confirm it: the
/// sentence that says it may still be going, never that nothing changed. `confirmation_timeout`
/// and `door_reversed` only ever come after the change was sent, whatever the device.
pub fn not_confirmed_sentence(device: &str, code: &str, slow: Option<SlowChange>) -> Option<String> {
    let normalized = code.trim().to_ascii_lowercase();
    let code = normalized.as_str();
    if !NOT_CONFIRMED.contains(&code) {
        return None;
    }
    let slow = slow.or_else(|| matches!(code, "confirmation_timeout" | "door_reversed").then_some(SlowChange::Moves))?;
    Some(slow.may_still_be_going(device))
}

/// A garage door's or cover's own failure codes, in the same words `wrath` and the assistant
/// tools use.
pub fn door_code_sentence(device: &str, code: &str) -> Option<String> {
    Some(match code {
        "obstruction" | "obstructed" => {
            format!("{device} stopped because something is in the way. Check it before trying again.")
        }
        "device_fault" => format!("{device} reported a fault. Check it before trying again."),
        "open_timeout" => format!("{device} didn't finish opening. Check it before trying again."),
        "closed_timeout" => format!("{device} didn't finish closing. Check it before trying again."),
        "device_not_configured" => format!(
            "{device} isn't fully set up in its maker's app. Finish setting it up there, then check it \
             before trying again."
        ),
        _ => return None,
    })
}

/// Sentence for a device command the hub refused with a synthetic rejection. A door or lock
/// (`slow`) the hub stopped waiting for was already sent the change and may still be going.
///
/// The hub's reason is an object tagged by `code` (`{"code":"timeout"}`,
/// `{"code":"denied","detail":"..."}`); a bare string or a `message` or `reason` field is read
/// too.
pub fn rejection_sentence(device: &str, reason: &Value, slow: Option<SlowChange>) -> String {
    let code = reason.get("code").and_then(Value::as_str).unwrap_or_default();
    let text = reason
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            reason
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .or_else(|| {
            reason
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let lower = format!("{code} {text}").to_ascii_lowercase();
    if lower.contains("permit") || lower.contains("denied") || lower.contains("grant") {
        format!("{device} didn't change: this access token isn't allowed to control it.")
    } else if let Some(sentence) = not_confirmed_sentence(device, code, slow)
        .or_else(|| not_confirmed_sentence(device, &text, slow))
    {
        sentence
    } else if lower.contains("deadline") || lower.contains("timeout") || lower.contains("timed out")
    {
        match slow {
            Some(slow) => slow.may_still_be_going(device),
            None => format!("{device} didn't answer in time. Check that it is powered and in range."),
        }
    } else if lower.contains("expired") {
        format!("{device} didn't change: the approval expired. Try again.")
    } else if let Some(plain) = plain_server_message(&text) {
        format!("{device} didn't change: {}", lowercase_first(&plain))
    } else {
        format!("{device} didn't change. Try again.")
    }
}

/// Sentence for a device that reported it could not carry a command through. A door or lock
/// (`slow`) that was sent the change and did not confirm it may still be going.
pub fn device_failure_sentence(device: &str, code: &str, message: &str, slow: Option<SlowChange>) -> String {
    let code = code.to_ascii_lowercase();
    if let Some(sentence) = not_confirmed_sentence(device, &code, slow).or_else(|| door_code_sentence(device, &code)) {
        sentence
    } else if code.contains("obstruct") {
        format!("{device} stopped because something is in the way. Check it before trying again.")
    } else if code.contains("timeout") {
        format!("{device} didn't confirm that it finished. Check it before trying again.")
    } else if code.contains("unavailable")
        || code.contains("offline")
        || code.contains("unreachable")
    {
        format!("{device} isn't responding. Check that it is powered and in range.")
    } else if let Some(plain) = plain_server_message(message) {
        format!("{device} couldn't do that: {}", lowercase_first(&plain))
    } else {
        format!("{device} couldn't do that. Try again.")
    }
}

/// Words that only make sense to someone who knows the hub's insides.
const INTERNAL_WORDS: &[&str] = &[
    "adapter",
    "bus",
    "principal",
    "grant",
    "schema",
    "payload",
    "thing",
    "kernel",
    "supervisor",
];

/// Returns `raw` as a sentence a person can read, or `None` if it looks like a dump.
///
/// Rejects anything with braces, quotes, URLs, internal vocabulary or snake_case codes, and
/// anything longer than a few of the hub's sentences; ends the sentence with a full stop.
pub fn plain_server_message(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    // The hub's sentences say who, what and what to do, so they run long; only a dump is
    // longer than this.
    if trimmed.is_empty() || trimmed.chars().count() > 400 {
        return None;
    }
    if trimmed.contains(['{', '}', '[', ']', '"', '`', '\\'])
        || trimmed.contains("://")
        || trimmed.contains("os error")
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| INTERNAL_WORDS.contains(&word) || (word.contains('_') && word.len() > 1))
    {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len() + 1);
    let mut chars = trimmed.chars();
    if let Some(first) = chars.next() {
        out.extend(first.to_uppercase());
        out.push_str(chars.as_str());
    }
    if !out.ends_with(['.', '?', '!']) {
        out.push('.');
    }
    Some(out)
}

fn envelope_message(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let from = |v: &Value| v.get("message").and_then(Value::as_str).map(str::to_owned);
    value.get("error").and_then(from).or_else(|| from(&value))
}

fn lowercase_first(sentence: &str) -> String {
    let mut chars = sentence.chars();
    match chars.next() {
        // Keep acronyms and names ("HTTPS", "Front Door") as they are.
        Some(first) if chars.clone().next().is_some_and(char::is_lowercase) => {
            first.to_lowercase().chain(chars).collect()
        }
        _ => sentence.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// No sentence a person reads may carry codes, URLs, errno or JSON.
    fn assert_human(text: &str) {
        for bad in [
            "HTTP", "://", "os error", "{", "\"", "_timeout", "(", "403", "401",
        ] {
            assert!(!text.contains(bad), "{text:?} contains {bad:?}");
        }
    }

    #[test]
    fn status_answers_map_to_kinds_without_exposing_codes() {
        let body = r#"{"error":{"code":"forbidden","message":"not permitted"}}"#;
        assert_eq!(
            classify_status(403, body),
            HubError::Forbidden { message: Some("Not permitted.".to_owned()) }
        );
        // A refusal's own sentence is what the person reads.
        assert_eq!(
            describe(&classify_status(403, body), "hub").sentence(),
            "Not permitted."
        );
        assert_eq!(
            classify_status(403, r#"{"error":{"code":"forbidden","message":"grant_denied"}}"#),
            HubError::Forbidden { message: None }
        );
        // The hub's longer refusals are its words too, never the app's own.
        let long = "The hub refuses changes sent by another website. Use the hub's own app, or add the name you open it by to allowed_hosts under [daemon] in wrath.toml.";
        let said = "Only the hub's owner or an admin can add or change integrations. Sign in as one, or ask the hub owner. Nothing was changed, and the integration keeps running as it was.";
        assert!(said.chars().count() > 160);
        assert_eq!(
            classify_status(403, &json!({ "error": { "code": "root_only", "message": said } }).to_string()),
            HubError::Forbidden { message: Some(said.to_owned()) }
        );
        assert_eq!(
            classify_status(403, &json!({ "error": { "code": "cross_site", "message": long } }).to_string()),
            HubError::Forbidden { message: None },
            "a setting's own name is no sentence for a person"
        );
        assert_eq!(classify_status(401, ""), HubError::Unauthorized);
        assert_eq!(classify_status(404, "<html>"), HubError::NotFound);
        assert_eq!(
            classify_status(
                503,
                r#"{"error":{"code":"vault_locked","message":"The vault is locked"}}"#
            ),
            HubError::Refused {
                server_fault: true,
                message: Some("The vault is locked.".to_owned()),
            }
        );
        // The older flat shape is read too, and a code-like message is dropped.
        assert_eq!(
            classify_status(400, r#"{"code":"bad_json","message":"invalid_payload"}"#),
            HubError::Refused {
                server_fault: false,
                message: None,
            }
        );
    }

    #[test]
    fn transport_text_maps_refusals_timeouts_and_garbage() {
        assert_eq!(
            classify_transport_text(
                "http://127.0.0.1:8787/v1/health: Connection Failed: Connect error: Connection refused (os error 61)"
            ),
            HubError::Unreachable
        );
        assert_eq!(
            classify_transport_text("TypeError: Failed to fetch"),
            HubError::Unreachable
        );
        assert_eq!(
            classify_transport_text("Network Error: timed out reading response"),
            HubError::TimedOut
        );
        assert_eq!(
            classify_transport_text("expected value at line 1 column 1"),
            HubError::UnexpectedReply
        );
    }

    #[test]
    fn every_description_is_a_sentence_plus_a_next_step() {
        let all = [
            HubError::BadAddress,
            HubError::Unreachable,
            HubError::TimedOut,
            HubError::Unauthorized,
            HubError::Forbidden { message: None },
            HubError::NotFound,
            HubError::Refused {
                server_fault: true,
                message: None,
            },
            HubError::Refused {
                server_fault: false,
                message: None,
            },
            HubError::UnexpectedReply,
            HubError::StreamEnded,
            HubError::SessionEnded,
        ];
        for err in all {
            let plain = describe(&err, "127.0.0.1:8787");
            assert!(plain.what.ends_with('.'), "{plain:?}");
            assert!(!plain.next.is_empty(), "{err:?} has no next step");
            if err == HubError::BadAddress {
                // The one place an address shape is the help itself.
                assert_human(&plain.what);
            } else {
                assert_human(&plain.sentence());
            }
        }
        assert_eq!(
            describe(&HubError::Unreachable, "127.0.0.1:8787").sentence(),
            "Can't reach the hub at 127.0.0.1:8787. Check that the hub is running and the address is right."
        );
    }

    #[test]
    fn only_token_failures_send_the_person_back_to_the_token_field() {
        assert!(HubError::Unauthorized.needs_new_token());
        assert!(HubError::SessionEnded.needs_new_token());
        assert!(!HubError::Unreachable.needs_new_token());
        assert!(HubError::Unreachable.is_transient());
        assert!(!HubError::Unauthorized.is_transient());
        assert!(!HubError::NotFound.is_transient());
    }

    #[test]
    fn rejections_never_print_quoted_json_or_codes() {
        let quoted = rejection_sentence("Front Lock", &json!("not permitted"), Some(SlowChange::Changes));
        assert_eq!(
            quoted,
            "Front Lock didn't change: this access token isn't allowed to control it."
        );
        assert_human(&quoted);
        let object = rejection_sentence("Pendants", &json!({ "kind": "x", "detail": [1, 2] }), None);
        assert_eq!(object, "Pendants didn't change. Try again.");
        let plain = rejection_sentence("Pendants", &json!("The bridge is busy"), None);
        assert_eq!(plain, "Pendants didn't change: the bridge is busy.");
    }

    #[test]
    fn a_door_or_lock_that_timed_out_after_it_was_sent_may_still_be_going() {
        for code in ["confirmation_timeout", "device_timeout", "timeout", "door_reversed"] {
            assert_eq!(
                device_failure_sentence("Main Door", code, "", Some(SlowChange::Moves)),
                "Main Door may still be moving. Check it before trying again."
            );
        }
        assert_eq!(
            device_failure_sentence("Front Lock", "confirmation_timeout", "", Some(SlowChange::Changes)),
            "Front Lock may still be changing. Check it before trying again."
        );
        assert_eq!(
            rejection_sentence("Main Door", &json!("timeout"), Some(SlowChange::Moves)),
            "Main Door may still be moving. Check it before trying again."
        );
        // The shape the hub really sends: `RejectionReason` tagged by `code`.
        assert_eq!(
            rejection_sentence("Main Door", &json!({ "code": "timeout" }), Some(SlowChange::Moves)),
            "Main Door may still be moving. Check it before trying again."
        );
        assert_eq!(
            rejection_sentence("Front Lock", &json!({ "code": "timeout" }), Some(SlowChange::Changes)),
            "Front Lock may still be changing. Check it before trying again."
        );
        assert_eq!(
            rejection_sentence("Front Lock", &json!({ "code": "denied", "detail": "no grant" }), None),
            "Front Lock didn't change: this access token isn't allowed to control it."
        );
        // A lamp that did not answer keeps its words, and nothing here says "nothing changed".
        assert_eq!(
            rejection_sentence("Lamp", &json!("timeout"), None),
            "Lamp didn't answer in time. Check that it is powered and in range."
        );
        assert_eq!(
            door_code_sentence("Main Door", "device_fault"),
            Some("Main Door reported a fault. Check it before trying again.".to_owned())
        );
        assert_eq!(door_code_sentence("Main Door", "error"), None);
    }

    #[test]
    fn device_failures_explain_the_code_instead_of_printing_it() {
        let timeout = device_failure_sentence("Main Door", "closed_timeout", "door never closed", Some(SlowChange::Moves));
        assert_eq!(timeout, "Main Door didn't finish closing. Check it before trying again.");
        assert_human(&timeout);
        let blocked = device_failure_sentence("Main Door", "obstruction", "", Some(SlowChange::Moves));
        assert!(blocked.contains("in the way"));
        let internal = device_failure_sentence(
            "Main Door",
            "error",
            "the adapter could not carry out that request",
            None,
        );
        assert_eq!(internal, "Main Door couldn't do that. Try again.");
    }

    #[test]
    fn s1_1_protected_devices_never_say_nothing_changed_on_unconfirmed_or_unreachable() {
        let codes = [
            "not_confirmed",
            "device_timeout",
            "confirmation_timeout",
            "timeout",
            "door_reversed",
            "device_unreachable",
        ];
        for (name, slow, expected) in [
            (
                "Garage Door",
                SlowChange::Moves,
                "Garage Door may still be moving. Check it before trying again.",
            ),
            (
                "Hall Blind",
                SlowChange::Moves,
                "Hall Blind may still be moving. Check it before trying again.",
            ),
            (
                "Front Door",
                SlowChange::Changes,
                "Front Door may still be changing. Check it before trying again.",
            ),
            (
                "Garden Valve",
                SlowChange::Changes,
                "Garden Valve may still be changing. Check it before trying again.",
            ),
            (
                "Alarm",
                SlowChange::Changes,
                "Alarm may still be changing. Check it before trying again.",
            ),
        ] {
            for code in codes {
                let fail = device_failure_sentence(name, code, "", Some(slow));
                assert_eq!(fail, expected, "device_failure_sentence({name}, {code})");
                assert!(!fail.to_ascii_lowercase().contains("didn't change"), "{fail}");
                assert!(!fail.to_ascii_lowercase().contains("nothing changed"), "{fail}");

                let rej_obj = rejection_sentence(name, &json!({ "code": code }), Some(slow));
                assert_eq!(rej_obj, expected, "rejection_sentence obj({name}, {code})");
                assert!(!rej_obj.to_ascii_lowercase().contains("didn't change"), "{rej_obj}");
                assert!(!rej_obj.to_ascii_lowercase().contains("nothing changed"), "{rej_obj}");

                let rej_str = rejection_sentence(name, &json!(code), Some(slow));
                assert_eq!(rej_str, expected, "rejection_sentence str({name}, {code})");
            }
        }
        // Every protected/actuating DeviceKind maps to its exact SlowChange.
        use crate::devices::model::DeviceKind;
        for kind in [DeviceKind::GarageDoor, DeviceKind::Cover, DeviceKind::Blind] {
            assert_eq!(SlowChange::of_kind(kind), Some(SlowChange::Moves), "{kind:?}");
        }
        for kind in [DeviceKind::Lock, DeviceKind::Valve, DeviceKind::SecuritySystem] {
            assert_eq!(SlowChange::of_kind(kind), Some(SlowChange::Changes), "{kind:?}");
        }
        for kind in [DeviceKind::Light, DeviceKind::Switch, DeviceKind::Sensor, DeviceKind::Generic] {
            assert_eq!(SlowChange::of_kind(kind), None, "{kind:?}");
        }
        // A non-actuating device keeps ordinary unreachable wording.
        assert_eq!(
            device_failure_sentence("Lamp", "device_unreachable", "", None),
            "Lamp isn't responding. Check that it is powered and in range."
        );
    }

    #[test]
    fn plain_server_messages_are_filtered_and_punctuated() {
        assert_eq!(
            plain_server_message("bridge offline").as_deref(),
            Some("Bridge offline.")
        );
        assert_eq!(
            plain_server_message("Bad request?").as_deref(),
            Some("Bad request?")
        );
        assert_eq!(plain_server_message("{\"a\":1}"), None);
        assert_eq!(plain_server_message("see http://x"), None);
        assert_eq!(plain_server_message("grant epoch stale"), None);
        assert_eq!(plain_server_message("closed_timeout"), None);
        assert_eq!(plain_server_message(""), None);
    }
}
