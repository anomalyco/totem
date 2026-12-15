//! Everything that can go wrong, as a sentence with a next step and a documented exit code.
//!
//! | Exit | Meaning |
//! | ---- | ------- |
//! | 0 | Done |
//! | 1 | Failed (the hub or a device said no, or something else broke) |
//! | 2 | Usage: the command line was wrong or ambiguous |
//! | 3 | Can't reach the hub |
//! | 4 | Not signed in, or not allowed |
//! | 5 | Not found (an unknown device, room, routine, scene or approval) |
//!
//! With `--json` a problem is printed as `{"error":{"code","message"}}`, plus `"field"` when
//! the problem is about one setting of an integration.

use serde_json::{json, Value};
use wrath_client::{error::TransportCause, ClientError};

/// The exit codes `wrath` documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Failed,
    Usage,
    Unreachable,
    NotAllowed,
    NotFound,
}

impl Exit {
    pub fn code(self) -> u8 {
        match self {
            Self::Failed => 1,
            Self::Usage => 2,
            Self::Unreachable => 3,
            Self::NotAllowed => 4,
            Self::NotFound => 5,
        }
    }
}

/// One problem: its exit code, a stable `snake_case` code and a plain sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub exit: Exit,
    pub code: String,
    pub message: String,
    /// Exit code override for `wrath dev adapter` gate outcomes (2 escalation, 3 revoked).
    pub raw_exit: Option<u8>,
    /// The integration setting the problem is about, for example `host` or `devices.2.host`.
    pub field: Option<String>,
}

impl Problem {
    pub fn new(exit: Exit, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            exit,
            code: code.into(),
            message: message.into(),
            raw_exit: None,
            field: None,
        }
    }

    /// Names the integration setting the problem is about.
    #[must_use]
    pub fn with_field(mut self, field: Option<String>) -> Self {
        self.field = field;
        self
    }

    pub fn usage(code: &str, message: impl Into<String>) -> Self {
        Self::new(Exit::Usage, code, message)
    }

    pub fn not_found(code: &str, message: impl Into<String>) -> Self {
        Self::new(Exit::NotFound, code, message)
    }

    pub fn failed(code: &str, message: impl Into<String>) -> Self {
        Self::new(Exit::Failed, code, message)
    }

    pub fn exit_code(&self) -> u8 {
        self.raw_exit.unwrap_or_else(|| self.exit.code())
    }

    pub fn to_json(&self) -> Value {
        match &self.field {
            Some(field) => json!({ "error": { "code": self.code, "message": self.message, "field": field } }),
            None => json!({ "error": { "code": self.code, "message": self.message } }),
        }
    }
}

/// The one JSON document a `--json` run prints, from what the command `printed` and the
/// problem it ended with.
///
/// A command that printed an object and then failed (a routine read but not saved) prints
/// that object with the `error` added and `"ok": false`, so a script reads one document and
/// still sees what was read. Anything else that failed prints the error alone. A command
/// that succeeded without printing anything prints `{"ok": true}`.
pub fn one_document(printed: &[u8], problem: Option<&Problem>) -> Vec<u8> {
    let parsed: Option<Value> = serde_json::from_slice(printed).ok();
    let document = match (problem, parsed) {
        (None, _) if !printed.iter().all(u8::is_ascii_whitespace) => return printed.to_vec(),
        (None, _) => json!({ "ok": true }),
        (Some(problem), Some(Value::Object(mut object))) => {
            object.insert("ok".into(), Value::Bool(false));
            if let Some(error) = problem.to_json().get("error") {
                object.insert("error".into(), error.clone());
            }
            Value::Object(object)
        }
        (Some(problem), _) => return format!("{}\n", problem.to_json()).into_bytes(),
    };
    let mut out = serde_json::to_vec_pretty(&document).unwrap_or_default();
    out.push(b'\n');
    out
}

/// How to sign in, added to every "not signed in" problem.
pub const SIGN_IN_HINT: &str = "On the hub's machine, run `wrathd token` to see the access \
     token, then pass it with --token or set WRATH_TOKEN.";

fn transport_problem(cause: TransportCause, url: &str) -> Problem {
    let code = if cause == TransportCause::Timeout { "hub_timeout" } else { "hub_unreachable" };
    let mut message = cause.message(url);
    if cause == TransportCause::Other {
        message.push_str(" Start it with `wrathd`, or pass --url if it runs somewhere else.");
    }
    Problem::new(Exit::Unreachable, code, message)
}

/// Turns a client error into a problem for the hub at `url`. `token_note` explains why the
/// hub's own token could not be used, when that is known.
pub fn from_client(err: &ClientError, url: &str, token_note: Option<&str>) -> Problem {
    match err {
        ClientError::Transport(_) | ClientError::Timeout(_) => {
            transport_problem(err.transport_cause().unwrap_or(TransportCause::Other), url)
        }
        ClientError::MissingToken => {
            let note = token_note.map(|n| format!("{n} ")).unwrap_or_default();
            Problem::new(
                Exit::NotAllowed,
                "not_signed_in",
                format!("Not signed in: no access token was found. {note}{SIGN_IN_HINT}"),
            )
        }
        // The sign-in is left out of what is shown; say that is why the address was refused.
        ClientError::InvalidBaseUrl(_) if has_sign_in(url) && shown_address(url) != "That address" => Problem::usage(
            "invalid_address",
            format!(
                "A hub address has no user name or password in it. Give {} with --url or WRATH_URL.",
                shown_address(url)
            ),
        ),
        ClientError::InvalidBaseUrl(_) => Problem::usage(
            "invalid_address",
            format!(
                "{} is not a hub address. Use a form like http://127.0.0.1:8787 with --url or \
                 WRATH_URL.",
                shown_address(url)
            ),
        ),
        ClientError::InvalidHeader(_) => Problem::usage(
            "invalid_token",
            "That access token contains characters that can't be sent. Copy it again from \
             `wrathd token`.",
        ),
        ClientError::Api {
            status: 401,
            code,
            ..
        } => Problem::new(
            Exit::NotAllowed,
            if code.is_empty() { "invalid_token" } else { code },
            format!("The hub at {url} did not accept this access token. {SIGN_IN_HINT}"),
        ),
        ClientError::Api {
            status: 403,
            code,
            message,
        } => {
            // A refusal that already says whom to ask (the room routes do) is not told twice.
            let said = sentence(message, "This access token is not allowed to do that.");
            let says_whom_to_ask = said
                .split(|c: char| !c.is_alphabetic())
                .any(|word| word.eq_ignore_ascii_case("ask"));
            let said = if says_whom_to_ask {
                said
            } else {
                format!("{said} Ask the hub's owner for access.")
            };
            Problem::new(Exit::NotAllowed, code.clone(), said)
        }
        ClientError::Api {
            status: 404,
            code,
            message,
        } => Problem::not_found(code, sentence(message, "The hub doesn't know that.")),
        // A change the hub could not keep: its own sentence already says where and what to do.
        ClientError::Api { code, message, .. } if code == "not_kept" => Problem::failed(
            code,
            sentence(message, "The hub could not keep that change, so nothing was changed."),
        ),
        ClientError::Api {
            status, code, message,
        } if *status >= 500 => {
            let said = sentence(message, "The hub ran into a problem.");
            // The hub may already have said where to look; say it once.
            let said = if said.contains("log") {
                said
            } else {
                format!("{said} Check the hub's log for details.")
            };
            Problem::failed(code, said)
        }
        // The hub names what it does not know (`unknown_path`, `unknown_device`) whatever
        // the status it answers with: that is "not found" here, like every everyday command.
        ClientError::Api { code, message, .. } if code.starts_with("unknown_") => {
            Problem::not_found(code, sentence(message, "The hub doesn't know that."))
        }
        ClientError::Api { code, message, .. } => {
            Problem::failed(code, sentence(message, "The hub refused the request."))
        }
        // An address with a path reaches the hub's web page, or another server, not its API.
        ClientError::Decode(_) if has_path(url) => Problem::usage(
            "invalid_address",
            format!(
                "{} is not a hub address: it answered, but not as a Wrath hub. A hub address has \
                 no path, like http://127.0.0.1:8787.",
                shown_address(url)
            ),
        ),
        ClientError::Decode(_) | ClientError::Sse(_) => Problem::failed(
            "unexpected_answer",
            "The hub sent an answer this version of wrath doesn't understand. Check that wrath \
             and wrathd are the same version.",
        ),
        ClientError::StreamRevoked { .. } => Problem::new(
            Exit::NotAllowed,
            "access_changed",
            "The hub closed the activity feed because this token's access changed. Run the \
             command again.",
        ),
    }
}

/// `url` as it can be shown: quoted, with any `user:password@` left out, so a password typed
/// into an address is never repeated on screen or in a log.
fn shown_address(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return if url.contains('@') { "That address".to_owned() } else { format!("\"{url}\"") };
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    match authority.rsplit_once('@') {
        Some((_, host)) => format!("\"{scheme}://{host}{tail}\""),
        None if tail.contains('@') => "That address".to_owned(),
        None => format!("\"{url}\""),
    }
}

/// Whether `url` carries a user name or password before its host (`http://me:pw@hub`).
fn has_sign_in(url: &str) -> bool {
    url.split_once("://").is_some_and(|(_, rest)| {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        rest[..authority_end].contains('@')
    })
}

/// Whether `url` has a path after its host (`http://hub:8787/foo`).
fn has_path(url: &str) -> bool {
    url.split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .is_some_and(|(_, path)| !path.trim_matches('/').is_empty())
}

/// `message` as a sentence (capitalised, ending in a full stop), or `fallback` when empty.
fn sentence(message: &str, fallback: &str) -> String {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    let mut chars = trimmed.chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    };
    if !out.ends_with(['.', '?']) {
        out.push('.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_causes_point_to_the_right_next_step() {
        let url = "http://hub.local:8787";
        let cause = TransportCause::HostUnreachable { os_code: Some(65) };
        let route = transport_problem(cause, url);
        assert_eq!(route.exit_code(), 3);
        assert_eq!(route.code, "hub_unreachable");
        assert!(route.message.contains("no route to host"));
        assert!(route.message.contains("errno 65"));
        assert!(route.message.contains("System Settings > Privacy & Security > Local Network"));
        for local in ["http://localhost", "http://127.0.0.1", "http://[::1]", "https://hub.example"] {
            assert!(!transport_problem(cause, local).message.contains("Local Network"));
        }
        let refused = transport_problem(TransportCause::ConnectionRefused, url);
        assert!(refused.message.contains("nothing is listening"));
        assert!(refused.message.contains(url) && refused.message.contains("wrathd"));
        let dns = transport_problem(TransportCause::DnsFailed, url);
        assert!(dns.message.contains("resolve") && dns.message.contains("hostname"));
        assert_eq!(transport_problem(TransportCause::Timeout, url).code, "hub_timeout");
    }

    #[test]
    fn a_json_run_prints_one_document_whatever_happened() {
        let refused = Problem::usage("confirm_routine", "Nothing was saved.");
        let read: Value = serde_json::from_slice(&one_document(b"{\"saved\": false}\n", Some(&refused))).unwrap();
        assert_eq!(read["saved"], json!(false));
        assert_eq!(read["ok"], json!(false));
        assert_eq!(read["error"]["code"], json!("confirm_routine"));

        let alone: Value = serde_json::from_slice(&one_document(b"half a line", Some(&refused))).unwrap();
        assert_eq!(alone, refused.to_json());
        let nothing: Value = serde_json::from_slice(&one_document(b"", None)).unwrap();
        assert_eq!(nothing, json!({"ok": true}));
        assert_eq!(one_document(b"{\"a\":1}\n", None), b"{\"a\":1}\n");
    }

    fn api(status: u16, code: &str, message: &str) -> ClientError {
        ClientError::Api {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    #[test]
    fn the_hubs_own_advice_is_not_repeated() {
        let url = "http://127.0.0.1:8787";
        let said = from_client(&api(500, "internal", "The hub could not keep that change. Its log says why."), url, None);
        assert_eq!(said.message.matches("log").count(), 1, "{}", said.message);
        let bare = from_client(&api(500, "internal", "Something broke."), url, None);
        assert!(bare.message.contains("Check the hub's log"), "{}", bare.message);
    }

    #[test]
    fn a_change_the_hub_could_not_keep_is_said_in_the_hubs_own_sentence() {
        let said = "The hub could not keep that change: it may not write to its data folder /srv/wrath. Nothing was changed. Let the hub's user write to that folder, then make the change again.";
        let problem = from_client(&api(503, "not_kept", said), "http://127.0.0.1:8787", None);
        assert_eq!(problem.message, said);
        assert_ne!(problem.exit_code(), 0);
    }

    #[test]
    fn each_failure_has_its_exit_code_and_a_next_step() {
        let url = "http://127.0.0.1:8787";
        let missing = from_client(&ClientError::MissingToken, url, None);
        assert_eq!(missing.exit_code(), 4);
        assert!(missing.message.contains("wrathd token"), "{}", missing.message);

        let wrong = from_client(&api(401, "invalid_token", "That access token is not valid."), url, None);
        assert_eq!(wrong.exit_code(), 4);
        assert!(wrong.message.contains("did not accept"), "{}", wrong.message);

        let missing_route = from_client(&api(404, "unknown_device", "no such device"), url, None);
        assert_eq!(missing_route.exit_code(), 5);
        assert_eq!(missing_route.message, "No such device.");

        let forbidden = from_client(&api(403, "not_allowed", "That is not allowed."), url, None);
        assert_eq!(forbidden.exit_code(), 4);
        assert_eq!(forbidden.message, "That is not allowed. Ask the hub's owner for access.");
        // A refusal that already says whom to ask is not told twice.
        let rooms = "Your access does not allow changing rooms. Ask someone in the household with full access.";
        assert_eq!(from_client(&api(403, "not_allowed", rooms), url, None).message, rooms);
        let integrations = "Only the hub's owner or an admin can add or change integrations. Sign in as one, or ask the hub owner.";
        assert_eq!(from_client(&api(403, "not_allowed", integrations), url, None).message, integrations);

        let refused = from_client(&api(400, "invalid_json", "The request body is not valid JSON."), url, None);
        assert_eq!(refused.exit_code(), 1);

        let address = from_client(&ClientError::InvalidBaseUrl("x".into()), "nope", None);
        assert_eq!(address.exit_code(), 2);
    }

    /// An address with a user name and password in it is refused for that reason, naming the
    /// address to give instead, and never repeats the password.
    #[test]
    fn an_address_with_a_sign_in_says_a_hub_address_has_none() {
        let url = "http://alice:hunter2@127.0.0.1:18821";
        let refused = from_client(&ClientError::InvalidBaseUrl("x".into()), url, None);
        assert_eq!(
            refused.message,
            "A hub address has no user name or password in it. Give \"http://127.0.0.1:18821\" with --url or WRATH_URL."
        );
        assert!(!refused.message.contains("hunter2"));
    }

    #[test]
    fn a_known_reason_for_a_missing_token_is_included() {
        let problem = from_client(
            &ClientError::MissingToken,
            "http://127.0.0.1:8787",
            Some("You don't have permission to read the hub's access token."),
        );
        assert!(problem.message.contains("permission"), "{}", problem.message);
        assert_eq!(
            problem.to_json()["error"]["code"],
            serde_json::json!("not_signed_in")
        );
    }
}
