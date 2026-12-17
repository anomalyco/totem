//! Integration status: the pure half of how the hub keeps device integrations isolated.
//!
//! An *integration* is one configured section that talks to devices or services (Philips
//! Hue, MQTT, a weather feed, ...). The hub's own core parts (state store, vault, HTTP
//! listener) are not integrations: they abort startup when they fail. Activity history,
//! routines and the clock do not: when one fails it is listed on the status board like a
//! failed integration ([`SOFT_HUB_PARTS`]), and the hub keeps running. An integration
//! never aborts startup either. It is marked failed, logged once in plain words and retried
//! with a capped exponential backoff.
//!
//! This module holds only data and pure functions so every rule here is unit tested:
//!
//! - [`display_name`] maps every built-in integration id to the name people see.
//! - [`IntegrationStatus`] is the `integration.status@1` payload published as a retained
//!   Fact at `/system/integrations/<id>`.
//! - [`Backoff`] is the retry schedule (5s doubling to 5min).
//! - [`plain_failure`] turns an internal error chain into one readable sentence.

use crate::driver::BuiltinIntegration;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Schema name of the retained per-integration status Fact.
pub const INTEGRATION_STATUS_SCHEMA: &str = "integration.status@1";

/// Path prefix under which the hub publishes integration status Facts.
pub const INTEGRATION_STATUS_PREFIX: &str = "/system/integrations";

/// First retry delay after a failure.
pub const BACKOFF_INITIAL: Duration = Duration::from_secs(5);

/// Longest retry delay.
pub const BACKOFF_MAX: Duration = Duration::from_secs(5 * 60);

/// How long an integration must stay running before its backoff resets.
pub const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(60);

pub use wrath_protocol::IntegrationState;

/// Current condition of an integration. Partial health and a policy block have
/// their own causes, even though older clients see them as running and stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrationPhase {
    Starting,
    Running,
    Degraded { message: String },
    Failed { message: String },
    Retrying { message: String, retry_at_ms: i64 },
    WatchOnly,
    Stopped,
}

impl IntegrationPhase {
    pub fn state(&self) -> IntegrationState {
        match self {
            Self::Starting => IntegrationState::Starting,
            Self::Running | Self::Degraded { .. } => IntegrationState::Running,
            Self::Failed { .. } => IntegrationState::Failed,
            Self::Retrying { .. } => IntegrationState::Retrying,
            Self::WatchOnly | Self::Stopped => IntegrationState::Stopped,
        }
    }

    pub fn message(&self) -> Option<&str> {
        match self {
            Self::Degraded { message }
            | Self::Failed { message }
            | Self::Retrying { message, .. } => Some(message),
            Self::WatchOnly => Some(crate::catalog::WATCH_ONLY_MESSAGE),
            Self::Starting | Self::Running | Self::Stopped => None,
        }
    }

    pub fn retry_at_ms(&self) -> Option<i64> {
        match self {
            Self::Retrying { retry_at_ms, .. } => Some(*retry_at_ms),
            _ => None,
        }
    }
}

/// The `integration.status@1` payload. Only the protocol boundary has optional
/// fields for a message and a retry time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "wrath_protocol::IntegrationStatus", try_from = "wrath_protocol::IntegrationStatus")]
pub struct IntegrationStatus {
    pub id: String,
    pub name: String,
    pub since_ms: i64,
    phase: IntegrationPhase,
}

impl From<IntegrationStatus> for wrath_protocol::IntegrationStatus {
    fn from(status: IntegrationStatus) -> Self {
        Self {
            state: status.state(),
            message: status.message().map(str::to_owned),
            retry_at_ms: status.retry_at_ms(),
            id: status.id,
            name: status.name,
            since_ms: status.since_ms,
        }
    }
}

impl TryFrom<wrath_protocol::IntegrationStatus> for IntegrationStatus {
    type Error = &'static str;

    fn try_from(wire: wrath_protocol::IntegrationStatus) -> Result<Self, Self::Error> {
        use IntegrationPhase::*;
        let phase = match wire.state {
            IntegrationState::Starting => Starting,
            // A running fact with a message describes partial health. A retry
            // deadline means the old failure fields leaked across a transition.
            IntegrationState::Running => match (wire.message, wire.retry_at_ms) {
                (Some(message), None) => Degraded { message },
                _ => Running,
            },
            IntegrationState::Failed => Failed {
                message: wire.message.ok_or("failed integration needs a message")?,
            },
            IntegrationState::Retrying => Retrying {
                message: wire.message.ok_or("retrying integration needs a message")?,
                retry_at_ms: wire.retry_at_ms.ok_or("retrying integration needs retry_at_ms")?,
            },
            IntegrationState::Stopped if wire.message.as_deref() == Some(crate::catalog::WATCH_ONLY_MESSAGE) => WatchOnly,
            IntegrationState::Stopped => Stopped,
            IntegrationState::Unknown => return Err("unknown integration state"),
        };
        Ok(Self { id: wire.id, name: wire.name, since_ms: wire.since_ms, phase })
    }
}

impl IntegrationStatus {
    /// A freshly configured integration that has not been started yet.
    pub fn starting(id: &str, now_ms: i64) -> Self {
        Self {
            id: id.to_string(),
            name: display_name(id).to_string(),
            phase: IntegrationPhase::Starting,
            since_ms: now_ms,
        }
    }

    pub fn phase(&self) -> &IntegrationPhase {
        &self.phase
    }

    pub fn state(&self) -> IntegrationState {
        self.phase.state()
    }

    pub fn message(&self) -> Option<&str> {
        self.phase.message()
    }

    pub fn retry_at_ms(&self) -> Option<i64> {
        self.phase.retry_at_ms()
    }

    /// Stamp the time only when the state shown to clients changes.
    pub fn transition(&mut self, phase: IntegrationPhase, now_ms: i64) {
        if self.state() != phase.state() {
            self.since_ms = now_ms;
        }
        self.phase = phase;
    }

    /// One banner/log line, e.g. `hue: could not reach the bridge (retrying in 30s)`.
    pub fn problem_line(&self, now_ms: i64) -> Option<String> {
        let message = match &self.phase {
            IntegrationPhase::Failed { message } | IntegrationPhase::Retrying { message, .. } => message.as_str(),
            IntegrationPhase::Starting => "still connecting",
            _ => return None,
        };
        let mut line = format!("{}: {}", self.id, lowercase_first(message));
        if let Some(retry_at) = self.retry_at_ms() {
            let wait = Duration::from_millis(u64::try_from(retry_at.saturating_sub(now_ms)).unwrap_or(0));
            line.push_str(&format!(" (retrying in {})", human_duration(wait)));
        }
        Some(line)
    }
}

/// What an integration whose task is alive actually reports about its connections.
///
/// `parts` is how many Adapters the integration started (one per device for the
/// integrations that take a list of devices); `reports` holds the latest
/// `adapter.health@1` of those that published one. An Adapter that never reported is taken
/// to be working.
///
/// - Every part disconnected: `retrying`, with the first part's reason in plain words and
///   the earliest retry time any part gave. A connection retrying continuously
///   is due immediately (`retry_now_ms`, the start of this outage).
/// - Some parts disconnected or degraded: `running`, with a message saying not everything
///   works.
/// - Otherwise: `running`, no message.
pub fn running_health(
    reports: &[wrath_adapter_sdk::HealthReport],
    parts: usize,
    retry_now_ms: i64,
) -> IntegrationPhase {
    running_health_named(reports, parts, &|_| Vec::new(), retry_now_ms)
}

/// Whether `sentence` (from [`plain_failure`]) says the device did not answer, rather than that
/// it refused something or a setting is wrong.
fn says_not_answering(sentence: &str) -> bool {
    sentence.starts_with("Could not connect")
        || sentence.starts_with("Could not reach the device")
        || sentence.starts_with("The device could not be reached")
        || sentence.starts_with("The device closed the connection")
}

/// The one sentence for the devices called `names` that do not answer: who, and what to check.
fn not_answering_sentence(names: &[String]) -> String {
    match names {
        [one] => format!(
            "{one} is not answering: check that it is switched on and connected to the network, and that its address in the integration's settings is right"
        ),
        _ => {
            let (last, rest) = names.split_last().map_or(("", &[][..]), |(last, rest)| (last.as_str(), rest));
            format!(
                "{} and {last} are not answering: check that they are switched on and connected to the network, and that their addresses in the integration's settings are right",
                rest.join(", ")
            )
        }
    }
}

/// [`plain_failure`] for an integration that could not start, naming the devices in `names`
/// when what went wrong is that they did not answer.
pub fn named_failure(id: &str, raw: &str, names: &wrath_adapter_sdk::names::TypedNames) -> String {
    let plain = plain_failure(raw);
    let all: Vec<String> = names.iter().map(|(_, name)| name.to_string()).collect();
    if says_not_answering(&plain) && !all.is_empty() {
        return not_answering_sentence(&all);
    }
    in_words_of(id, &plain)
}

/// What integration `id` reaches, when that is not a device: a broker, a server or a service.
fn what_it_reaches(id: &str) -> Option<&'static str> {
    use BuiltinIntegration::*;
    match BuiltinIntegration::parse(id) {
        Some(Mqtt) => Some("the MQTT broker"),
        Some(HaBridge) => Some("Home Assistant"),
        Some(Federation) => Some("the linked hub"),
        Some(Weather) => Some("the weather service"),
        None if id == "calendar" => Some("the calendar server"),
        _ => None,
    }
}

/// `sentence` (from [`plain_failure`]) in the words of integration `id`: a broker or a server
/// it reaches is called what it is, never "the device".
pub fn in_words_of(id: &str, sentence: &str) -> String {
    if id == BuiltinIntegration::Aladdin.id() && sentence == AUTH_UNAVAILABLE_FAILURE {
        return GENIE_SIGN_IN_FAILURE.to_string();
    }
    let Some(noun) = what_it_reaches(id) else {
        return sentence.to_string();
    };
    let capital = capitalise(noun);
    sentence
        .replace("at that address", &format!("at {noun}'s address"))
        .replace("The device's", &format!("{capital}'s"))
        .replace("the device's", &format!("{noun}'s"))
        .replace("The device", &capital)
        .replace("the device", noun)
}

/// [`running_health`], naming each part's device by the name it was given (`name_of`) where its
/// report says it does not answer, or what it answered as.
fn running_health_named(
    reports: &[wrath_adapter_sdk::HealthReport],
    parts: usize,
    name_of: &dyn Fn(&wrath_adapter_sdk::HealthReport) -> Vec<String>,
    retry_now_ms: i64,
) -> IntegrationPhase {
    use wrath_adapter_sdk::HealthStatus;
    let named_down = |down: &[&wrath_adapter_sdk::HealthReport]| -> Option<String> {
        let mut names: Vec<String> = Vec::new();
        for report in down {
            let plain = plain_failure(report.reason.as_deref().unwrap_or_default());
            let named = name_of(report);
            if !says_not_answering(&plain) || named.is_empty() {
                return None;
            }
            for name in named {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        (!names.is_empty()).then(|| not_answering_sentence(&names))
    };
    let down: Vec<&wrath_adapter_sdk::HealthReport> = reports
        .iter()
        .filter(|report| report.status == HealthStatus::Disconnected)
        .collect();
    let degraded = reports
        .iter()
        .find(|report| report.status == HealthStatus::Degraded);
    let parts = parts.max(reports.len()).max(1);
    let reason = |report: &wrath_adapter_sdk::HealthReport| {
        plain_failure(report.reason.as_deref().unwrap_or_default())
    };
    if !down.is_empty() && down.len() >= parts {
        let retry_at = down.iter().filter_map(|report| report.retry_at_ms).min();
        let message = named_down(&down).unwrap_or_else(|| reason(down[0]));
        return IntegrationPhase::Retrying {
            message,
            retry_at_ms: retry_at.unwrap_or(retry_now_ms),
        };
    }
    if let Some(named) = named_down(&down) {
        return IntegrationPhase::Degraded { message: named };
    }
    if let Some(first) = down.first() {
        let message = if parts > 1 {
            format!(
                "{} of {parts} devices {} not answering: {}",
                down.len(),
                if down.len() == 1 { "is" } else { "are" },
                lowercase_first(&reason(first))
            )
        } else {
            reason(first)
        };
        return IntegrationPhase::Degraded { message };
    }
    if let Some(report) = degraded {
        // A device that answered as something else says so starting with "It": its name goes
        // there.
        let said = report.reason.as_deref().unwrap_or_default();
        if let (Some(rest), [name]) = (said.strip_prefix("It "), name_of(report).as_slice()) {
            return IntegrationPhase::Degraded { message: format!("{name} {rest}") };
        }
        return IntegrationPhase::Degraded { message: reason(report) };
    }
    IntegrationPhase::Running
}

/// Integrations that start one part per device in their list, where every part says on its
/// first attempt whether its device answered.
pub const DEVICE_LIST_INTEGRATIONS: &[&str] = &[
    BuiltinIntegration::Camera.id(), "frigate", "ev", "bambu",
];

/// How long an integration that reaches a device or a service is given to answer for the first
/// time, or `None` for the hub's own parts and integrations that reach nothing (helpers, the
/// sun, Apple Home, which is reached rather than reaching out).
///
/// Until something it reaches has answered, it has not shown that it works, so it reads as
/// waiting for its first answer; once this long has passed with no answer, it reads as not
/// answering, while it keeps trying on its own. Each time is the integration's own: how long
/// one attempt of it takes to give up (a request, a connection, a round of polls).
pub fn first_answer_within(id: &str) -> Option<Duration> {
    use BuiltinIntegration::*;
    let seconds = match BuiltinIntegration::parse(id) {
        Some(Ble) => 15,
        Some(Camera | AppleTv | Cast | EspHome | Hue | Lutron | HomeKitController | Insteon) => 20,
        Some(Mqtt | Zigbee | ZWave | Matter | HaBridge | Weather | Aladdin | Nest) => 30,
        Some(Sun | Discovery | Setup | HomeKit | Http | Presence | Energy | Config | Backup
            | Diagnostics | Helpers | Voice | Alarm | AdaptiveLighting | PowerCalc | Health
            | Scheduler | RoomPresence | Federation) => return None,
        // Keep the response windows of the integrations now supplied by plugins.
        None if matches!(id, "tv" | "sonos" | "media" | "ev" | "bambu" | "frigate") => 20,
        None if matches!(id, "unifi" | "calendar") => 30,
        None => return None,
    };
    Some(Duration::from_secs(seconds))
}

/// What an integration whose task is alive shows, `waited` after it started: [`running_health`],
/// except that an integration that reaches something ([`first_answer_within`]) reads as working
/// only once something it reaches has answered, says how many devices have not answered yet,
/// and once its own time has passed counts every part that never answered as not answering.
pub fn integration_health(
    id: &str,
    reports: &[wrath_adapter_sdk::HealthReport],
    parts: usize,
    waited: Duration,
    retry_now_ms: i64,
) -> IntegrationPhase {
    integration_health_named(id, reports, parts, waited, &Default::default(), retry_now_ms)
}

/// The names given to the devices a report of integration `id` is about: the device a part
/// kept for it reaches (`ev-cafe-strip` is `cafe-strip`); or, for a part every device shares,
/// its one device, or every device when it reaches none of them.
fn part_names(
    id: &str,
    report: &wrath_adapter_sdk::HealthReport,
    names: &wrath_adapter_sdk::names::TypedNames,
) -> Vec<String> {
    let own = format!("{}-", id.replace('_', "-"));
    if let Some(name) = report.adapter.strip_prefix(&own).and_then(|slug| names.get(slug)) {
        return vec![name.to_owned()];
    }
    if let Some(name) = names.only() {
        return vec![name.to_owned()];
    }
    if report.status == wrath_adapter_sdk::HealthStatus::Disconnected {
        return names.iter().map(|(_, name)| name.to_owned()).collect();
    }
    Vec::new()
}

/// [`integration_health`], naming each device that does not answer by the name in `names`, and
/// a broker or server the integration reaches by what it is ([`in_words_of`]).
pub fn integration_health_named(
    id: &str,
    reports: &[wrath_adapter_sdk::HealthReport],
    parts: usize,
    waited: Duration,
    names: &wrath_adapter_sdk::names::TypedNames,
    retry_now_ms: i64,
) -> IntegrationPhase {
    let mut phase = health_in_device_words(id, reports, parts, waited, names, retry_now_ms);
    if let IntegrationPhase::Degraded { message } | IntegrationPhase::Retrying { message, .. } = &mut phase {
        *message = in_words_of(id, message);
    }
    phase
}

fn health_in_device_words(
    id: &str,
    reports: &[wrath_adapter_sdk::HealthReport],
    parts: usize,
    waited: Duration,
    names: &wrath_adapter_sdk::names::TypedNames,
    retry_now_ms: i64,
) -> IntegrationPhase {
    use wrath_adapter_sdk::{HealthReport, HealthStatus};
    let name_of = |report: &HealthReport| part_names(id, report, names);
    let running_health = |reports: &[HealthReport], parts: usize| running_health_named(reports, parts, &name_of, retry_now_ms);
    let waiting = parts.saturating_sub(reports.len());
    let Some(within) = first_answer_within(id) else {
        return running_health(reports, parts);
    };
    if waiting == 0 {
        return running_health(reports, parts);
    }
    if waited >= within {
        // The parts that never answered are the devices no report is about, named when that is
        // known (one part per device).
        let own = format!("{}-", id.replace('_', "-"));
        let mut unheard: Vec<String> = names
            .iter()
            .map(|(slug, _)| format!("{own}{slug}"))
            .filter(|adapter| !reports.iter().any(|report| &report.adapter == adapter))
            .collect();
        if unheard.len() != waiting {
            unheard = vec![id.to_string(); waiting];
        }
        let mut all = reports.to_vec();
        all.extend(unheard.into_iter().map(|adapter| HealthReport::disconnected(adapter, "timed out waiting for its first answer")));
        return running_health(&all, parts);
    }
    let answered = reports
        .iter()
        .any(|report| report.status != HealthStatus::Disconnected);
    if !answered {
        return IntegrationPhase::Starting;
    }
    match running_health(reports, parts) {
        IntegrationPhase::Running => IntegrationPhase::Degraded {
            message: format!(
                "{waiting} of {parts} devices {} not answered yet",
                if waiting == 1 { "has" } else { "have" }
            ),
        },
        phase => phase,
    }
}

/// Retry schedule: 5s, 10s, 20s, ... capped at 5 minutes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            next: BACKOFF_INITIAL,
        }
    }
}

impl Backoff {
    /// Returns the delay before the next attempt and doubles the following one.
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = self.next.saturating_mul(2).min(BACKOFF_MAX);
        delay
    }

    /// Starts over at the initial delay after a healthy run.
    pub fn reset(&mut self) {
        self.next = BACKOFF_INITIAL;
    }
}

/// Every built-in integration id in startup order.
pub const INTEGRATION_IDS: &[&str] = BuiltinIntegration::IDS;

pub fn static_id(id: &str) -> Option<&'static str> {
    BuiltinIntegration::parse(id).map(BuiltinIntegration::id)
}

/// The name people see, with the id itself as a fallback for unknown integrations.
pub fn display_name(id: &str) -> &str {
    if let Some(driver) = BuiltinIntegration::parse(id) {
        return driver.display_name();
    }
    SOFT_HUB_PARTS.iter().find(|part| part.0 == id).map_or(id, |part| part.1)
}

/// The hub's own parts that may fail without stopping the hub, as `(id, name, what stops
/// working, the setting to check)`. They are listed on the status board only when they fail.
pub const SOFT_HUB_PARTS: &[(&str, &str, &str, &str)] = &[
    ("recorder", "Activity history", "Activity is not being recorded", "[recorder] db_path"),
    ("flows", "Routines", "Routines are not running", "the [flows] section"),
    ("clock", "Clock", "Timed routines are not running", "the [clock] schedules"),
    ("vault", "Vault", "The vault will not open at the next start", "the hub's vault.key file"),
];

/// One sentence for a soft hub part that could not start or stopped: what no longer
/// works, why, and what to check.
pub fn hub_part_problem(id: &str, raw: &str) -> String {
    let (effect, setting) = SOFT_HUB_PARTS
        .iter()
        .find(|(part, _, _, _)| *part == id)
        .map_or(("It stopped working", "wrath.toml"), |(_, _, effect, setting)| (*effect, *setting));
    format!(
        "{effect}: {}. Check {setting}, then restart the hub",
        lowercase_first(&plain_failure(raw))
    )
}

/// Turns an internal error chain into one sentence a person can act on.
///
/// Error chains from the integration crates nest wrappers such as
/// `adapter 'hue' failed: adapter error: failed to bind ...`. Those wrappers are
/// developer vocabulary, so they are stripped; a known cause (connection refused,
/// timeout, DNS, permissions, missing file, an address outside the home network) is
/// rephrased. Anything else keeps the innermost message with a capital first letter,
/// unless it still reads like the hub's internals ([`reads_internal`]): then it becomes
/// [`UNREADABLE_FAILURE`] and the detail stays in the debug log.
pub fn plain_failure(raw: &str) -> String {
    let inner = strip_wrappers(raw);
    // Messages the hub wrote itself already name the setting; keep them whole.
    if inner.contains("(set in [") {
        return capitalise(inner);
    }

    let lower = raw.to_ascii_lowercase();
    let known = [
        // The hub had no sign-in it could use for the request: missing, expired, or refused
        // when it was renewed. Nothing was sent.
        ("unifi console refused the credential", "The UniFi console refused the saved sign-in. Check its permissions and update the sign-in"),
        ("unifi console certificate is not pinned", "The UniFi console needs a trusted certificate. Add it from the app or set pinned_ca_pem in [unifi]"),
        ("unifi console certificate was rejected", "The UniFi console's certificate may have changed. Verify its address and certificate before adding it again or updating pinned_ca_pem"),
        ("auth_unavailable", AUTH_UNAVAILABLE_FAILURE),
        ("host credential unavailable", AUTH_UNAVAILABLE_FAILURE),
        // Something answered, but with an HTTP status this kind of device never gives.
        ("unexpected status 401", "The device refused the saved sign-in"),
        ("unexpected status 403", "The device refused the saved sign-in"),
        ("unexpected status 404", WRONG_KIND_FAILURE),
        ("unexpected status 5", "The device answered with an error of its own. Check that it is working, or restart it"),
        ("unexpected status", WRONG_KIND_FAILURE),
        ("connection refused", "Could not connect: nothing is answering at that address"),
        ("could not open a tcp connection", "Could not connect: the device did not answer"),
        ("transport disconnected", "The device closed the connection. Check that it is on and working"),
        ("timed out", "Could not connect: the device did not answer in time"),
        ("timeout", "Could not connect: the device did not answer in time"),
        ("did not become ready", "Could not connect: the device did not answer in time"),
        ("no device answered", "Could not connect: the device did not answer"),
        ("no route to host", "Could not connect: that address cannot be reached from this network"),
        ("network is unreachable", "Could not connect: that address cannot be reached from this network"),
        ("host is down", "Could not connect: that address cannot be reached from this network"),
        ("failed to lookup address", "Could not connect: the device name could not be found on the network"),
        ("name or service not known", "Could not connect: the device name could not be found on the network"),
        ("nodename nor servname", "Could not connect: the device name could not be found on the network"),
        ("connection reset", "The device closed the connection. Check that it is on and working"),
        ("broken pipe", "The device closed the connection. Check that it is on and working"),
        // A saved key may only go to devices on the home network; an address outside it
        // (including the documentation ranges) is refused before anything is sent.
        ("exfiltration triangle", ADDRESS_NOT_LOCAL_FAILURE),
        ("os error 13", "Permission denied while opening a file or device"),
        ("no such file or directory", "A file or device it needs does not exist"),
        ("not found in vault", "A saved sign-in it needs is missing from the vault"),
        ("certificate", "The device's security certificate was not accepted"),
        ("address already in use", "Its network port is already in use by another program"),
        ("unauthorized", "The device refused the saved sign-in"),
        ("403 forbidden", "The device refused the saved sign-in"),
        ("holds no sealed", MISSING_SAVED_KEY_FAILURE),
        ("credentials_unavailable", MISSING_SAVED_KEY_FAILURE),
        ("credential could not be resolved", MISSING_SAVED_KEY_FAILURE),
        ("error sending request", "Could not reach the device: the request to it failed"),
    ];
    for (needle, sentence) in known {
        if lower.contains(needle) {
            return sentence.to_string();
        }
    }
    if inner.is_empty() {
        return "Stopped working for an unknown reason".to_string();
    }
    if reads_internal(inner) {
        return UNREADABLE_FAILURE.to_string();
    }
    capitalise(inner)
}

/// Shown for a key-carrying integration pointed at an address outside the home network.
pub const ADDRESS_NOT_LOCAL_FAILURE: &str =
    "Its address is not on your home network, so the hub will not send its saved key there. Use the device's address on your home network, like 192.168.1.20";

/// Shown when something answered at the address, but not as the device would.
pub const WRONG_KIND_FAILURE: &str =
    "Something answered at that address, but not the way this kind of device does. Check the address in the integration's settings";

/// Shown when the hub has no sign-in it can use: it is missing, has expired, or was refused
/// when the hub tried to renew it.
pub const AUTH_UNAVAILABLE_FAILURE: &str =
    "The saved sign-in is missing or has expired, so nothing was sent. Sign in again, then restart the integration";

/// [`AUTH_UNAVAILABLE_FAILURE`] for Genie Aladdin Connect, whose sign-in is a Genie account.
pub const GENIE_SIGN_IN_FAILURE: &str =
    "The Genie sign-in expired or is missing, so nothing was sent; sign in again with wrathd vault seal-oauth, as the Genie Aladdin Connect guide shows";

/// Shown when a password or key an integration needs is not in the hub's vault.
pub const MISSING_SAVED_KEY_FAILURE: &str =
    "A password or key it needs is not in the hub's vault. Enter it again in the integration's settings, or, when it is set in wrath.toml, save it with `wrathd vault seal-secret`";

/// Shown when a failure only has internal wording to offer.
pub const UNREADABLE_FAILURE: &str =
    "Could not start with these settings. Check them, then try again; the hub's debug log has the details";

/// Words that belong to the hub's internals, never to a message for people.
const INTERNAL_WORDS: &[&str] = &[
    "adapter", "adapters", "manifest", "exfiltration", "egress", "principal", "principals",
    "grant", "grants", "schema", "schemas", "kernel", "supervisor", "eventbus", "bus",
    "owned_prefix", "sandbox", "capability", "capabilities", "thing", "things", "path",
    "paths", "glob", "invariant", "flow", "flows", "daemon", "serde", "localonly", "unwrap",
    "panicked",
];

/// Shapes of Debug formatting and internal references.
const INTERNAL_SHAPES: &[&str] = &[
    "secret://", "secret handle", "vault handle", "some(", "{", "}", "::", "deserializ",
];

/// `true` when `message` still uses the hub's internal vocabulary or Debug formatting.
pub fn reads_internal(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    INTERNAL_SHAPES.iter().any(|shape| lower.contains(shape))
        || lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| INTERNAL_WORDS.contains(&word))
}

fn strip_wrappers(raw: &str) -> &str {
    let mut rest = raw.trim();
    loop {
        let before = rest;
        for prefix in [
            "startup failed: ",
            "configuration error: ",
            "core error: ",
            "adapter error: ",
            "i/o error: ",
            "i/o: ",
            "io error: ",
            "transport error: ",
            "runtime error: ",
            "algebra error: ",
            // How an SDK integration's readiness carries the reason it stopped with.
            "protocol error: ",
        ] {
            if rest.len() >= prefix.len() && rest[..prefix.len()].eq_ignore_ascii_case(prefix) {
                rest = &rest[prefix.len()..];
            }
        }
        if let Some(after) = rest.strip_prefix("adapter '") {
            if let Some(idx) = after.find("' failed: ") {
                rest = &after[idx + "' failed: ".len()..];
            }
        }
        if rest == before {
            break;
        }
    }
    rest.trim().trim_end_matches('.')
}

fn capitalise(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `30s`, `2m`, `5m`, `1m 30s`.
pub fn human_duration(duration: Duration) -> String {
    // Round up so a retry 4.9s away reads "5s", never "4s" or "0s".
    let secs = duration.as_secs() + u64::from(duration.subsec_nanos() > 0);
    if secs < 60 {
        return format!("{secs}s");
    }
    let (minutes, seconds) = (secs / 60, secs % 60);
    if seconds == 0 {
        format!("{minutes}m")
    } else {
        format!("{minutes}m {seconds}s")
    }
}

fn lowercase_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => {
            let mut out: String = first.to_lowercase().collect();
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_from_five_seconds_and_caps_at_five_minutes() {
        let mut backoff = Backoff::default();
        let delays: Vec<u64> = (0..9).map(|_| backoff.next_delay().as_secs()).collect();
        assert_eq!(delays, vec![5, 10, 20, 40, 80, 160, 300, 300, 300]);
        backoff.reset();
        assert_eq!(backoff.next_delay(), BACKOFF_INITIAL);
    }

    #[test]
    fn every_builtin_integration_has_a_human_display_name() {
        for id in INTEGRATION_IDS {
            let name = display_name(id);
            assert_ne!(name, *id, "integration '{id}' needs a display name");
            assert!(
                name.chars().next().is_some_and(char::is_uppercase),
                "display name '{name}' must start with a capital"
            );
            assert!(!name.contains("adapter") && !name.contains("Adapter"));
        }
        assert_eq!(display_name("hue"), "Philips Hue");
        assert_eq!(display_name("ha_bridge"), "Home Assistant");
        assert_eq!(display_name("something-new"), "something-new");
    }

    #[test]
    fn integration_ids_are_unique_valid_path_segments() {
        let mut seen = std::collections::BTreeSet::new();
        for id in INTEGRATION_IDS {
            assert!(seen.insert(*id), "duplicate integration id '{id}'");
            assert!(id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit()));
        }
    }

    #[test]
    fn status_payload_matches_the_wire_contract() {
        let mut status = IntegrationStatus::starting("hue", 1_000);
        let json = serde_json::to_value(&status).expect("serializes");
        assert_eq!(
            json,
            serde_json::json!({
                "id": "hue",
                "name": "Philips Hue",
                "state": "starting",
                "since_ms": 1000
            })
        );

        status.transition(
            IntegrationPhase::Retrying {
                message: "Could not reach the bridge at 192.0.2.5".to_string(),
                retry_at_ms: 31_000,
            },
            1_000,
        );
        let json = serde_json::to_value(&status).expect("serializes");
        assert_eq!(json["state"], "retrying");
        assert_eq!(json["message"], "Could not reach the bridge at 192.0.2.5");
        assert_eq!(json["retry_at_ms"], 31_000);
        assert_eq!(json["since_ms"], 1_000);
    }

    #[test]
    fn only_retries_have_deadlines_and_complete_failures_are_required() {
        use serde_json::json;
        for state in ["running", "starting", "stopped"] {
            let status: IntegrationStatus = serde_json::from_value(json!({
                "id": "mqtt", "name": "MQTT", "since_ms": 1, "state": state,
                "message": "old error", "retry_at_ms": 5
            })).unwrap();
            assert_eq!(serde_json::to_value(status).unwrap(), json!({
                "id": "mqtt", "name": "MQTT", "since_ms": 1, "state": state
            }));
        }
        let retry = json!({
            "id": "mqtt", "name": "MQTT", "since_ms": 1, "state": "retrying",
            "message": "offline", "retry_at_ms": 5
        });
        let status: IntegrationStatus = serde_json::from_value(retry.clone()).unwrap();
        assert_eq!(serde_json::to_value(status).unwrap(), retry);
        for field in ["message", "retry_at_ms"] {
            let mut incomplete = retry.clone();
            incomplete.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<IntegrationStatus>(incomplete).is_err());
        }
    }

    #[test]
    fn partial_health_and_watch_only_survive_the_protocol_round_trip() {
        let mut status = IntegrationStatus::starting("mqtt", 1);
        for phase in [
            IntegrationPhase::Degraded { message: "One device is offline".into() },
            IntegrationPhase::WatchOnly,
            IntegrationPhase::Failed { message: "Missing settings".into() },
        ] {
            status.transition(phase, 2);
            let wire = serde_json::to_value(&status).unwrap();
            assert!(wire.get("retry_at_ms").is_none());
            assert_eq!(wire["message"].as_str(), status.message());
            assert_eq!(serde_json::from_value::<IntegrationStatus>(wire).unwrap(), status);
        }
    }

    #[test]
    fn transition_keeps_since_when_the_state_does_not_change() {
        let mut status = IntegrationStatus::starting("mqtt", 10);
        status.transition(IntegrationPhase::Running, 20);
        assert_eq!(status.since_ms, 20);
        status.transition(IntegrationPhase::Running, 30);
        assert_eq!(status.since_ms, 20);
        status.transition(IntegrationPhase::Retrying { message: "Offline".into(), retry_at_ms: 99 }, 40);
        assert_eq!(status.since_ms, 40);
        status.transition(IntegrationPhase::Running, 50);
        assert_eq!(status.retry_at_ms(), None);
        assert_eq!(status.message(), None);
    }

    #[test]
    fn problem_line_reads_like_the_banner() {
        let mut status = IntegrationStatus::starting("hue", 0);
        status.transition(
            IntegrationPhase::Retrying {
                message: "Could not reach the bridge at 192.0.2.5".to_string(),
                retry_at_ms: 30_000,
            },
            0,
        );
        assert_eq!(
            status.problem_line(0).as_deref(),
            Some("hue: could not reach the bridge at 192.0.2.5 (retrying in 30s)")
        );
        status.transition(IntegrationPhase::Running, 1);
        assert_eq!(status.problem_line(1), None);
    }

    #[test]
    fn plain_failure_strips_developer_wrappers() {
        assert_eq!(
            plain_failure("adapter 'notify' failed: notify secret handle 'secret://x' not found in Vault"),
            "A saved sign-in it needs is missing from the vault"
        );
        assert_eq!(
            plain_failure("I/O: Connection refused (os error 61)"),
            "Could not connect: nothing is answering at that address"
        );
        assert_eq!(
            plain_failure("adapter 'shelly' failed: adapter error: unsupported shelly family 'x'"),
            "Unsupported shelly family 'x'"
        );
        assert_eq!(plain_failure("   "), "Stopped working for an unknown reason");
        assert_eq!(
            plain_failure("startup failed: cannot read /x/ca.pem (set in [lutron] ca_cert_path): it does not exist"),
            "Cannot read /x/ca.pem (set in [lutron] ca_cert_path): it does not exist"
        );
    }

    #[test]
    fn internal_wording_never_reaches_people() {
        // A Hue bridge at an address outside the home network.
        assert_eq!(
            plain_failure("adapter 'hue' failed: Manifest error: exfiltration triangle violation: direct secret 'hue_application_key' cannot be combined with internet egress 'LocalOnly { cidrs: [\"192.0.2.11/32\"] }'"),
            ADDRESS_NOT_LOCAL_FAILURE
        );
        assert_eq!(
            plain_failure("core error: permission denied: path '/x' is outside adapter owned_prefix '/y'"),
            UNREADABLE_FAILURE
        );
        assert_eq!(
            plain_failure("adapter error: operation timed out: http request failed"),
            "Could not connect: the device did not answer in time"
        );
        assert_eq!(plain_failure("Network timeout"), "Could not connect: the device did not answer in time");
        assert!(!reads_internal("Nothing is answering, something is off"));
        assert!(reads_internal("bad Thing at path /x"));
    }

    /// Every error message the integration crates, the core and the hub can produce, run
    /// through [`plain_failure`] the way the hub does, must read as a plain sentence.
    #[test]
    fn every_error_message_in_the_workspace_becomes_plain_words() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut sources = Vec::new();
        for entry in std::fs::read_dir(&crates).expect("crates folder") {
            let dir = entry.expect("entry").path();
            let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
            if name.starts_with("wrath-adapter") || name == "wrath-core" || name == "wrath-daemon" {
                collect_rs(&dir.join("src"), &mut sources);
            }
        }
        let mut messages = Vec::new();
        for file in &sources {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            let mut rest = text.as_str();
            while let Some(at) = rest.find("#[error(") {
                rest = &rest[at + 8..];
                let Some(open) = rest.find('"') else { break };
                let body = &rest[open + 1..];
                let mut end = 0;
                let bytes = body.as_bytes();
                while end < bytes.len() && !(bytes[end] == b'"' && (end == 0 || bytes[end - 1] != b'\\')) {
                    end += 1;
                }
                messages.push(body[..end].to_string());
            }
        }
        assert!(messages.len() > 300, "found only {} error messages", messages.len());
        let banned = [
            "adapter", "manifest", "exfiltration", "egress", "principal", "kernel", "supervisor",
            "schema", "invariant", "secret://", "daemon",
        ];
        for template in messages {
            let filled = fill_placeholders(&template);
            for raw in [filled.clone(), format!("adapter 'x' failed: adapter error: {filled}")] {
                let plain = plain_failure(&raw);
                let lower = plain.to_ascii_lowercase();
                for word in banned {
                    assert!(!lower.contains(word), "{template:?} reads as {plain:?}");
                }
                assert!(!plain.contains('\u{2014}') && !plain.contains('\u{00B7}'), "{plain:?}");
                assert!(!plain.contains('{') && !plain.contains("::"), "{plain:?}");
            }
        }
    }

    fn collect_rs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    /// `{0}`, `{name}` and `{name:?}` become a neutral word, like a real value would.
    fn fill_placeholders(template: &str) -> String {
        let mut out = String::new();
        let mut depth = 0;
        for c in template.chars() {
            match c {
                '{' => {
                    depth += 1;
                    if depth == 1 {
                        out.push_str("value");
                    }
                }
                '}' if depth > 0 => depth -= 1,
                _ if depth == 0 => out.push(c),
                _ => {}
            }
        }
        out
    }

    #[test]
    fn a_soft_hub_part_problem_says_what_stopped_and_what_to_check() {
        assert_eq!(
            hub_part_problem("recorder", "adapter 'recorder' failed: I/O: Permission denied (os error 13)"),
            "Activity is not being recorded: permission denied while opening a file or device. Check [recorder] db_path, then restart the hub"
        );
        assert!(hub_part_problem("flows", "x").starts_with("Routines are not running: "));
        for (id, _, _, _) in SOFT_HUB_PARTS {
            assert!(!INTEGRATION_IDS.contains(id), "{id} is a hub part, not an integration");
            assert_ne!(display_name(id), *id);
        }
    }

    #[test]
    fn a_device_that_does_not_answer_is_named_as_typed_with_what_to_check() {
        use wrath_adapter_sdk::names::TypedNames;
        use wrath_adapter_sdk::HealthReport;
        let names = TypedNames::new([
            ("cafe-strip".to_string(), "Café Strip".to_string()),
            ("hall-plug".to_string(), "Hall plug".to_string()),
        ]);
        let soon = Duration::from_secs(1);
        let strip = HealthReport::disconnected("ev-cafe-strip", "I/O: Connection refused (os error 61)");
        let plug = HealthReport::disconnected("ev-hall-plug", "operation timed out");
        let up = HealthReport::running("ev-hall-plug");

        let phase = integration_health_named("ev", &[strip.clone(), up], 2, soon, &names, 1);
        assert_eq!(phase.state(), IntegrationState::Running);
        assert_eq!(
            phase.message(),
            Some("Café Strip is not answering: check that it is switched on and connected to the network, and that its address in the integration's settings is right")
        );
        let phase = integration_health_named("ev", &[strip.clone(), plug], 2, soon, &names, 1);
        assert_eq!(phase.state(), IntegrationState::Retrying);
        assert_eq!(
            phase.message(),
            Some("Café Strip and Hall plug are not answering: check that they are switched on and connected to the network, and that their addresses in the integration's settings are right")
        );
        // A device that answered as something else is named in what it says.
        let otherwise = HealthReport::degraded(
            "ev-cafe-strip",
            "It answered as a bulb, not a plug or switch: change its type to Bulb in the integration's settings",
        );
        let phase = integration_health_named("ev", &[otherwise], 1, soon, &names, 1);
        assert_eq!(
            phase.message(),
            Some("Café Strip answered as a bulb, not a plug or switch: change its type to Bulb in the integration's settings")
        );
        // A part of an integration whose devices share one, with one device, is that device.
        let one = TypedNames::new([("bedroom-tv".to_string(), "Bedroom TV".to_string())]);
        let tv = HealthReport::disconnected("tv", "error sending request for url");
        let phase = integration_health_named("tv", &[tv], 1, soon, &one, 1);
        assert!(phase.message().is_some_and(|m| m.starts_with("Bedroom TV is not answering: check")), "{phase:?}");
        // A part every device shares that reaches none of them names them all.
        let lights = HealthReport::disconnected("ble", "no device answered");
        let phase = integration_health_named("ble", &[lights], 1, soon, &names, 1);
        assert!(phase.message().is_some_and(|m| m.starts_with("Café Strip and Hall plug are not answering: check")), "{phase:?}");
        // A device that never answered within its time is named too.
        let late = Duration::from_secs(60);
        let phase = integration_health_named("ev", &[], 2, late, &names, 1);
        assert_eq!(
            phase.message(),
            Some("Café Strip and Hall plug are not answering: check that they are switched on and connected to the network, and that their addresses in the integration's settings are right")
        );
        // An integration that could not start because its devices did not answer names them.
        assert_eq!(
            named_failure("ev", "adapter 'ev' did not become ready within 10s", &one),
            "Bedroom TV is not answering: check that it is switched on and connected to the network, and that its address in the integration's settings is right"
        );
        assert_eq!(named_failure("ev", "401 Unauthorized", &one), "The device refused the saved sign-in");
        // A wrong password is not a device that does not answer.
        let refused = HealthReport::disconnected("ev-cafe-strip", "401 Unauthorized");
        let phase = integration_health_named("ev", &[refused], 1, soon, &names, 1);
        assert_eq!(phase.message(), Some("The device refused the saved sign-in"));
    }

    #[test]
    fn health_reported_by_the_integration_decides_whether_it_works() {
        use wrath_adapter_sdk::HealthReport;
        assert_eq!(running_health(&[], 2, 1), IntegrationPhase::Running);
        let up = HealthReport::running("a");
        let down = HealthReport::disconnected("b", "I/O: Connection refused (os error 61)");
        assert_eq!(
            running_health(std::slice::from_ref(&down), 1, 1),
            IntegrationPhase::Retrying {
                message: "Could not connect: nothing is answering at that address".to_string(),
                retry_at_ms: 1,
            }
        );
        let both = [down.clone(), HealthReport::disconnected("c", "timed out").with_retry_at_ms(9)];
        let phase = running_health(&both, 2, 1);
        assert_eq!(phase.state(), IntegrationState::Retrying);
        assert_eq!(phase.message(), Some("Could not connect: nothing is answering at that address"));
        assert_eq!(phase.retry_at_ms(), Some(9));
        let phase = running_health(&[up.clone(), down.clone()], 2, 1);
        assert_eq!(phase.state(), IntegrationState::Running);
        assert_eq!(
            phase.message(),
            Some("1 of 2 devices is not answering: could not connect: nothing is answering at that address")
        );
        // One part has not reported yet: it counts as working.
        assert_eq!(running_health(&[down], 2, 1).state(), IntegrationState::Running);
        let degraded = HealthReport::degraded("a", "Some lights are not answering");
        assert_eq!(
            running_health(&[degraded], 1, 1),
            IntegrationPhase::Degraded { message: "Some lights are not answering".into() }
        );
        assert_eq!(running_health(&[up], 1, 1), IntegrationPhase::Running);
    }

    #[test]
    fn a_missing_saved_key_or_a_failed_request_reads_plainly_and_says_what_to_do() {
        for raw in [
            "adapter 'meross' failed: handler error (credentials_unavailable): the declared secret handle holds no sealed Meross device key",
            "The declared alarm user pin_secret_handle holds no sealed PIN",
            "The declared access_code_handle holds no sealed access code",
            "Unifi credential could not be resolved",
        ] {
            let plain = plain_failure(raw);
            assert_eq!(plain, MISSING_SAVED_KEY_FAILURE, "{raw}");
        }
        for raw in [
            "Http transport error: error sending request",
            "adapter 'tv' failed: transport error: Http transport error: error sending request for url",
        ] {
            let plain = plain_failure(raw);
            assert_eq!(plain, "Could not reach the device: the request to it failed", "{raw}");
        }
        assert!(!reads_internal(MISSING_SAVED_KEY_FAILURE));
    }

    #[test]
    fn a_device_integration_reads_working_only_once_a_device_answered() {
        use wrath_adapter_sdk::HealthReport;
        let soon = Duration::ZERO;
        // Two cameras started, neither has answered yet: still connecting, not working.
        assert_eq!(integration_health("camera", &[], 2, soon, 1), IntegrationPhase::Starting);
        let down = HealthReport::disconnected("b", "timed out");
        let phase = integration_health("camera", std::slice::from_ref(&down), 2, soon, 1);
        assert_eq!(phase.state(), IntegrationState::Starting, "one camera down, the other not heard from");
        // One answered, one not yet: working, and it says what it is waiting for.
        let up = HealthReport::running("a");
        assert_eq!(
            integration_health("camera", std::slice::from_ref(&up), 2, soon, 1),
            IntegrationPhase::Degraded {
                message: "1 of 2 devices has not answered yet".to_string(),
            }
        );
        assert_eq!(integration_health("camera", &[up.clone(), up], 2, soon, 1), IntegrationPhase::Running);
        for id in DEVICE_LIST_INTEGRATIONS {
            assert_eq!(integration_health(id, &[], 1, soon, 1).state(), IntegrationState::Starting, "{id}");
        }
        // An integration that reaches nothing reads as working once started.
        assert_eq!(integration_health("helpers", &[], 1, soon, 1).state(), IntegrationState::Running);
    }

    #[test]
    fn an_answer_that_is_not_the_devices_reads_plainly() {
        let raw = "adapter 'shelly' failed: algebra error: unexpected status 404: Shelly.GetStatus returned HTTP 404";
        let plain = plain_failure(raw);
        assert_eq!(
            plain,
            "Something answered at that address, but not the way this kind of device does. Check the address in the integration's settings"
        );
        let refused = plain_failure("algebra error: unexpected status 401: Shelly.GetStatus returned HTTP 401");
        assert_eq!(refused, "The device refused the saved sign-in");
        let broken = plain_failure("algebra error: unexpected status 500: Shelly RPC returned HTTP 500");
        assert_eq!(broken, "The device answered with an error of its own. Check that it is working, or restart it");
    }

    #[test]
    fn a_broker_or_a_server_is_never_called_the_device() {
        use wrath_adapter_sdk::HealthReport;
        let down = HealthReport::disconnected("mqtt", "timed out");
        let phase = integration_health("mqtt", &[down], 1, Duration::ZERO, 1);
        assert_eq!(phase.message(), Some("Could not connect: the MQTT broker did not answer in time"));
        assert_eq!(
            named_failure("mqtt", "Connection refused (os error 61)", &Default::default()),
            "Could not connect: nothing is answering at the MQTT broker's address"
        );
        assert_eq!(
            named_failure("ha_bridge", "timed out", &Default::default()),
            "Could not connect: Home Assistant did not answer in time"
        );
        // A device integration still says the device.
        assert_eq!(
            named_failure("ev", "timed out", &Default::default()),
            "Could not connect: the device did not answer in time"
        );
    }

    #[test]
    fn a_device_that_cannot_be_reached_over_tcp_reads_plainly() {
        let plain = plain_failure(
            "Transport disconnected: could not open a TCP connection to '10.255.255.23' on port 6053",
        );
        assert_eq!(plain, "Could not connect: the device did not answer");
        assert!(!plain.contains("10.255.255.23") && !plain.contains("TCP"), "{plain}");
    }

    #[test]
    fn an_integration_nothing_answers_reads_as_not_answering_within_its_own_time() {
        use wrath_adapter_sdk::HealthReport;
        for id in INTEGRATION_IDS {
            let Some(within) = first_answer_within(id) else {
                continue;
            };
            // Right after it started, it has not answered yet: never "running".
            assert_eq!(integration_health(id, &[], 1, Duration::ZERO, 1), IntegrationPhase::Starting, "{id}");
            // Its own time has passed and nothing answered: not answering, in plain words.
            let phase = integration_health(id, &[], 1, within, 1);
            assert_eq!(phase.state(), IntegrationState::Retrying, "{id}");
            let expected = in_words_of(id, "Could not connect: the device did not answer in time");
            assert_eq!(phase.message(), Some(expected.as_str()), "{id}");
        }
        // One of two devices answered and the other never did: says so once the time is up.
        let up = HealthReport::running("a");
        let within = first_answer_within("ev").expect("ev reaches devices");
        let phase = integration_health("ev", std::slice::from_ref(&up), 2, within, 1);
        assert_eq!(phase.state(), IntegrationState::Running);
        assert!(phase.message().is_some_and(|m| m.starts_with("1 of 2 devices is not answering")));
    }

    #[test]
    fn human_durations_are_short() {
        assert_eq!(human_duration(Duration::from_secs(5)), "5s");
        assert_eq!(human_duration(Duration::from_millis(400)), "1s");
        assert_eq!(human_duration(Duration::from_millis(4_900)), "5s");
        assert_eq!(human_duration(Duration::ZERO), "0s");
        assert_eq!(human_duration(Duration::from_secs(120)), "2m");
        assert_eq!(human_duration(Duration::from_secs(90)), "1m 30s");
    }

    /// A sign-in the hub cannot use (missing, expired or refused when it was renewed) says so in
    /// plain words, and for Genie Aladdin Connect names the Genie sign-in.
    #[test]
    fn a_missing_or_expired_sign_in_says_to_sign_in_again() {
        let raw = "adapter 'aladdin' failed: handler error (auth_unavailable): host credential unavailable for outbound request";
        assert_eq!(plain_failure(raw), AUTH_UNAVAILABLE_FAILURE);
        assert_eq!(plain_failure("auth_unavailable"), AUTH_UNAVAILABLE_FAILURE);
        let said = named_failure("aladdin", raw, &Default::default());
        assert_eq!(said, GENIE_SIGN_IN_FAILURE);
        assert!(said.contains("Genie sign-in") && said.contains("sign in again"), "{said}");
        // Another integration keeps the general sentence.
        assert_eq!(named_failure("nest", raw, &Default::default()), AUTH_UNAVAILABLE_FAILURE);
        assert!(!reads_internal(AUTH_UNAVAILABLE_FAILURE));
        assert!(!reads_internal(GENIE_SIGN_IN_FAILURE));
    }
}
