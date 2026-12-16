//! Cross-platform `/v1/*` HTTP + SSE transport for Wrath.
//!
//! - Native: `ureq` on background worker threads via `rune::task::spawn`, delivering results
//!   onto the UI thread through `AppHandle::update`.
//! - Web (`wasm32`): browser `fetch` + `ReadableStream` SSE reader in `spawn_local`,
//!   delivering results through `AppHandle::update`.
//!
//! Every failure is classified into a [`HubError`] here and put into words by
//! [`crate::hub_error::describe`]; no status code, URL or OS error text reaches a person.

use std::fmt;

use rune::AppHandle;
use serde_json::Value;

use crate::connection::{DEFAULT_HUB_URL, display_host};
use crate::hub_error::{HubError, classify_status, describe};
use crate::integrations::HubInfo;
use crate::manage::wire::AdminFailure;
use crate::manage::{AdminCall, AdminOp, ManageMsg};
use crate::protocol::{
    ApprovalDecisionRequest, ApprovalDecisionResponse, GrantsResponse, HealthResponse,
    PathsResponse, RequestResponse, SchemasResponse, SubmitRequestBody, is_safe_path_segment,
};
use crate::sse::SseMessage;
use crate::state::{Effect, Msg, State};

/// Encoded SSE subscription query string for `GET /v1/events`.
const SSE_QUERY: &str = "path_glob=%2F**&schema=*&include_retained=true";

/// The hub to talk to: its address and access token.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionConfig {
    pub base_url: String,
    pub token: Option<String>,
}

impl fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_HUB_URL.to_owned(),
            token: None,
        }
    }
}

impl ConnectionConfig {
    pub fn host_label(&self) -> &str {
        display_host(&self.base_url)
    }

    /// One sentence for a failed request against this hub.
    fn sentence(&self, err: &HubError) -> String {
        describe(err, self.host_label()).sentence()
    }
}

/// Snapshot fetched from `/v1/health`, `/v1/paths`, `/v1/schemas`, and `/v1/grants`.
#[derive(Debug, Clone)]
pub struct ServerSnapshot {
    pub health: HealthResponse,
    pub paths: PathsResponse,
    pub schemas: SchemasResponse,
    pub grants: GrantsResponse,
}

/// Executes a batch of side effects produced by the pure state machine.
pub fn run_effects(
    handle: Option<&AppHandle<State>>,
    config: &ConnectionConfig,
    effects: Vec<Effect>,
) {
    let Some(handle) = handle else { return };
    for effect in effects {
        match effect {
            Effect::Bootstrap => {
                spawn_bootstrap(handle.clone(), config.clone());
            }
            Effect::StartSse => {
                spawn_sse(handle.clone(), config.clone());
            }
            Effect::SendRequest { body, rollback } => {
                spawn_request(handle.clone(), config.clone(), body, rollback);
            }
            Effect::SendManagementRequest { body } => {
                spawn_management_request(handle.clone(), config.clone(), body);
            }
            Effect::SubmitApproval { approval_id, body } => {
                spawn_approval(handle.clone(), config.clone(), approval_id, body);
            }
            Effect::ScheduleReconnect {
                delay_ms,
                generation,
            } => {
                schedule_reconnect(handle.clone(), delay_ms, generation);
            }
            Effect::LoadApprovals => spawn_load_approvals(handle.clone(), config.clone()),
            Effect::ScheduleClock { delay_ms } => schedule_clock(handle.clone(), delay_ms),
            Effect::SaveConnection(saved) => {
                // A failed save only means the next launch asks again; nothing to show now.
                let _ = crate::store::save(&saved);
            }
            Effect::ForgetConnection => crate::store::forget(),
            Effect::SavePreferences(prefs) => {
                // A failed save only means the next launch starts in the default unit.
                let _ = crate::store::save_preferences(&prefs);
            }
            Effect::Admin(call) => spawn_admin(handle.clone(), config.clone(), call),
            Effect::LoadStatistics { path, bucket, metric, generation } => {
                #[cfg(not(target_arch = "wasm32"))]
                let now = chrono::Utc::now().timestamp_millis() as u64;
                #[cfg(target_arch = "wasm32")]
                let now = js_sys::Date::now() as u64;
                let body = statistics_body(&path, bucket, metric, now);
                spawn_statistics(handle.clone(), config.clone(), path, body, generation);
            }
            Effect::LoadCameraSnapshot { path, device_id, generation } => {
                if is_safe_path_segment(&device_id) {
                    let url = format!("{}/v1/devices/{device_id}/snapshot", config.base_url.trim_end_matches('/'));
                    spawn_camera(handle.clone(), config.clone(), path, url, generation);
                } else {
                    deliver_still(handle, path, generation, None);
                }
            }
            Effect::LoadErrorLogs { generation } => {
                spawn_error_logs(
                    handle.clone(),
                    config.clone(),
                    ErrorLogsCall::Load,
                    generation,
                );
            }
            Effect::SetErrorLogsEnabled {
                enabled,
                generation,
            } => {
                spawn_error_logs(
                    handle.clone(),
                    config.clone(),
                    ErrorLogsCall::SetEnabled(enabled),
                    generation,
                );
            }
            Effect::ClearErrorLogs { generation } => {
                spawn_error_logs(
                    handle.clone(),
                    config.clone(),
                    ErrorLogsCall::Clear,
                    generation,
                );
            }
            // The web build never looks at the computer it runs on.
            #[cfg(not(target_arch = "wasm32"))]
            Effect::FindLocalHub => native::spawn_find_local_hub(handle.clone()),
            #[cfg(not(target_arch = "wasm32"))]
            Effect::ConnectLocalHub => native::spawn_connect_local_hub(handle.clone()),
            #[cfg(target_arch = "wasm32")]
            Effect::FindLocalHub | Effect::ConnectLocalHub => {}
        }
    }
}

const MAX_STILL: usize = 4 * 1024 * 1024;

fn statistics_body(path: &str, bucket: &str, metric: Option<&str>, now: u64) -> Value {
    let (step, count) = crate::devices::history::resolution(bucket);
    // The API selects bucket starts in a half-open window. Include the current bucket.
    let from = (now / step).saturating_sub(count as u64 - 1) * step;
    let stamp = |ms| {
        let (y, m, d) = crate::activity::today(ms, 0);
        let hour = ms / 3_600_000 % 24;
        format!("{y:04}-{m:02}-{d:02}T{hour:02}:00:00Z")
    };
    serde_json::json!({"path":path, "bucket":bucket, "metric":metric,
        "from":stamp(from), "to":stamp(from + step * count as u64)})
}

fn statistics_answer(path: String, generation: u64, result: Result<crate::devices::history::Statistics, HubError>) -> Msg {
    match result {
        Ok(result) if result.path == path => Msg::StatisticsLoaded { generation, result },
        _ => Msg::StatisticsFailed { path, generation },
    }
}

fn deliver_still(handle: &AppHandle<State>, path: String, generation: u64, bytes: Option<Vec<u8>>) {
    let image = bytes.filter(|b| b.len() <= MAX_STILL && b.starts_with(&[0xff, 0xd8, 0xff])).map(|b| {
        let wake = handle.clone();
        let cache = rune::ImageCache::new(std::sync::Arc::new(move || wake.update(|_, tx| tx.instant())));
        cache.load_scaled_with_limits(b, 960.0, 1.0,
            rune::ImageLimits::new().with_max_pixels(16_777_216).with_max_alloc(64 * 1024 * 1024))
    });
    deliver_msg(handle, Msg::CameraSnapshotLoaded { path, generation, image }, true);
}

/// Which `/v1/admin/error-logs*` call to run on native or wasm32.
#[derive(Debug, Clone, Copy)]
enum ErrorLogsCall {
    Load,
    SetEnabled(bool),
    Clear,
}

impl ErrorLogsCall {
    fn method(self) -> &'static str {
        match self {
            Self::Load => "GET",
            Self::SetEnabled(_) => "PUT",
            Self::Clear => "DELETE",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Load | Self::Clear => "/v1/admin/error-logs",
            Self::SetEnabled(_) => "/v1/admin/error-logs/settings",
        }
    }

    fn body(self) -> Option<String> {
        match self {
            Self::SetEnabled(enabled) => Some(serde_json::json!({ "enabled": enabled }).to_string()),
            Self::Load | Self::Clear => None,
        }
    }
}

fn deliver_error_logs(
    handle: &AppHandle<State>,
    config: &ConnectionConfig,
    call: ErrorLogsCall,
    generation: u64,
    result: Result<(u16, String), HubError>,
) {
    let msg = match result {
        Ok((status, text)) if (200..300).contains(&status) => match call {
            ErrorLogsCall::Load => {
                match serde_json::from_str::<crate::error_logs::ErrorLogsSnapshot>(&text) {
                    Ok(snap) => Msg::ErrorLogsLoaded {
                        snapshot: Box::new(snap),
                        generation,
                    },
                    Err(_) => Msg::ErrorLogsLoadFailed {
                        message: config.sentence(&HubError::UnexpectedReply),
                        hidden: false,
                        generation,
                    },
                }
            }
            ErrorLogsCall::SetEnabled(requested) => {
                match serde_json::from_str::<crate::error_logs::ErrorLogSettingsResponse>(&text) {
                    Ok(resp) => Msg::ErrorLogsSettingSaved {
                        enabled: resp.enabled,
                        generation,
                    },
                    Err(_) => Msg::ErrorLogsSettingSaved {
                        enabled: requested,
                        generation,
                    },
                }
            }
            ErrorLogsCall::Clear => Msg::ErrorLogsCleared { generation },
        },
        Ok((status, text)) => {
            let hidden = matches!(status, 401 | 403 | 501);
            let message = config.sentence(&classify_status(status, &text));
            match call {
                ErrorLogsCall::Load => Msg::ErrorLogsLoadFailed {
                    message,
                    hidden,
                    generation,
                },
                ErrorLogsCall::SetEnabled(_) | ErrorLogsCall::Clear => {
                    if hidden {
                        Msg::ErrorLogsLoadFailed {
                            message,
                            hidden: true,
                            generation,
                        }
                    } else {
                        Msg::ErrorLogsActionFailed {
                            message,
                            generation,
                        }
                    }
                }
            }
        }
        Err(err) => {
            let message = config.sentence(&err);
            match call {
                ErrorLogsCall::Load => Msg::ErrorLogsLoadFailed {
                    message,
                    hidden: false,
                    generation,
                },
                ErrorLogsCall::SetEnabled(_) | ErrorLogsCall::Clear => {
                    Msg::ErrorLogsActionFailed {
                        message,
                        generation,
                    }
                }
            }
        }
    };
    deliver_msg(handle, msg, false);
}

/// A refused integration call, with the hub's own sentence when it sent a readable one.
fn admin_failure(config: &ConnectionConfig, status: u16, body: &str) -> AdminFailure {
    crate::manage::wire::failure_from(status, body, || {
        config.sentence(&classify_status(status, body))
    })
}

/// Reads a successful integration answer: empty is fine (`204`), anything else must be JSON.
fn admin_body(config: &ConnectionConfig, text: &str) -> Result<Value, AdminFailure> {
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(text)
        .map_err(|_| AdminFailure::unreachable(config.sentence(&HubError::UnexpectedReply)))
}

fn deliver_admin(handle: &AppHandle<State>, op: AdminOp, result: Result<Value, AdminFailure>) {
    deliver_msg(handle, admin_answer(op, result), false);
}

/// The message a hub answer is delivered as: room answers go to the rooms state machine.
fn admin_answer(op: AdminOp, result: Result<Value, AdminFailure>) -> Msg {
    match op {
        AdminOp::Rooms(op, serial) => Msg::Rooms(crate::rooms::RoomsMsg::Answer { op, serial, result }),
        op => Msg::Manage(ManageMsg::Answer { op, result }),
    }
}

fn deliver_msg(handle: &AppHandle<State>, msg: Msg, instant: bool) {
    handle.update(move |s, tx| {
        if instant {
            tx.instant();
        }
        crate::state::dispatch(s, msg, tx);
    });
}

/// Reads `/v1/health` leniently: only reachability matters, and hubs differ in what else
/// they report there.
fn health_from(value: &Value) -> Result<HealthResponse, HubError> {
    let status = value
        .get("status")
        .and_then(Value::as_str)
        .ok_or(HubError::UnexpectedReply)?;
    Ok(HealthResponse {
        status: status.to_owned(),
        bus_id: value
            .get("bus_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        adapters_running: value
            .get("adapters_running")
            .and_then(Value::as_u64)
            .unwrap_or_default() as usize,
    })
}

/// Pulls the payload list out of `GET /v1/integrations`.
fn integrations_from(value: Value) -> Vec<Value> {
    match value {
        Value::Object(mut obj) => match obj.remove("integrations") {
            Some(Value::Array(list)) => list,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Sends the hub's identity, integration list and pending approvals after a successful
/// snapshot. Each is optional: a hub without one of these routes simply leaves it empty.
fn deliver_extras(
    handle: &AppHandle<State>,
    hub: Option<HubInfo>,
    integrations: Option<Value>,
    approvals: Option<Value>,
) {
    if let Some(info) = hub {
        deliver_msg(handle, Msg::HubInfoLoaded(info), false);
    }
    if let Some(list) = integrations {
        deliver_msg(handle, Msg::IntegrationsLoaded(integrations_from(list)), false);
    }
    if let Some(body) = approvals {
        deliver_msg(
            handle,
            Msg::ApprovalsLoaded(crate::integrations::approvals_from(&body)),
            false,
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::Read as _;
    use std::time::Duration;

    use super::*;
    use crate::hub_error::classify_transport_text;
    use crate::sse::SseParser;
    use crate::state::OptimisticRollback;

    fn agent(read_timeout: Duration) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(4))
            .timeout_read(read_timeout)
            .build()
    }

    pub fn spawn_statistics(handle: AppHandle<State>, config: ConnectionConfig, path: String, body: Value, generation: u64) {
        let _ = rune::task::spawn("wrath-history", move || {
            let url = format!("{}/v1/statistics", config.base_url.trim_end_matches('/'));
            let result = post_json(&agent(Duration::from_secs(20)), &url, config.token.as_deref(), &body);
            deliver_msg(&handle, statistics_answer(path, generation, result), true);
        });
    }

    pub fn spawn_camera(handle: AppHandle<State>, config: ConnectionConfig, path: String, url: String, generation: u64) {
        let _ = rune::task::spawn("wrath-still", move || {
            let bytes = (|| {
                let http = agent(Duration::from_secs(20));
                let response = http.get(&url).set("Accept", "image/jpeg")
                    .set("Authorization", &format!("Bearer {}", config.token.as_deref()?)).call().ok()?;
                if response.status() != 200 || response.content_type() != "image/jpeg" { return None; }
                let mut bytes = Vec::new();
                response.into_reader().take(MAX_STILL as u64 + 1).read_to_end(&mut bytes).ok()?;
                Some(bytes)
            })();
            deliver_still(&handle, path, generation, bytes);
        });
    }

    fn transport_error(t: &ureq::Transport) -> HubError {
        match t.kind() {
            ureq::ErrorKind::InvalidUrl | ureq::ErrorKind::UnknownScheme => HubError::BadAddress,
            ureq::ErrorKind::Dns
            | ureq::ErrorKind::ConnectionFailed
            | ureq::ErrorKind::ProxyConnect => HubError::Unreachable,
            ureq::ErrorKind::BadStatus | ureq::ErrorKind::BadHeader => HubError::UnexpectedReply,
            _ => classify_transport_text(&t.to_string()),
        }
    }

    fn call_error(err: ureq::Error) -> HubError {
        match err {
            ureq::Error::Status(code, resp) => {
                let body = resp.into_string().unwrap_or_default();
                classify_status(code, &body)
            }
            ureq::Error::Transport(t) => transport_error(&t),
        }
    }

    fn decode_call<T: serde::de::DeserializeOwned>(
        result: Result<ureq::Response, ureq::Error>,
    ) -> Result<T, HubError> {
        match result {
            Ok(resp) => resp
                .into_json::<T>()
                .map_err(|e| classify_transport_text(&e.to_string())),
            Err(err) => Err(call_error(err)),
        }
    }

    fn get_json<T: serde::de::DeserializeOwned>(
        http: &ureq::Agent,
        url: &str,
        token: Option<&str>,
    ) -> Result<T, HubError> {
        let mut req = http.get(url).set("Accept", "application/json");
        if let Some(tok) = token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        decode_call(req.call())
    }

    fn post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        http: &ureq::Agent,
        url: &str,
        token: Option<&str>,
        body: &B,
    ) -> Result<T, HubError> {
        let mut req = http
            .post(url)
            .set("Accept", "application/json")
            .set("Content-Type", "application/json");
        if let Some(tok) = token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        decode_call(req.send_json(body))
    }

    /// Looks for a hub on this computer: at the address its configuration names, or
    /// 127.0.0.1:8787. A hub that answers `GET /v1/hub` (no sign-in needed) is offered.
    pub fn spawn_find_local_hub(handle: AppHandle<State>) {
        let _ = rune::task::spawn("wrath-local-hub", move || {
            if let Some(url) = find_local_hub(&crate::local_hub::ThisMachine) {
                deliver_msg(&handle, Msg::LocalHubFound(url), false);
            }
        });
    }

    /// The address of a hub that answers on this computer, if one does.
    pub fn find_local_hub(machine: &dyn crate::local_hub::Machine) -> Option<String> {
        let url = crate::local_hub::discover(machine)
            .map(|hub| hub.url)
            .unwrap_or_else(|_| DEFAULT_HUB_URL.to_owned());
        if !crate::connection::is_loopback(&url) {
            return None;
        }
        let http = agent(Duration::from_secs(2));
        get_json::<HubInfo>(&http, &format!("{url}/v1/hub"), None)
            .is_ok_and(|info| info.name.is_some() || info.version.is_some())
            .then_some(url)
    }

    /// Reads the access token of the hub on this computer the way the `wrath` command finds
    /// it, and signs in with it. The token goes only to a hub on this computer.
    pub fn spawn_connect_local_hub(handle: AppHandle<State>) {
        let _ = rune::task::spawn("wrath-local-sign-in", move || {
            let msg = local_sign_in(&crate::local_hub::ThisMachine);
            deliver_msg(&handle, msg, false);
        });
    }

    /// What "Connect to the hub on this Mac" does: sign in with the hub's own token, or say why
    /// it can't.
    pub fn local_sign_in(machine: &dyn crate::local_hub::Machine) -> Msg {
        use crate::local_hub::{PASTE_IT, discover};
        match discover(machine) {
            Ok(hub) if !crate::connection::is_loopback(&hub.url) => Msg::LocalHubProblem(format!(
                "The hub on this computer listens on another address. {PASTE_IT}"
            )),
            Ok(hub) => match hub.token {
                Ok(token) => Msg::SignInLink(ConnectionConfig {
                    base_url: hub.url,
                    token: Some(token),
                }),
                Err(problem) => Msg::LocalHubProblem(problem),
            },
            Err(problem) => Msg::LocalHubProblem(format!("{problem} {PASTE_IT}")),
        }
    }

    pub fn spawn_bootstrap(handle: AppHandle<State>, config: ConnectionConfig) {
        let _ = rune::task::spawn("wrath-bootstrap", move || {
            let http = agent(Duration::from_secs(15));
            let base = config.base_url.trim_end_matches('/');
            let token = config.token.as_deref();
            let result: Result<ServerSnapshot, HubError> = (|| {
                let health: Value = get_json(&http, &format!("{base}/v1/health"), None)?;
                let health = health_from(&health)?;
                let paths: PathsResponse = get_json(&http, &format!("{base}/v1/paths"), token)?;
                let schemas: SchemasResponse =
                    get_json(&http, &format!("{base}/v1/schemas"), token)?;
                let grants: GrantsResponse = get_json(&http, &format!("{base}/v1/grants"), token)?;
                Ok(ServerSnapshot {
                    health,
                    paths,
                    schemas,
                    grants,
                })
            })();
            match result {
                Ok(snap) => {
                    deliver_msg(&handle, Msg::SnapshotLoaded(Box::new(snap)), true);
                    let hub = get_json::<HubInfo>(&http, &format!("{base}/v1/hub"), None).ok();
                    let integrations =
                        get_json::<Value>(&http, &format!("{base}/v1/integrations"), token).ok();
                    let approvals =
                        get_json::<Value>(&http, &format!("{base}/v1/approvals"), token).ok();
                    deliver_extras(&handle, hub, integrations, approvals);
                }
                Err(err) => deliver_msg(&handle, Msg::TransportOffline(err), false),
            }
        });
    }

    pub fn spawn_sse(handle: AppHandle<State>, config: ConnectionConfig) {
        let Some(token) = config.token.clone() else {
            return;
        };
        let _ = rune::task::spawn("wrath-sse", move || {
            let stream_agent = ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(4))
                .build();
            let url = format!("{}/v1/events?{SSE_QUERY}", config.base_url.trim_end_matches('/'));
            let resp = match stream_agent
                .get(&url)
                .set("Authorization", &format!("Bearer {token}"))
                .set("Accept", "text/event-stream")
                .call()
            {
                Ok(r) => r,
                Err(err) => {
                    deliver_msg(&handle, Msg::TransportOffline(call_error(err)), false);
                    return;
                }
            };
            let mut reader = resp.into_reader();
            let mut parser = SseParser::new();
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        for parsed in parser.finish() {
                            forward_sse(&handle, parsed);
                        }
                        deliver_msg(&handle, Msg::TransportOffline(HubError::StreamEnded), false);
                        break;
                    }
                    Ok(n) => {
                        for parsed in parser.push_bytes(&buf[..n]) {
                            forward_sse(&handle, parsed);
                        }
                    }
                    Err(_) => {
                        deliver_msg(&handle, Msg::TransportOffline(HubError::StreamEnded), false);
                        break;
                    }
                }
            }
        });
    }

    fn forward_sse(handle: &AppHandle<State>, parsed: Result<SseMessage, String>) {
        match parsed {
            Ok(SseMessage::Control(ctrl)) => deliver_msg(handle, Msg::SseControl(ctrl), false),
            Ok(SseMessage::Event(frame)) => {
                deliver_msg(handle, Msg::EventReceived(Box::new(frame.event)), false);
            }
            // One malformed frame is skipped; the stream itself is still healthy.
            Err(_) => {}
        }
    }

    /// Reads the hub's list of waiting approvals once.
    pub fn spawn_load_approvals(handle: AppHandle<State>, config: ConnectionConfig) {
        let _ = rune::task::spawn("wrath-approvals", move || {
            let http = agent(Duration::from_secs(10));
            let base = config.base_url.trim_end_matches('/');
            if let Ok(body) = get_json::<Value>(&http, &format!("{base}/v1/approvals"), config.token.as_deref()) {
                deliver_extras(&handle, None, None, Some(body));
            }
        });
    }

    /// Tells the app the time once `delay_ms` has passed.
    pub fn schedule_clock(handle: AppHandle<State>, delay_ms: u64) {
        let _ = rune::task::spawn("wrath-clock", move || {
            std::thread::sleep(Duration::from_millis(delay_ms));
            deliver_msg(&handle, Msg::ClockTick, false);
        });
    }

    pub fn schedule_reconnect(handle: AppHandle<State>, delay_ms: u64, generation: u64) {
        let _ = rune::task::spawn("wrath-reconnect", move || {
            // This worker only waits out the backoff; the state machine decides whether the
            // attempt is still wanted when it fires.
            std::thread::sleep(Duration::from_millis(delay_ms));
            deliver_msg(&handle, Msg::ReconnectDue(generation), false);
        });
    }

    pub fn spawn_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
        rollback: Option<OptimisticRollback>,
    ) {
        let _ = rune::task::spawn("wrath-request", move || {
            let timeout = Duration::from_millis(body.deadline_ms.saturating_add(15_000));
            let http = agent(timeout);
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, HubError> =
                post_json(&http, &url, config.token.as_deref(), &body);
            match result {
                Ok(resp) => {
                    deliver_msg(&handle, Msg::RequestAnswered { correlation_id: resp.correlation_id, outcome: Box::new(resp.outcome) }, false);
                }
                Err(err) => {
                    let message = config.sentence(&err);
                    let msg = crate::state::request_failed(&body.path, &err, message, rollback);
                    deliver_msg(&handle, msg, false);
                }
            }
            // After the answer, so the device's next change starts from it.
            deliver_msg(&handle, Msg::RequestSettled { path: body.path }, false);
        });
    }

    /// Posts one Flow/Scene management request. Failures arrive as
    /// [`Msg::ManagementRequestFailed`] so they never raise the global error banner.
    pub fn spawn_management_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
    ) {
        let _ = rune::task::spawn("wrath-management", move || {
            let timeout = Duration::from_millis(body.deadline_ms.saturating_add(15_000));
            let http = agent(timeout);
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, HubError> =
                post_json(&http, &url, config.token.as_deref(), &body);
            match result {
                Ok(resp) => {
                    deliver_msg(&handle, Msg::EventReceived(Box::new(resp.outcome)), false);
                }
                Err(err) => {
                    let message = config.sentence(&err);
                    let msg = crate::state::management_request_failed(&body.path, &err, message);
                    deliver_msg(&handle, msg, false);
                }
            }
        });
    }

    /// One call to the integration routes; a pairing poll waits out its delay first.
    pub fn spawn_admin(handle: AppHandle<State>, config: ConnectionConfig, call: AdminCall) {
        let _ = rune::task::spawn("wrath-admin", move || {
            if call.delay_ms > 0 {
                // Only paces the next pairing poll; the state machine drops a stale answer.
                std::thread::sleep(Duration::from_millis(call.delay_ms));
            }
            let http = agent(Duration::from_secs(30));
            let url = format!("{}{}", config.base_url.trim_end_matches('/'), call.path);
            let mut req = http
                .request(call.method.as_str(), &url)
                .set("Accept", "application/json");
            if let Some(tok) = config.token.as_deref() {
                req = req.set("Authorization", &format!("Bearer {tok}"));
            }
            let sent = match &call.body {
                Some(body) => req
                    .set("Content-Type", "application/json")
                    .send_string(&body.to_string()),
                None => req.call(),
            };
            let result = match sent {
                Ok(resp) => admin_body(&config, &resp.into_string().unwrap_or_default()),
                Err(ureq::Error::Status(code, resp)) => {
                    let body = resp.into_string().unwrap_or_default();
                    Err(admin_failure(&config, code, &body))
                }
                Err(ureq::Error::Transport(t)) => {
                    Err(AdminFailure::unreachable(config.sentence(&transport_error(&t))))
                }
            };
            deliver_admin(&handle, call.op, result);
        });
    }

    /// Calls `/v1/admin/error-logs*` on a background thread.
    pub fn spawn_error_logs(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        call: ErrorLogsCall,
        generation: u64,
    ) {
        let _ = rune::task::spawn("wrath-error-logs", move || {
            let http = agent(Duration::from_secs(20));
            let url = format!("{}{}", config.base_url.trim_end_matches('/'), call.path());
            let mut req = http
                .request(call.method(), &url)
                .set("Accept", "application/json");
            if let Some(tok) = config.token.as_deref() {
                req = req.set("Authorization", &format!("Bearer {tok}"));
            }
            let sent = match call.body() {
                Some(body) => req
                    .set("Content-Type", "application/json")
                    .send_string(&body),
                None => req.call(),
            };
            let result = match sent {
                Ok(resp) => Ok((resp.status(), resp.into_string().unwrap_or_default())),
                Err(ureq::Error::Status(code, resp)) => {
                    Ok((code, resp.into_string().unwrap_or_default()))
                }
                Err(ureq::Error::Transport(t)) => Err(transport_error(&t)),
            };
            deliver_error_logs(&handle, &config, call, generation, result);
        });
    }

    pub fn spawn_approval(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        approval_id: String,
        body: ApprovalDecisionRequest,
    ) {
        if !is_safe_path_segment(&approval_id) {
            deliver_msg(
                &handle,
                Msg::RequestFailed {
                    message: "This approval can't be answered from here. Refresh and try again."
                        .to_owned(),
                    rollback: None,
                    approval_id: Some(approval_id),
                },
                false,
            );
            return;
        }
        let _ = rune::task::spawn("wrath-approval", move || {
            let http = agent(Duration::from_secs(20));
            let url = format!(
                "{}/v1/approvals/{approval_id}",
                config.base_url.trim_end_matches('/')
            );
            let result: Result<ApprovalDecisionResponse, HubError> =
                post_json(&http, &url, config.token.as_deref(), &body);
            match result {
                Ok(resp) => deliver_msg(
                    &handle,
                    Msg::ApprovalConfirmed {
                        approval_id: resp.approval_id,
                        approved: resp.approved,
                    },
                    false,
                ),
                Err(err) => deliver_msg(
                    &handle,
                    Msg::RequestFailed {
                        message: config.sentence(&err),
                        rollback: None,
                        approval_id: Some(approval_id),
                    },
                    false,
                ),
            }
        });
    }
}

#[cfg(target_arch = "wasm32")]
mod web {
    use wasm_bindgen::JsCast;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen_futures::JsFuture;

    use super::*;
    use crate::hub_error::classify_transport_text;
    use crate::sse::SseParser;
    use crate::state::OptimisticRollback;

    /// Classifies a rejected `fetch` (the browser only says "Failed to fetch" or similar).
    fn js_error(val: wasm_bindgen::JsValue) -> HubError {
        let text = val
            .as_string()
            .or_else(|| {
                js_sys::Reflect::get(&val, &wasm_bindgen::JsValue::from_str("message"))
                    .ok()
                    .and_then(|v| v.as_string())
            })
            .unwrap_or_default();
        classify_transport_text(&text)
    }

    pub fn spawn_statistics(handle: AppHandle<State>, config: ConnectionConfig, path: String, body: Value, generation: u64) {
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!("{}/v1/statistics", config.base_url.trim_end_matches('/'));
            let result = fetch_json("POST", &url, config.token.as_deref(), Some(body.to_string())).await;
            deliver_msg(&handle, statistics_answer(path, generation, result), true);
        });
    }

    pub fn spawn_camera(handle: AppHandle<State>, config: ConnectionConfig, path: String, url: String, generation: u64) {
        wasm_bindgen_futures::spawn_local(async move {
            let bytes = fetch_still(&url, config.token.as_deref()).await;
            deliver_still(&handle, path, generation, bytes);
        });
    }

    async fn fetch_still(url: &str, token: Option<&str>) -> Option<Vec<u8>> {
        let response = fetch_response("GET", url, token, None, "image/jpeg").await.ok()?;
        if response.status() != 200 || response.headers().get("Content-Type").ok()?? != "image/jpeg" {
            return None;
        }
        let reader = response.body()?.get_reader().dyn_into::<web_sys::ReadableStreamDefaultReader>().ok()?;
        let mut bytes = Vec::new();
        loop {
            let chunk = JsFuture::from(reader.read()).await.ok()?;
            if js_sys::Reflect::get(&chunk, &"done".into()).ok()?.as_bool()? { return Some(bytes); }
            let data = js_sys::Reflect::get(&chunk, &"value".into()).ok()?.dyn_into::<js_sys::Uint8Array>().ok()?;
            let len = data.length() as usize;
            if len > MAX_STILL - bytes.len() {
                let _ = reader.cancel();
                return None;
            }
            let start = bytes.len();
            bytes.resize(start + len, 0);
            data.copy_to(&mut bytes[start..]);
        }
    }

    async fn fetch_response(method: &str, url: &str, token: Option<&str>, body: Option<String>, accept: &str) -> Result<web_sys::Response, HubError> {
        let window = web_sys::window().ok_or(HubError::Unreachable)?;
        let headers = web_sys::Headers::new().map_err(js_error)?;
        headers.set("Accept", accept).map_err(js_error)?;
        if body.is_some() {
            headers
                .set("Content-Type", "application/json")
                .map_err(js_error)?;
        }
        if let Some(tok) = token {
            headers
                .set("Authorization", &format!("Bearer {tok}"))
                .map_err(js_error)?;
        }
        let init = web_sys::RequestInit::new();
        init.set_method(method);
        init.set_headers(&headers);
        if let Some(payload) = body {
            init.set_body(&wasm_bindgen::JsValue::from_str(&payload));
        }
        let promise = window.fetch_with_str_and_init(url, &init);
        let resp: web_sys::Response = JsFuture::from(promise)
            .await
            .map_err(js_error)?
            .dyn_into()
            .map_err(|_| HubError::UnexpectedReply)?;
        Ok(resp)
    }

    async fn fetch_json<T: serde::de::DeserializeOwned>(
        method: &str,
        url: &str,
        token: Option<&str>,
        body: Option<String>,
    ) -> Result<T, HubError> {
        let resp = fetch_response(method, url, token, body, "application/json").await?;
        let status = resp.status();
        let text_promise = resp.text().map_err(js_error)?;
        let text = JsFuture::from(text_promise)
            .await
            .map_err(js_error)?
            .as_string()
            .ok_or(HubError::UnexpectedReply)?;
        if !resp.ok() {
            return Err(classify_status(status, &text));
        }
        serde_json::from_str(&text).map_err(|_| HubError::UnexpectedReply)
    }

    /// Status and body text of one request, whatever the status.
    async fn fetch_text(
        method: &str,
        url: &str,
        token: Option<&str>,
        body: Option<String>,
    ) -> Result<(u16, String), HubError> {
        let resp = fetch_response(method, url, token, body, "application/json").await?;
        let status = resp.status();
        let text = JsFuture::from(resp.text().map_err(js_error)?)
            .await
            .map_err(js_error)?
            .as_string()
            .unwrap_or_default();
        Ok((status, text))
    }

    /// One call to the integration routes; a pairing poll waits out its delay first.
    pub fn spawn_admin(handle: AppHandle<State>, config: ConnectionConfig, call: AdminCall) {
        let delay = call.delay_ms;
        let run = move || {
            wasm_bindgen_futures::spawn_local(async move {
                let url = format!("{}{}", config.base_url.trim_end_matches('/'), call.path);
                let body = call.body.as_ref().map(Value::to_string);
                let result = match fetch_text(call.method.as_str(), &url, config.token.as_deref(), body).await {
                    Ok((status, text)) if (200..300).contains(&status) => admin_body(&config, &text),
                    Ok((status, text)) => Err(admin_failure(&config, status, &text)),
                    Err(err) => Err(AdminFailure::unreachable(config.sentence(&err))),
                };
                deliver_admin(&handle, call.op, result);
            });
        };
        if delay == 0 {
            run();
            return;
        }
        let Some(window) = web_sys::window() else { return };
        let fire = Closure::once_into_js(run);
        let delay = i32::try_from(delay).unwrap_or(i32::MAX);
        let _ = window
            .set_timeout_with_callback_and_timeout_and_arguments_0(fire.unchecked_ref(), delay);
    }

    /// Calls `/v1/admin/error-logs*` over browser `fetch`.
    pub fn spawn_error_logs(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        call: ErrorLogsCall,
        generation: u64,
    ) {
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!("{}{}", config.base_url.trim_end_matches('/'), call.path());
            let result = fetch_text(call.method(), &url, config.token.as_deref(), call.body()).await;
            deliver_error_logs(&handle, &config, call, generation, result);
        });
    }

    pub fn spawn_bootstrap(handle: AppHandle<State>, config: ConnectionConfig) {
        wasm_bindgen_futures::spawn_local(async move {
            let base = config.base_url.trim_end_matches('/');
            let tok = config.token.as_deref();
            let result: Result<ServerSnapshot, HubError> = async {
                let health: Value = fetch_json("GET", &format!("{base}/v1/health"), None, None).await?;
                let health = health_from(&health)?;
                let paths = fetch_json("GET", &format!("{base}/v1/paths"), tok, None).await?;
                let schemas = fetch_json("GET", &format!("{base}/v1/schemas"), tok, None).await?;
                let grants = fetch_json("GET", &format!("{base}/v1/grants"), tok, None).await?;
                Ok(ServerSnapshot {
                    health,
                    paths,
                    schemas,
                    grants,
                })
            }
            .await;
            match result {
                Ok(snap) => {
                    deliver_msg(&handle, Msg::SnapshotLoaded(Box::new(snap)), true);
                    let hub = fetch_json::<HubInfo>("GET", &format!("{base}/v1/hub"), None, None)
                        .await
                        .ok();
                    let integrations =
                        fetch_json::<Value>("GET", &format!("{base}/v1/integrations"), tok, None)
                            .await
                            .ok();
                    let approvals =
                        fetch_json::<Value>("GET", &format!("{base}/v1/approvals"), tok, None)
                            .await
                            .ok();
                    deliver_extras(&handle, hub, integrations, approvals);
                }
                Err(err) => deliver_msg(&handle, Msg::TransportOffline(err), false),
            }
        });
    }

    pub fn spawn_sse(handle: AppHandle<State>, config: ConnectionConfig) {
        let Some(token) = config.token.clone() else {
            return;
        };
        wasm_bindgen_futures::spawn_local(async move {
            let offline = |err: HubError| deliver_msg(&handle, Msg::TransportOffline(err), false);
            let Some(window) = web_sys::window() else { return };
            let Ok(headers) = web_sys::Headers::new() else { return };
            let _ = headers.set("Accept", "text/event-stream");
            let _ = headers.set("Authorization", &format!("Bearer {token}"));
            let init = web_sys::RequestInit::new();
            init.set_method("GET");
            init.set_headers(&headers);
            let url = format!("{}/v1/events?{SSE_QUERY}", config.base_url.trim_end_matches('/'));
            let resp: web_sys::Response =
                match JsFuture::from(window.fetch_with_str_and_init(&url, &init)).await {
                    Ok(val) => match val.dyn_into() {
                        Ok(r) => r,
                        Err(_) => return offline(HubError::UnexpectedReply),
                    },
                    Err(e) => return offline(js_error(e)),
                };
            if !resp.ok() {
                return offline(classify_status(resp.status(), ""));
            }
            let Some(body) = resp.body() else {
                return offline(HubError::UnexpectedReply);
            };
            let Ok(reader) = body.get_reader().dyn_into::<web_sys::ReadableStreamDefaultReader>()
            else {
                return offline(HubError::UnexpectedReply);
            };
            let mut parser = SseParser::new();
            loop {
                let Ok(chunk_val) = JsFuture::from(reader.read()).await else {
                    return offline(HubError::StreamEnded);
                };
                let done = js_sys::Reflect::get(&chunk_val, &wasm_bindgen::JsValue::from_str("done"))
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if done {
                    for parsed in parser.finish() {
                        forward_sse(&handle, parsed);
                    }
                    return offline(HubError::StreamEnded);
                }
                let Ok(val) = js_sys::Reflect::get(&chunk_val, &wasm_bindgen::JsValue::from_str("value"))
                else {
                    continue;
                };
                let bytes = js_sys::Uint8Array::new(&val).to_vec();
                for parsed in parser.push_bytes(&bytes) {
                    forward_sse(&handle, parsed);
                }
            }
        });
    }

    fn forward_sse(handle: &AppHandle<State>, parsed: Result<SseMessage, String>) {
        match parsed {
            Ok(SseMessage::Control(ctrl)) => deliver_msg(handle, Msg::SseControl(ctrl), false),
            Ok(SseMessage::Event(frame)) => {
                deliver_msg(handle, Msg::EventReceived(Box::new(frame.event)), false);
            }
            // One malformed frame is skipped; the stream itself is still healthy.
            Err(_) => {}
        }
    }

    /// Reads the hub's list of waiting approvals once.
    pub fn spawn_load_approvals(handle: AppHandle<State>, config: ConnectionConfig) {
        wasm_bindgen_futures::spawn_local(async move {
            let base = config.base_url.trim_end_matches('/').to_owned();
            if let Ok(body) = fetch_json::<Value>("GET", &format!("{base}/v1/approvals"), config.token.as_deref(), None).await {
                deliver_extras(&handle, None, None, Some(body));
            }
        });
    }

    /// Tells the app the time once `delay_ms` has passed.
    pub fn schedule_clock(handle: AppHandle<State>, delay_ms: u64) {
        let Some(window) = web_sys::window() else { return };
        let fire = Closure::once_into_js(move || {
            deliver_msg(&handle, Msg::ClockTick, false);
        });
        let delay = i32::try_from(delay_ms).unwrap_or(i32::MAX);
        let _ = window
            .set_timeout_with_callback_and_timeout_and_arguments_0(fire.unchecked_ref(), delay);
    }

    pub fn schedule_reconnect(handle: AppHandle<State>, delay_ms: u64, generation: u64) {
        let Some(window) = web_sys::window() else { return };
        let fire = Closure::once_into_js(move || {
            deliver_msg(&handle, Msg::ReconnectDue(generation), false);
        });
        let delay = i32::try_from(delay_ms).unwrap_or(i32::MAX);
        let _ = window
            .set_timeout_with_callback_and_timeout_and_arguments_0(fire.unchecked_ref(), delay);
    }

    fn encode<B: serde::Serialize>(body: &B) -> Result<String, HubError> {
        serde_json::to_string(body).map_err(|_| HubError::Refused {
            server_fault: false,
            message: None,
        })
    }

    pub fn spawn_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
        rollback: Option<OptimisticRollback>,
    ) {
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, HubError> = match encode(&body) {
                Ok(payload) => {
                    fetch_json("POST", &url, config.token.as_deref(), Some(payload)).await
                }
                Err(err) => Err(err),
            };
            match result {
                Ok(resp) => deliver_msg(&handle, Msg::RequestAnswered { correlation_id: resp.correlation_id, outcome: Box::new(resp.outcome) }, false),
                Err(err) => {
                    let message = config.sentence(&err);
                    let msg = crate::state::request_failed(&body.path, &err, message, rollback);
                    deliver_msg(&handle, msg, false)
                }
            }
            // After the answer, so the device's next change starts from it.
            deliver_msg(&handle, Msg::RequestSettled { path: body.path }, false);
        });
    }

    /// Posts one Flow/Scene management request. Failures arrive as
    /// [`Msg::ManagementRequestFailed`] so they never raise the global error banner.
    pub fn spawn_management_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
    ) {
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, HubError> = match encode(&body) {
                Ok(payload) => {
                    fetch_json("POST", &url, config.token.as_deref(), Some(payload)).await
                }
                Err(err) => Err(err),
            };
            match result {
                Ok(resp) => deliver_msg(&handle, Msg::EventReceived(Box::new(resp.outcome)), false),
                Err(err) => {
                    let message = config.sentence(&err);
                    let msg = crate::state::management_request_failed(&body.path, &err, message);
                    deliver_msg(&handle, msg, false)
                }
            }
        });
    }

    pub fn spawn_approval(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        approval_id: String,
        body: ApprovalDecisionRequest,
    ) {
        if !is_safe_path_segment(&approval_id) {
            deliver_msg(
                &handle,
                Msg::RequestFailed {
                    message: "This approval can't be answered from here. Refresh and try again."
                        .to_owned(),
                    rollback: None,
                    approval_id: Some(approval_id),
                },
                false,
            );
            return;
        }
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!(
                "{}/v1/approvals/{approval_id}",
                config.base_url.trim_end_matches('/')
            );
            let result: Result<ApprovalDecisionResponse, HubError> = match encode(&body) {
                Ok(payload) => {
                    fetch_json("POST", &url, config.token.as_deref(), Some(payload)).await
                }
                Err(err) => Err(err),
            };
            match result {
                Ok(resp) => deliver_msg(
                    &handle,
                    Msg::ApprovalConfirmed {
                        approval_id: resp.approval_id,
                        approved: resp.approved,
                    },
                    false,
                ),
                Err(err) => deliver_msg(
                    &handle,
                    Msg::RequestFailed {
                        message: config.sentence(&err),
                        rollback: None,
                        approval_id: Some(approval_id),
                    },
                    false,
                ),
            }
        });
    }
}

#[cfg(not(target_arch = "wasm32"))]
use native::{
    spawn_camera, spawn_statistics, schedule_clock, schedule_reconnect, spawn_admin, spawn_approval, spawn_bootstrap,
    spawn_error_logs, spawn_load_approvals, spawn_management_request, spawn_request, spawn_sse,
};
#[cfg(target_arch = "wasm32")]
use web::{
    spawn_camera, spawn_statistics, schedule_clock, schedule_reconnect, spawn_admin, spawn_approval, spawn_bootstrap,
    spawn_error_logs, spawn_load_approvals, spawn_management_request, spawn_request, spawn_sse,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chart_windows_include_the_current_hour_or_day() {
        let now = crate::approval_words::timestamp_ms("2026-01-03T12:20:00Z").unwrap();
        for (bucket, from, to) in [
            ("1h", "2026-01-02T13:00:00Z", "2026-01-03T13:00:00Z"),
            ("1d", "2025-12-28T00:00:00Z", "2026-01-04T00:00:00Z"),
        ] {
            let query = statistics_body("/home/meter", bucket, Some("kwh"), now);
            assert_eq!(query["from"], from);
            assert_eq!(query["to"], to);
            assert_eq!(query["metric"], "kwh");
        }
    }

    #[test]
    fn health_is_read_from_old_and_new_hub_shapes() {
        let old = health_from(&json!({ "status": "ok", "bus_id": "b", "adapters_running": 3 }))
            .expect("old shape");
        assert_eq!((old.bus_id.as_str(), old.adapters_running), ("b", 3));
        let new = health_from(&json!({
            "status": "degraded", "version": "0.1.0",
            "integrations": { "running": 5, "failed": 1 }
        }))
        .expect("new shape");
        assert_eq!(new.status, "degraded");
        assert_eq!(health_from(&json!({ "hello": "world" })), Err(HubError::UnexpectedReply));
    }

    /// A hub on this computer: its files as `wrathd` leaves them, and a real listener that
    /// answers `GET /v1/hub` on a free port.
    #[cfg(not(target_arch = "wasm32"))]
    mod local_hub {
        use std::collections::BTreeMap;
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::path::{Path, PathBuf};

        use crate::local_hub::{Machine, ReadProblem};
        use crate::state::Msg;

        struct Files(BTreeMap<PathBuf, String>);

        impl Machine for Files {
            fn env(&self, _: &str) -> Option<String> {
                None
            }
            fn home(&self) -> Option<PathBuf> {
                Some(PathBuf::from("/srv/owner"))
            }
            fn exists(&self, path: &Path) -> bool {
                self.0.contains_key(path)
            }
            fn read(&self, path: &Path) -> Result<String, ReadProblem> {
                self.0.get(path).cloned().ok_or(ReadProblem::Missing)
            }
        }

        fn hub_files(port: u16, token: Option<&str>) -> Files {
            let mut files = BTreeMap::new();
            files.insert(
                PathBuf::from("/srv/owner/.config/wrath/wrath.toml"),
                format!("[daemon]\nbind_addr = \"127.0.0.1:{port}\"\ndata_dir = \"/srv/owner/.local/share/wrath\"\n"),
            );
            if let Some(token) = token {
                files.insert(PathBuf::from("/srv/owner/.local/share/wrath/access-token"), format!("{token}\n"));
            }
            Files(files)
        }

        /// Answers one request like the hub's `GET /v1/hub`.
        fn one_answer(listener: TcpListener) -> std::thread::JoinHandle<String> {
            std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = conn.read(&mut buf).unwrap();
                let body = r#"{"name":"Wrath","version":"0.1.0","hub_id":"home","api":"v1"}"#;
                let _ = write!(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                String::from_utf8_lossy(&buf[..n]).into_owned()
            })
        }

        #[test]
        fn a_hub_that_answers_here_is_found_and_signed_in_to_with_its_own_token() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = one_answer(listener);
            let files = hub_files(port, Some("hub-own-token"));
            assert_eq!(super::super::native::find_local_hub(&files), Some(format!("http://127.0.0.1:{port}")));
            let request = server.join().unwrap();
            assert!(request.starts_with("GET /v1/hub "), "{request}");
            assert!(!request.to_ascii_lowercase().contains("authorization"), "the token is not sent to look");

            match super::super::native::local_sign_in(&files) {
                Msg::SignInLink(config) => {
                    assert_eq!(config.base_url, format!("http://127.0.0.1:{port}"));
                    assert_eq!(config.token.as_deref(), Some("hub-own-token"));
                }
                other => panic!("{other:?}"),
            }
            match super::super::native::local_sign_in(&hub_files(port, None)) {
                Msg::LocalHubProblem(sentence) => assert!(sentence.starts_with("The hub has not made its access token yet")),
                other => panic!("{other:?}"),
            }
        }

        #[test]
        fn nothing_is_offered_when_no_hub_answers() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            assert_eq!(super::super::native::find_local_hub(&hub_files(port, Some("t"))), None);
            match super::super::native::local_sign_in(&Files(BTreeMap::new())) {
                Msg::LocalHubProblem(sentence) => assert_eq!(
                    sentence,
                    "No hub configuration was found on this computer. Run wrathd token on this computer and paste the token here."
                ),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn integrations_list_is_unwrapped_or_empty() {
        let list = integrations_from(json!({ "integrations": [{ "id": "hue" }] }));
        assert_eq!(list.len(), 1);
        assert!(integrations_from(json!([1, 2])).is_empty());
    }

    #[test]
    fn integration_answers_read_json_or_nothing_and_errors_keep_their_field() {
        let config = ConnectionConfig::default();
        assert_eq!(admin_body(&config, ""), Ok(Value::Null), "204 No Content");
        assert_eq!(admin_body(&config, r#"{"found":[]}"#), Ok(json!({ "found": [] })));
        let garbage = admin_body(&config, "<html>").unwrap_err();
        assert_eq!(garbage.status, 0);
        assert!(garbage.message.contains("isn't a Wrath hub"), "{}", garbage.message);

        let field = admin_failure(
            &config,
            422,
            r#"{"error":{"code":"invalid_field","message":"Enter a number between 1 and 65535.","field":"port"}}"#,
        );
        assert_eq!(field.field.as_deref(), Some("port"));
        assert_eq!(field.message, "Enter a number between 1 and 65535.");
        let bare = admin_failure(&config, 503, "");
        assert_eq!(bare.message, "The hub ran into a problem. Try again in a moment. If it keeps happening, check the hub's log.");
    }

    #[test]
    fn request_failures_read_as_sentences() {
        let config = ConnectionConfig::default();
        assert_eq!(config.base_url, "http://127.0.0.1:8787");
        // A refusal is said in the hub's own words.
        let text = config.sentence(&classify_status(
            403,
            r#"{"error":{"code":"forbidden","message":"Your access token does not allow that. Ask the hub owner for access."}}"#,
        ));
        assert_eq!(text, "Your access token does not allow that. Ask the hub owner for access.");
        // Without a sentence a person can read, the app says it itself.
        let text = config.sentence(&classify_status(
            403,
            r#"{"error":{"code":"forbidden","message":"grant_denied for principal"}}"#,
        ));
        assert_eq!(
            text,
            "This access token isn't allowed to do that. Ask the person who runs the hub for more access."
        );
    }
}
