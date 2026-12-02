//! Cross-platform `/v1/*` HTTP + SSE transport for Totem.
//!
//! - Native: `ureq` on background worker threads via `rune::task::spawn`, delivering results
//!   onto the UI thread through `AppHandle::update`.
//! - Web (`wasm32`): browser `fetch` + `ReadableStream` SSE reader in `spawn_local`,
//!   delivering results through `AppHandle::update`.

use std::fmt;

use rune::AppHandle;

use crate::protocol::{
    ApiErrorResponse, ApprovalDecisionRequest, ApprovalDecisionResponse, GrantsResponse,
    HealthResponse, PathsResponse, RequestResponse, SchemasResponse, SubmitRequestBody,
    is_safe_path_segment,
};
use crate::sse::SseMessage;
use crate::state::{Effect, Msg, State};

/// Encoded SSE subscription query string for `GET /v1/events`.
const SSE_QUERY: &str = "path_glob=%2F**&schema=*&include_retained=true";

/// Connection configuration resolved from environment (`TOTEM_URL`, `TOTEM_TOKEN`) or defaults.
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
            base_url: "http://127.0.0.1:7777".to_owned(),
            token: None,
        }
    }
}

impl ConnectionConfig {
    pub fn from_env() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let base_url = std::env::var("TOTEM_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "http://127.0.0.1:7777".to_owned());
            let token = std::env::var("TOTEM_TOKEN")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            Self { base_url, token }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let base_url = web_sys::window()
                .and_then(|w| w.location().origin().ok())
                .filter(|o| o.starts_with("http://") || o.starts_with("https://"))
                .unwrap_or_else(|| "http://127.0.0.1:7777".to_owned());
            Self {
                base_url,
                token: None,
            }
        }
    }

    pub fn host_label(&self) -> &str {
        self.base_url
            .strip_prefix("https://")
            .or_else(|| self.base_url.strip_prefix("http://"))
            .unwrap_or(&self.base_url)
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
        }
    }
}

fn deliver_msg(handle: &AppHandle<State>, msg: Msg, instant: bool) {
    handle.update(move |s, tx| {
        if instant {
            tx.instant();
        }
        let effects = crate::state::update(s, msg);
        let h = s.app_handle.clone();
        let cfg = s.config.clone();
        run_effects(h.as_ref(), &cfg, effects);
    });
}

fn format_api_error(status: u16, body: &str) -> String {
    if let Ok(api) = serde_json::from_str::<ApiErrorResponse>(body) {
        format!("HTTP {status} ({}): {}", api.code, api.message)
    } else if body.trim().is_empty() {
        format!("HTTP {status}")
    } else {
        let preview: String = body.trim().chars().take(120).collect();
        format!("HTTP {status}: {preview}")
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::Read as _;
    use std::time::Duration;

    use super::*;
    use crate::sse::SseParser;
    use crate::state::OptimisticRollback;

    fn agent(read_timeout: Duration) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(4))
            .timeout_read(read_timeout)
            .build()
    }

    fn decode_call<T: serde::de::DeserializeOwned>(
        result: Result<ureq::Response, ureq::Error>,
    ) -> Result<T, String> {
        match result {
            Ok(resp) => resp.into_json::<T>().map_err(|e| e.to_string()),
            Err(ureq::Error::Status(code, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                Err(format_api_error(code, &body))
            }
            Err(ureq::Error::Transport(t)) => Err(t.to_string()),
        }
    }

    fn get_json<T: serde::de::DeserializeOwned>(
        http: &ureq::Agent,
        url: &str,
        token: Option<&str>,
    ) -> Result<T, String> {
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
    ) -> Result<T, String> {
        let mut req = http
            .post(url)
            .set("Accept", "application/json")
            .set("Content-Type", "application/json");
        if let Some(tok) = token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        decode_call(req.send_json(body))
    }

    pub fn spawn_bootstrap(handle: AppHandle<State>, config: ConnectionConfig) {
        let _ = rune::task::spawn("totem-bootstrap", move || {
            let http = agent(Duration::from_secs(15));
            let base = config.base_url.trim_end_matches('/');
            let token = config.token.as_deref();
            let result: Result<ServerSnapshot, String> = (|| {
                let health: HealthResponse = get_json(&http, &format!("{base}/v1/health"), None)?;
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
                Ok(snap) => deliver_msg(&handle, Msg::SnapshotLoaded(Box::new(snap)), true),
                Err(err) => deliver_msg(&handle, Msg::TransportOffline(err), false),
            }
        });
    }

    pub fn spawn_sse(handle: AppHandle<State>, config: ConnectionConfig) {
        let Some(token) = config.token.clone() else {
            return;
        };
        let _ = rune::task::spawn("totem-sse", move || {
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
                Err(ureq::Error::Status(code, r)) => {
                    let body = r.into_string().unwrap_or_default();
                    deliver_msg(&handle, Msg::TransportOffline(format_api_error(code, &body)), false);
                    return;
                }
                Err(ureq::Error::Transport(err)) => {
                    deliver_msg(&handle, Msg::TransportOffline(err.to_string()), false);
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
                        deliver_msg(
                            &handle,
                            Msg::TransportOffline("Event stream closed".to_owned()),
                            false,
                        );
                        break;
                    }
                    Ok(n) => {
                        for parsed in parser.push_bytes(&buf[..n]) {
                            forward_sse(&handle, parsed);
                        }
                    }
                    Err(err) => {
                        deliver_msg(&handle, Msg::TransportOffline(err.to_string()), false);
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
            Err(err) => deliver_msg(handle, Msg::RequestFailed { message: err, rollback: None, approval_id: None }, false),
        }
    }

    pub fn spawn_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
        rollback: Option<OptimisticRollback>,
    ) {
        let _ = rune::task::spawn("totem-request", move || {
            let timeout = Duration::from_millis(body.deadline_ms.saturating_add(15_000));
            let http = agent(timeout);
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, String> =
                post_json(&http, &url, config.token.as_deref(), &body);
            match result {
                Ok(resp) => {
                    deliver_msg(&handle, Msg::EventReceived(Box::new(resp.outcome)), false);
                }
                Err(message) => {
                    deliver_msg(
                        &handle,
                        Msg::RequestFailed {
                            message,
                            rollback,
                            approval_id: None,
                        },
                        false,
                    );
                }
            }
        });
    }

    /// Posts one Flow/Scene management request. Failures arrive as
    /// [`Msg::ManagementRequestFailed`] so they never raise the global error banner.
    pub fn spawn_management_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
    ) {
        let _ = rune::task::spawn("totem-management", move || {
            let timeout = Duration::from_millis(body.deadline_ms.saturating_add(15_000));
            let http = agent(timeout);
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, String> =
                post_json(&http, &url, config.token.as_deref(), &body);
            match result {
                Ok(resp) => {
                    deliver_msg(&handle, Msg::EventReceived(Box::new(resp.outcome)), false);
                }
                Err(message) => {
                    deliver_msg(&handle, Msg::ManagementRequestFailed { message }, false);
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
                    message: "Invalid approval identifier".to_owned(),
                    rollback: None,
                    approval_id: Some(approval_id),
                },
                false,
            );
            return;
        }
        let _ = rune::task::spawn("totem-approval", move || {
            let http = agent(Duration::from_secs(20));
            let url = format!(
                "{}/v1/approvals/{approval_id}",
                config.base_url.trim_end_matches('/')
            );
            let result: Result<ApprovalDecisionResponse, String> =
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
                Err(message) => deliver_msg(
                    &handle,
                    Msg::RequestFailed {
                        message,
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
    use wasm_bindgen_futures::JsFuture;

    use super::*;
    use crate::sse::SseParser;
    use crate::state::OptimisticRollback;

    fn js_error_string(val: wasm_bindgen::JsValue) -> String {
        val.as_string()
            .or_else(|| {
                js_sys::Reflect::get(&val, &wasm_bindgen::JsValue::from_str("message"))
                    .ok()
                    .and_then(|v| v.as_string())
            })
            .unwrap_or_else(|| "browser network error".to_owned())
    }

    async fn fetch_json<T: serde::de::DeserializeOwned>(
        method: &str,
        url: &str,
        token: Option<&str>,
        body: Option<String>,
    ) -> Result<T, String> {
        let window = web_sys::window().ok_or_else(|| "no browser window".to_owned())?;
        let headers = web_sys::Headers::new().map_err(js_error_string)?;
        headers.set("Accept", "application/json").map_err(js_error_string)?;
        if body.is_some() {
            headers
                .set("Content-Type", "application/json")
                .map_err(js_error_string)?;
        }
        if let Some(tok) = token {
            headers
                .set("Authorization", &format!("Bearer {tok}"))
                .map_err(js_error_string)?;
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
            .map_err(js_error_string)?
            .dyn_into()
            .map_err(|_| "unexpected fetch response".to_owned())?;
        let status = resp.status();
        let text_promise = resp.text().map_err(js_error_string)?;
        let text = JsFuture::from(text_promise)
            .await
            .map_err(js_error_string)?
            .as_string()
            .ok_or_else(|| "non-string response body".to_owned())?;
        if !resp.ok() {
            return Err(format_api_error(status, &text));
        }
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    pub fn spawn_bootstrap(handle: AppHandle<State>, config: ConnectionConfig) {
        wasm_bindgen_futures::spawn_local(async move {
            let base = config.base_url.trim_end_matches('/');
            let tok = config.token.as_deref();
            let result: Result<ServerSnapshot, String> = async {
                let health = fetch_json("GET", &format!("{base}/v1/health"), None, None).await?;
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
                Ok(snap) => deliver_msg(&handle, Msg::SnapshotLoaded(Box::new(snap)), true),
                Err(err) => deliver_msg(&handle, Msg::TransportOffline(err), false),
            }
        });
    }

    pub fn spawn_sse(handle: AppHandle<State>, config: ConnectionConfig) {
        let Some(token) = config.token.clone() else {
            return;
        };
        wasm_bindgen_futures::spawn_local(async move {
            let Some(window) = web_sys::window() else { return };
            let Ok(headers) = web_sys::Headers::new() else { return };
            let _ = headers.set("Accept", "text/event-stream");
            let _ = headers.set("Authorization", &format!("Bearer {token}"));
            let init = web_sys::RequestInit::new();
            init.set_method("GET");
            init.set_headers(&headers);
            let url = format!("{}/v1/events?{SSE_QUERY}", config.base_url.trim_end_matches('/'));
            let resp: web_sys::Response = match JsFuture::from(window.fetch_with_str_and_init(&url, &init)).await {
                Ok(val) => match val.dyn_into() {
                    Ok(r) => r,
                    Err(_) => {
                        deliver_msg(&handle, Msg::TransportOffline("unexpected SSE response".to_owned()), false);
                        return;
                    }
                },
                Err(e) => {
                    deliver_msg(&handle, Msg::TransportOffline(js_error_string(e)), false);
                    return;
                }
            };
            if !resp.ok() {
                deliver_msg(&handle, Msg::TransportOffline(format!("SSE HTTP {}", resp.status())), false);
                return;
            }
            let Some(body) = resp.body() else {
                deliver_msg(&handle, Msg::TransportOffline("SSE response has no stream body".to_owned()), false);
                return;
            };
            let Ok(reader) = body.get_reader().dyn_into::<web_sys::ReadableStreamDefaultReader>() else {
                return;
            };
            let mut parser = SseParser::new();
            loop {
                let chunk_val = match JsFuture::from(reader.read()).await {
                    Ok(v) => v,
                    Err(e) => {
                        deliver_msg(&handle, Msg::TransportOffline(js_error_string(e)), false);
                        break;
                    }
                };
                let done = js_sys::Reflect::get(&chunk_val, &wasm_bindgen::JsValue::from_str("done"))
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if done {
                    for parsed in parser.finish() {
                        forward_sse(&handle, parsed);
                    }
                    deliver_msg(&handle, Msg::TransportOffline("Event stream closed".to_owned()), false);
                    break;
                }
                let Ok(val) = js_sys::Reflect::get(&chunk_val, &wasm_bindgen::JsValue::from_str("value")) else {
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
            Err(err) => deliver_msg(
                handle,
                Msg::RequestFailed {
                    message: err,
                    rollback: None,
                    approval_id: None,
                },
                false,
            ),
        }
    }

    pub fn spawn_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
        rollback: Option<OptimisticRollback>,
    ) {
        let payload = match serde_json::to_string(&body) {
            Ok(p) => p,
            Err(e) => {
                deliver_msg(
                    &handle,
                    Msg::RequestFailed {
                        message: e.to_string(),
                        rollback,
                        approval_id: None,
                    },
                    false,
                );
                return;
            }
        };
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, String> =
                fetch_json("POST", &url, config.token.as_deref(), Some(payload)).await;
            match result {
                Ok(resp) => deliver_msg(&handle, Msg::EventReceived(Box::new(resp.outcome)), false),
                Err(message) => deliver_msg(
                    &handle,
                    Msg::RequestFailed {
                        message,
                        rollback,
                        approval_id: None,
                    },
                    false,
                ),
            }
        });
    }

    /// Posts one Flow/Scene management request. Failures arrive as
    /// [`Msg::ManagementRequestFailed`] so they never raise the global error banner.
    pub fn spawn_management_request(
        handle: AppHandle<State>,
        config: ConnectionConfig,
        body: SubmitRequestBody,
    ) {
        let payload = match serde_json::to_string(&body) {
            Ok(p) => p,
            Err(e) => {
                deliver_msg(
                    &handle,
                    Msg::ManagementRequestFailed {
                        message: e.to_string(),
                    },
                    false,
                );
                return;
            }
        };
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!("{}/v1/requests", config.base_url.trim_end_matches('/'));
            let result: Result<RequestResponse, String> =
                fetch_json("POST", &url, config.token.as_deref(), Some(payload)).await;
            match result {
                Ok(resp) => deliver_msg(&handle, Msg::EventReceived(Box::new(resp.outcome)), false),
                Err(message) => {
                    deliver_msg(&handle, Msg::ManagementRequestFailed { message }, false)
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
                    message: "Invalid approval identifier".to_owned(),
                    rollback: None,
                    approval_id: Some(approval_id),
                },
                false,
            );
            return;
        }
        let payload = match serde_json::to_string(&body) {
            Ok(p) => p,
            Err(e) => {
                deliver_msg(
                    &handle,
                    Msg::RequestFailed {
                        message: e.to_string(),
                        rollback: None,
                        approval_id: Some(approval_id),
                    },
                    false,
                );
                return;
            }
        };
        wasm_bindgen_futures::spawn_local(async move {
            let url = format!(
                "{}/v1/approvals/{approval_id}",
                config.base_url.trim_end_matches('/')
            );
            let result: Result<ApprovalDecisionResponse, String> =
                fetch_json("POST", &url, config.token.as_deref(), Some(payload)).await;
            match result {
                Ok(resp) => deliver_msg(
                    &handle,
                    Msg::ApprovalConfirmed {
                        approval_id: resp.approval_id,
                        approved: resp.approved,
                    },
                    false,
                ),
                Err(message) => deliver_msg(
                    &handle,
                    Msg::RequestFailed {
                        message,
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
use native::{spawn_approval, spawn_bootstrap, spawn_management_request, spawn_request, spawn_sse};
#[cfg(target_arch = "wasm32")]
use web::{spawn_approval, spawn_bootstrap, spawn_management_request, spawn_request, spawn_sse};
