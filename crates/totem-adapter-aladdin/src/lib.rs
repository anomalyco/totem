//! `totem-adapter-aladdin`: Clean-room cloud garage door Adapter built on `totem-adapter-sdk`.
//!
//! Exposes cloud-connected garage door openers as Totem Things mounted under
//! `/aladdin/doors/{door_id}` using the canonical `cover@1` schema
//! (`totem_core::SafetyClass::Critical`).
//!
//! # Security Design
//! - **Opaque Secret Handle Only**: Declares `SecretMode::OpaqueHandle` (`secret://...`)
//!   and attaches the opaque handle via HTTP header for out-of-band egress-broker injection.
//!   Never requests `DirectLocalOnly`, never logs credentials, and never emits secrets on the bus.
//! - **Hardened HTTP Egress**: Uses `totem_adapter_sdk::HttpClient` with redirect-free requests,
//!   SSRF/cloud-metadata blocking, capped response bodies, and explicit `EgressRule` enforcement.
//! - **SafetyClass::Critical Enforcement**: Relies on `totem-core`'s `GrantTable` to downgrade
//!   unpinned grants on `cover@1` to `Ask` and enforce `deny_tainted_llm` before any command
//!   reaches the cloud API.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::EgressRule;
use totem_adapter_sdk::{
    schemas, AdapterApp, AdapterRuntime, CoverState, EgressPolicy, HandlerResponse, HttpClient,
    HttpClientConfig, RequestContext, SdkError, SdkResult,
};

/// Default HTTP header carrying the opaque `secret://` handle for egress-broker token injection.
pub const SECRET_HANDLE_HEADER: &str = "x-totem-secret-handle";

/// Default cloud API host pattern for production deployments.
pub const DEFAULT_CLOUD_HOST_PATTERN: &str = "*.aladdinconnect.example.com";

/// Cloud API representation of a garage door.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorStatus {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub state: String,
}

/// Response body returned by `GET /v1/doors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorListResponse {
    pub doors: Vec<CloudDoorStatus>,
}

/// Request body sent to `POST /v1/doors/{id}/command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorCommandRequest {
    pub action: String,
}

/// Configuration for the clean-room Aladdin cloud garage door Adapter.
#[derive(Debug, Clone)]
pub struct AladdinConfig {
    pub name: String,
    pub owned_prefix: String,
    pub api_base_url: String,
    pub secret_handle: String,
    pub egress_rule: EgressRule,
    pub clock_glob: String,
    /// Optional pre-declared door IDs mounted synchronously before `wait_ready()`.
    pub initial_doors: Vec<String>,
    pub request_timeout: Duration,
}

impl AladdinConfig {
    /// Creates a validated configuration with strict `secret://` opaque-handle checking.
    pub fn new(
        api_base_url: impl Into<String>,
        secret_handle: impl Into<String>,
        egress_rule: EgressRule,
    ) -> SdkResult<Self> {
        let api_base_url = api_base_url.into().trim_end_matches('/').to_string();
        if !api_base_url.starts_with("https://") && !api_base_url.starts_with("http://") {
            return Err(SdkError::InvalidUrl(
                "api_base_url must begin with https:// or http://".to_string(),
            ));
        }
        let secret_handle = secret_handle.into();
        validate_secret_handle(&secret_handle)?;

        Ok(Self {
            name: "aladdin".to_string(),
            owned_prefix: "/aladdin".to_string(),
            api_base_url,
            secret_handle,
            egress_rule,
            clock_glob: "/adapters/clock/**".to_string(),
            initial_doors: Vec::new(),
            request_timeout: Duration::from_secs(10),
        })
    }

    pub fn with_initial_doors<I, S>(mut self, doors: I) -> SdkResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut validated = Vec::new();
        for door in doors {
            let id = door.into();
            validate_door_id(&id)?;
            validated.push(id);
        }
        self.initial_doors = validated;
        Ok(self)
    }

    pub fn with_clock_glob(mut self, glob: impl Into<String>) -> Self {
        self.clock_glob = glob.into();
        self
    }

    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
}

fn validate_secret_handle(handle: &str) -> SdkResult<()> {
    let Some(rest) = handle.strip_prefix("secret://") else {
        return Err(SdkError::Protocol(
            "secret_handle must be an opaque 'secret://...' reference (raw tokens are forbidden)"
                .to_string(),
        ));
    };
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    {
        return Err(SdkError::Protocol(
            "secret_handle contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_door_id(id: &str) -> SdkResult<()> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(SdkError::Protocol(format!(
            "invalid door id '{id}': must be a safe single path segment"
        )));
    }
    Ok(())
}

/// Translates a cloud garage door status string into a normalized `cover@1` [`CoverState`].
pub fn door_status_to_cover(status: &str) -> CoverState {
    match status.to_ascii_lowercase().as_str() {
        "closed" => CoverState {
            position: Some(0.0),
            tilt: None,
            state: Some("closed".to_string()),
            action: None,
        },
        "open" => CoverState {
            position: Some(1.0),
            tilt: None,
            state: Some("open".to_string()),
            action: None,
        },
        "opening" => CoverState {
            position: Some(0.5),
            tilt: None,
            state: Some("opening".to_string()),
            action: None,
        },
        "closing" => CoverState {
            position: Some(0.5),
            tilt: None,
            state: Some("closing".to_string()),
            action: None,
        },
        "stopped" => CoverState {
            position: Some(0.5),
            tilt: None,
            state: Some("stopped".to_string()),
            action: None,
        },
        other => CoverState {
            position: None,
            tilt: None,
            state: Some(other.to_string()),
            action: None,
        },
    }
}

/// Resolves a normalized `cover@1` Request payload into an Aladdin cloud command verb.
pub fn cover_request_to_action(cmd: &CoverState) -> SdkResult<&'static str> {
    if let Some(action) = cmd.action.as_deref() {
        return match action.to_ascii_lowercase().as_str() {
            "open" => Ok("open"),
            "close" => Ok("close"),
            "stop" => Ok("stop"),
            other => Err(SdkError::handler(
                "invalid_cover_action",
                format!("unsupported cover action '{other}'; expected open, close, or stop"),
            )),
        };
    }
    if let Some(pos) = cmd.position {
        if !(0.0..=1.0).contains(&pos) || !pos.is_finite() {
            return Err(SdkError::handler(
                "invalid_cover_position",
                format!("cover position must be within [0.0, 1.0], got {pos}"),
            ));
        }
        return if pos >= 0.5 { Ok("open") } else { Ok("close") };
    }
    Err(SdkError::handler(
        "missing_cover_command",
        "cover@1 request must specify either 'action' (open/close/stop) or 'position' (0.0..=1.0)",
    ))
}

fn door_path(prefix: &str, door_id: &str) -> String {
    format!("{}/doors/{door_id}", prefix.trim_end_matches('/'))
}

async fn poll_and_emit_doors(
    client: &HttpClient,
    rt: &AdapterRuntime,
    base_url: &str,
    prefix: &str,
    last_states: &Mutex<HashMap<String, String>>,
    cause: Option<&totem_adapter_sdk::totem_core::Event>,
) -> SdkResult<()> {
    let url = format!("{base_url}/v1/doors");
    let list: CloudDoorListResponse = client.get_json(&url).await?;
    for door in list.doors {
        if validate_door_id(&door.id).is_err() {
            continue;
        }
        let path = door_path(prefix, &door.id);
        let handle = match rt.thing(&path) {
            Some(existing) => existing,
            None => rt.mount_thing(&path, vec![schemas::cover()], vec![schemas::cover()])?,
        };
        let unchanged = {
            let cache = last_states.lock();
            cache.get(&door.id).map(String::as_str) == Some(door.state.as_str())
        };
        if !unchanged {
            let cover = door_status_to_cover(&door.state);
            match cause {
                Some(parent) => handle.emit_typed_caused_by(parent, &cover)?,
                None => handle.emit_typed(&cover)?,
            };
            last_states.lock().insert(door.id.clone(), door.state.clone());
        }
    }
    Ok(())
}

/// Builds a runnable [`AdapterApp`] implementing the clean-room Aladdin cloud garage door Adapter.
pub fn build_aladdin_adapter(config: AladdinConfig) -> SdkResult<AdapterApp> {
    validate_secret_handle(&config.secret_handle)?;

    let http_cfg = HttpClientConfig::new(EgressPolicy::from_rule(config.egress_rule.clone()))
        .request_timeout(config.request_timeout)
        .default_header(SECRET_HANDLE_HEADER, &config.secret_handle)?;
    let http_client = HttpClient::new(http_cfg)?;

    let last_states: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let prefix = config.owned_prefix.clone();
    let base_url = config.api_base_url.clone();
    let clock_glob = config.clock_glob.clone();

    let mut builder = AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress(config.egress_rule.clone())
        .secret_opaque(&config.secret_handle)
        .bidirectional_typed_schema::<CoverState>()
        .allow_clock_ticks();

    for door_id in &config.initial_doors {
        validate_door_id(door_id)?;
        let path = door_path(&config.owned_prefix, door_id);
        builder = builder.mount_thing(&path, vec![schemas::cover()], vec![schemas::cover()])?;
    }

    let handler_client = http_client.clone();
    let handler_base_url = base_url.clone();
    let handler_states = Arc::clone(&last_states);
    let doors_glob = format!("{}/doors/*", config.owned_prefix.trim_end_matches('/'));

    builder = builder.on_request_typed::<CoverState, _, _>(
        doors_glob,
        move |req: RequestContext, cmd: CoverState| {
            let client = handler_client.clone();
            let base_url = handler_base_url.clone();
            let states = Arc::clone(&handler_states);
            async move {
                let door_id = req
                    .path()
                    .segments()
                    .last()
                    .copied()
                    .ok_or_else(|| SdkError::handler("invalid_door_path", "missing door id"))?;
                validate_door_id(door_id)?;
                let action = cover_request_to_action(&cmd)?;

                let url = format!("{base_url}/v1/doors/{door_id}/command");
                let updated: CloudDoorStatus = client
                    .post_json(
                        &url,
                        &CloudDoorCommandRequest {
                            action: action.to_string(),
                        },
                    )
                    .await?;

                states
                    .lock()
                    .insert(door_id.to_string(), updated.state.clone());
                let cover = door_status_to_cover(&updated.state);
                req.emit_typed_fact_caused_by(&cover)?;
                HandlerResponse::typed(&cover)
            }
        },
    )?;

    builder = builder.on_run(move |rt| {
        let client = http_client.clone();
        let base_url = base_url.clone();
        let prefix = prefix.clone();
        let clock_glob = clock_glob.clone();
        let states = Arc::clone(&last_states);
        async move {
            // Subscribe to clock.tick@1 immediately before any network I/O so ticks are never missed.
            let sub = rt.subscribe_clock_ticks(&clock_glob)?;
            let mut shutdown = rt.shutdown();

            if let Err(err) =
                poll_and_emit_doors(&client, &rt, &base_url, &prefix, &states, None).await
            {
                tracing::debug!(error = %err, "initial aladdin door sync skipped");
            }

            loop {
                if *shutdown.borrow() {
                    return Ok(());
                }
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                    maybe_delivery = sub.recv() => {
                        let Some(delivery) = maybe_delivery else {
                            return Ok(());
                        };
                        if let Err(err) = poll_and_emit_doors(
                            &client,
                            &rt,
                            &base_url,
                            &prefix,
                            &states,
                            Some(&delivery.event),
                        )
                        .await
                        {
                            tracing::warn!(error = %err, "aladdin clock poll iteration failed");
                        }
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                    }
                }
            }
        }
    });

    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use tokio::net::TcpListener;
    use totem_adapter_sdk::totem_core::{
        Adapter, BusAction, Grant, GrantConstraints, GrantEffect, GrantTarget, PathGlob,
        PrincipalId, PrincipalKind, SafetyClass, SandboxCapability, SchemaPattern, SecretMode,
        SubscriberClass,
    };
    use totem_adapter_sdk::TestHarness;

    #[derive(Clone)]
    struct MockAladdinState {
        expected_secret_handle: String,
        doors: Arc<Mutex<HashMap<String, String>>>,
        command_hits: Arc<AtomicUsize>,
    }

    async fn spawn_mock_aladdin_server(
        expected_secret_handle: &str,
        initial_state: &str,
    ) -> (String, MockAladdinState) {
        let mut doors = HashMap::new();
        doors.insert("bay-1".to_string(), initial_state.to_string());
        let state = MockAladdinState {
            expected_secret_handle: expected_secret_handle.to_string(),
            doors: Arc::new(Mutex::new(doors)),
            command_hits: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route("/v1/doors", get(handle_list_doors))
            .route("/v1/doors/{id}/command", post(handle_door_command))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state)
    }

    async fn handle_list_doors(
        State(state): State<MockAladdinState>,
        headers: HeaderMap,
    ) -> Result<Json<CloudDoorListResponse>, StatusCode> {
        let auth = headers
            .get(SECRET_HANDLE_HEADER)
            .and_then(|v| v.to_str().ok());
        if auth != Some(state.expected_secret_handle.as_str()) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let doors = state
            .doors
            .lock()
            .iter()
            .map(|(id, st)| CloudDoorStatus {
                id: id.clone(),
                name: Some(format!("Door {id}")),
                state: st.clone(),
            })
            .collect();
        Ok(Json(CloudDoorListResponse { doors }))
    }

    async fn handle_door_command(
        State(state): State<MockAladdinState>,
        AxumPath(id): AxumPath<String>,
        headers: HeaderMap,
        Json(req): Json<CloudDoorCommandRequest>,
    ) -> Result<Json<CloudDoorStatus>, StatusCode> {
        let auth = headers
            .get(SECRET_HANDLE_HEADER)
            .and_then(|v| v.to_str().ok());
        if auth != Some(state.expected_secret_handle.as_str()) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        state.command_hits.fetch_add(1, Ordering::SeqCst);
        let next = match req.action.as_str() {
            "open" => "open",
            "close" => "closed",
            "stop" => "stopped",
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        state.doors.lock().insert(id.clone(), next.to_string());
        Ok(Json(CloudDoorStatus {
            id,
            name: None,
            state: next.to_string(),
        }))
    }

    #[test]
    fn rejects_raw_tokens_and_declares_opaque_secret_and_critical_cover_schema() {
        assert!(AladdinConfig::new(
            "https://api.aladdinconnect.example.com",
            "raw-bearer-token-leaked",
            EgressRule::HostPattern {
                hosts: vec![DEFAULT_CLOUD_HOST_PATTERN.to_string()],
            },
        )
        .is_err());

        let cfg = AladdinConfig::new(
            "https://api.aladdinconnect.example.com",
            "secret://aladdin_oauth",
            EgressRule::HostPattern {
                hosts: vec![DEFAULT_CLOUD_HOST_PATTERN.to_string()],
            },
        )
        .unwrap()
        .with_initial_doors(["bay-1"])
        .unwrap();

        let app = build_aladdin_adapter(cfg).unwrap();
        assert!(app
            .manifest()
            .sandbox
            .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://aladdin_oauth".to_string(),
            })));
        assert_eq!(schemas::cover_schema().safety, SafetyClass::Critical);
    }

    #[tokio::test]
    async fn blocks_tainted_llm_and_enforces_critical_ask_before_hitting_cloud_api() {
        let (base_url, mock_state) =
            spawn_mock_aladdin_server("secret://aladdin_oauth", "closed").await;

        let harness = TestHarness::new();
        let cfg = AladdinConfig::new(
            base_url,
            "secret://aladdin_oauth",
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
        )
        .unwrap()
        .with_initial_doors(["bay-1"])
        .unwrap();

        let app = Arc::new(build_aladdin_adapter(cfg).unwrap());

        // Create a non-pinned path-glob grant for an operator BEFORE mounting the door
        // so SafetyClass::Critical automatically downgrades the newly mounted door to Ask!
        let operator = harness
            .register_principal(
                "/principals/operator",
                PrincipalKind::Human,
                SubscriberClass::Standard,
            )
            .unwrap();
        harness
            .allow(
                &operator,
                BusAction::Request,
                "/aladdin/**",
                SchemaPattern::Exact(schemas::cover()),
            )
            .unwrap();
        harness
            .allow(
                &operator,
                BusAction::Receive,
                "/aladdin/**",
                SchemaPattern::Any,
            )
            .unwrap();

        // Register an LLM agent with `deny_tainted_llm: true` on `/aladdin/**`.
        let llm_agent = harness
            .register_principal(
                "/agents/assistant",
                PrincipalKind::LlmAgent,
                SubscriberClass::Agent,
            )
            .unwrap();
        harness
            .grant(
                Grant::new(
                    llm_agent.clone(),
                    BusAction::Request,
                    GrantTarget::PathGlob(PathGlob::new("/aladdin/**").unwrap()),
                    SchemaPattern::Exact(schemas::cover()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                )
                .with_constraints(GrantConstraints {
                    deny_tainted_llm: true,
                    ..Default::default()
                }),
            )
            .unwrap();

        let adapter_principal = app.manifest().principal.clone();
        harness.mount_app(app).await.unwrap();

        // Pin adapter's own Emit/Receive and operator's Receive grants on the newly mounted
        // Critical cover@1 ThingId; keep operator's Request grant unpinned so actuation triggers Ask!
        harness
            .pin_path(
                &adapter_principal,
                BusAction::Emit,
                "/aladdin/doors/bay-1",
                SchemaPattern::Exact(schemas::cover()),
            )
            .unwrap();
        harness
            .pin_path(
                &adapter_principal,
                BusAction::Receive,
                "/aladdin/doors/bay-1",
                SchemaPattern::Exact(schemas::cover()),
            )
            .unwrap();
        harness
            .pin_path(
                &operator,
                BusAction::Receive,
                "/aladdin/doors/bay-1",
                SchemaPattern::Exact(schemas::cover()),
            )
            .unwrap();
        // Pin TestHarness's root observer Receive grant on the newly mounted Critical ThingId
        // so next_fact_matching receives cover@1 Facts.
        harness
            .pin_path(
                &PrincipalId::root(),
                BusAction::Receive,
                "/aladdin/doors/bay-1",
                SchemaPattern::Exact(schemas::cover()),
            )
            .unwrap();

        // Clock-driven poll syncs initial closed state via GET /v1/doors.
        harness
            .emit_clock_tick("/adapters/clock/aladdin-poll", "aladdin-poll", 1)
            .unwrap();
        let initial_fact = harness
            .next_fact_matching("/aladdin/doors/bay-1", schemas::cover(), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(initial_fact.payload["state"], "closed");

        // 1. Tainted LLM Agent request is DENIED by totem-core before hitting the cloud API!
        let door_tid = harness
            .bus()
            .paths()
            .resolve(&totem_adapter_sdk::totem_core::Path::new("/aladdin/doors/bay-1").unwrap())
            .unwrap();
        let mut tainted_req = totem_adapter_sdk::totem_core::Event::request(
            door_tid,
            totem_adapter_sdk::totem_core::Path::new("/aladdin/doors/bay-1").unwrap(),
            schemas::cover(),
            json!({ "action": "open" }),
            2_000,
            llm_agent.clone(),
            totem_adapter_sdk::totem_core::Origin::LlmDerived,
        );
        tainted_req.provenance.tainted_by_external = true;
        let tainted_res = harness.bus().request(tainted_req).await;
        assert!(
            matches!(
                tainted_res,
                Err(totem_adapter_sdk::totem_core::CoreError::Denied(_))
            ) || matches!(
                tainted_res,
                Ok(ref ev)
                    if matches!(
                        ev.kind,
                        totem_adapter_sdk::totem_core::EventKind::Rejection { .. }
                    )
            ),
            "tainted LLM request must be blocked by totem-core"
        );
        assert_eq!(
            mock_state.command_hits.load(Ordering::SeqCst),
            0,
            "blocked LLM request must NEVER reach the garage cloud API"
        );

        // 2. Operator's unpinned Allow on Critical cover@1 triggers Ask; Human approves -> opens!
        let pending = harness
            .assert_ask_required(
                &operator,
                "/aladdin/doors/bay-1",
                schemas::cover(),
                json!({ "action": "open" }),
            )
            .await;
        assert_eq!(mock_state.command_hits.load(Ordering::SeqCst), 0);

        let resp = pending.approve().await.unwrap();
        assert_eq!(resp.schema, schemas::cover());
        assert_eq!(resp.payload["state"], "open");
        assert_eq!(resp.payload["position"], 1.0);
        assert_eq!(mock_state.command_hits.load(Ordering::SeqCst), 1);

        // 3. Human-approved close request closes the door cleanly.
        let close_pending = harness
            .assert_ask_required(
                &operator,
                "/aladdin/doors/bay-1",
                schemas::cover(),
                json!({ "action": "close" }),
            )
            .await;
        let close_resp = close_pending.approve().await.unwrap();
        assert_eq!(close_resp.payload["state"], "closed");
        assert_eq!(close_resp.payload["position"], 0.0);
        assert_eq!(mock_state.command_hits.load(Ordering::SeqCst), 2);

        // 4. Denied Ask NEVER hits the cloud garage API.
        let denied_pending = harness
            .assert_ask_required(
                &operator,
                "/aladdin/doors/bay-1",
                schemas::cover(),
                json!({ "action": "open" }),
            )
            .await;
        let denied_resp = denied_pending.deny("operator declined").await.unwrap();
        assert!(matches!(
            denied_resp.kind,
            totem_adapter_sdk::totem_core::EventKind::Rejection { .. }
        ));
        assert_eq!(mock_state.command_hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn rejects_invalid_door_ids_and_unsupported_cover_actions() {
        assert!(validate_door_id("../escape").is_err());
        assert!(validate_door_id("bay/1").is_err());
        assert!(validate_door_id("bay-1").is_ok());

        let bad = CoverState {
            action: Some("self_destruct".to_string()),
            ..Default::default()
        };
        assert!(cover_request_to_action(&bad).is_err());
        assert_eq!(
            cover_request_to_action(&CoverState {
                position: Some(0.0),
                ..Default::default()
            })
            .unwrap(),
            "close"
        );
        assert_eq!(
            cover_request_to_action(&CoverState {
                position: Some(1.0),
                ..Default::default()
            })
            .unwrap(),
            "open"
        );
    }
}
