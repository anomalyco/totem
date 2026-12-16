use super::*;
use wrath_protocol::answer::{DeviceAnswer, RefusalCode};

impl McpServer {
    pub(super) async fn exec_send_request(&self, id: Value, args: Value) -> JsonRpcResponse {
        let parsed: RequestToolArgs = match serde_json::from_value(args.clone()) {
            Ok(a) => a,
            Err(_) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    argument_problem("send_device_request", &args),
                    None,
                );
            }
        };

        let Ok(path) = Path::new(&parsed.path) else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "The path must be a technical path from list_technical_paths, for example /home/hall/light.",
                None,
            );
        };
        let Ok(schema) = SchemaName::parse(&parsed.schema) else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "The schema must be a message type in name@major form, for example switch@1.",
                None,
            );
        };
        let deadline_ms =
            clamp_deadline_ms(parsed.deadline_ms.or(parsed.timeout_ms).unwrap_or(5_000));
        let what = format!("This request to {}", device_words(&path));
        let body = SubmitRequestBody {
            path, schema, payload: parsed.payload, deadline_ms, caused_by: parsed.caused_by.map(EventId),
        };
        let result = match self.submit_request(body, None, &what).await {
            Ok(reply) if matches!(reply.outcome.kind, EventKind::Response { .. }) => tool_ok(&json!({
                "status": "ok",
                "correlation_id": reply.correlation_id,
                "outcome": reply.outcome,
            })),
            Ok(reply) => tool_ok(&reply),
            Err(problem) => problem,
        };
        JsonRpcResponse::ok(id, result)
    }

    pub(super) async fn submit_request(
        &self,
        body: SubmitRequestBody,
        expected: Option<Uuid>,
        what: &str,
    ) -> Result<Box<RequestResponse>, Value> {
        let (asked_path, asked_schema) = (body.path.clone(), body.schema.clone());
        let sent = self.send_watching(body, expected, None).await;
        let result = match sent {
            Sent::Reply(reply) => match &reply.outcome.kind {
                EventKind::Rejection { reason, .. } => {
                    if matches!(reason, RejectionReason::Timeout) {
                        let (name, kind) = self.target_name_and_kind(&asked_path, &asked_schema).await;
                        if let Some(slow) = SlowChange::of(kind) {
                            return Err(
                                tool_error(&json!({
                                    "status": "not_confirmed",
                                    "message": slow.may_still_be_going(&name),
                                    "correlation_id": reply.correlation_id,
                                })),
                            );
                        }
                    }
                    tool_error(&json!({
                        "status": rejection_status(reason),
                        "message": refusal_for(&asked_path, &asked_schema, reason)
                            .unwrap_or_else(|| rejection_message(reason, what)),
                        "correlation_id": reply.correlation_id,
                    }))
                }
                _ if answered_failure(&reply.outcome) => {
                    let (name, kind) = self.target_name_and_kind(&asked_path, &asked_schema).await;
                    if let Some((status, message)) =
                        device_answer_words(&reply.outcome.payload, &name, kind)
                    {
                        tool_error(&json!({
                            "status": status,
                            "message": message,
                            "correlation_id": reply.correlation_id,
                            "answer": reply.outcome.payload,
                        }))
                    } else {
                        tool_error(&json!({
                            "status": "failed",
                            "message": format!("{what} did not work: the device answered that it could not do it."),
                            "correlation_id": reply.correlation_id,
                            "answer": reply.outcome.payload,
                        }))
                    }
                }
                _ => return Ok(reply),
            },
            Sent::Pending { approval_id } => pending_result(approval_id, what),
            Sent::Denied => match refusal_for(
                &asked_path,
                &asked_schema,
                &RejectionReason::Denied { detail: String::new() },
            ) {
                Some(message) => tool_error(&json!({ "status": "denied", "message": message })),
                None => denied_result(what),
            },
            Sent::Failed(err) => self.client_err(&err),
            Sent::Stopped => worker_stopped(),
        };
        Err(result)
    }

    /// Submits a request as this assistant and watches for the hub asking a person to
    /// approve it.
    ///
    /// `caller_caused_by` is sent as the request's cause. When a matching approval request
    /// appears, this returns [`Sent::Pending`] while the request itself stays open on the hub
    /// until a person answers or it expires.
    pub(super) async fn send_watching(
        &self,
        body: SubmitRequestBody,
        expected: Option<Uuid>,
        key: Option<String>,
    ) -> Sent {
        // Ensure the SSE watcher for `grant.ask@1` is connected and resolve our
        // exact authenticated principal before submitting the request.
        if let Err(err) = self.index.read().await { return Sent::from_error(err); }
        let my_principal = self.auth.borrow().grants().map(|access| access.principal.clone());
        let mut ask_rx = self.index.asks.subscribe();

        let path = body.path.clone();
        let schema = body.schema.clone();
        let request_payload = body.payload.clone();

        // Spawn POST /v1/requests in a background task so that if a Grant suspends
        // the request on `Ask`, returning `pending_approval` keeps the HTTP request
        // open on `wrath-server` until an authorized human approves or denies it.
        let client = self.client.clone();
        let (done_tx, mut done_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = done_tx.send(client.send_bound_request(&body, expected, key.as_deref()).await);
        });

        loop {
            tokio::select! {
                res = &mut done_rx => {
                    return match res {
                        Ok(Ok(reply)) => Sent::Reply(Box::new(reply)),
                        Ok(Err(err)) => Sent::from_error(err),
                        Err(_) => Sent::Stopped,
                    };
                }
                ask_msg = ask_rx.recv() => {
                    match ask_msg {
                        Ok(ask) => {
                            // Strictly match by known principal AND local canonical payload hash
                            // (never path + schema alone), plus claim uniqueness on approval_id.
                            let Some(ref principal) = my_principal else {
                                continue;
                            };
                            if ask.principal != *principal
                                || ask.path != path
                                || ask.schema != schema
                            {
                                continue;
                            }
                            let expected_hash = compute_request_payload_hash(
                                ask.thing_id,
                                &schema,
                                &request_payload,
                            );
                            if ask.payload_hash != expected_hash {
                                continue;
                            }
                            if !self.claimed_asks.lock().await.try_claim(ask.approval_id) {
                                continue;
                            }
                            return Sent::Pending { approval_id: ask.approval_id };
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => {
                            return match done_rx.await {
                                Ok(Ok(reply)) => Sent::Reply(Box::new(reply)),
                                Ok(Err(err)) => Sent::from_error(err),
                                Err(_) => Sent::Stopped,
                            };
                        }
                    }
                }
            }
        }
    }

    /// Refresh through the sole SSE writer. Never repeat a command against
    /// the replacement: the caller chose the original device.
    async fn device_replaced(&self) -> Value {
        self.index.dirty();
        tool_error(&json!({"status":"device_replaced","message":"This device has changed. Check the device directory."}))
    }

    /// Resolves the friendly name and kind of a device targeted by `send_device_request`,
    /// falling back to the path words and schema-inferred kind if the device is not listed.
    async fn target_name_and_kind(&self, path: &Path, schema: &SchemaName) -> (String, DeviceKind) {
        if let Ok(list) = self.index.read().await {
            if let Some(device) = list.get(path.as_str()) {
                return (device.name.clone(), effective_kind(device.kind, schema.as_str()));
            }
        }
        (device_words(path), kind_of_schema(schema.as_str()))
    }

    pub(super) async fn exec_undo_action(&self, id: Value, args: Value) -> JsonRpcResponse {
        let Ok(undo) = serde_json::from_value::<wrath_protocol::UndoAction>(args) else {
            return JsonRpcResponse::ok(id,tool_error(&json!({"status":"invalid_arguments","message":"Use one undo token."})));
        };
        let result = match self.client.undo_action(&undo).await {
            Ok(report) => {
                let inventory = self.index.read().await.ok();
                let targets = |ids: Vec<Uuid>| ids.into_iter().map(|id| {
                    inventory.as_ref().and_then(|list|list.devices.iter().find(|d|d.id == id))
                        .map_or_else(|| json!({"id":id}), |d| json!({"id":id,"name":d.name,"room":d.room}))
                }).collect::<Vec<_>>();
                let mut body = json!({"reverted":targets(report.reverted),"skipped_modified":targets(report.skipped_modified)});
                if report.unconfirmed.is_empty() {
                    tool_ok(&body)
                } else {
                    body["unconfirmed"] = json!(targets(report.unconfirmed));
                    body["status"] = json!("not_confirmed");
                    body["message"] = json!("Some changes could not be confirmed. Check those devices.");
                    tool_error(&body)
                }
            }
            Err(ClientError::Api {code, ..}) if code == "undo_expired_or_not_found" =>
                tool_error(&json!({"status":code,"code":code,"message":"This change can no longer be undone."})),
            Err(error) => self.client_err(&error),
        };
        JsonRpcResponse::ok(id,result)
    }

    pub(super) async fn exec_control_device(&self, id: Value, args: Value, approval: Option<wrath_core::safety::ApprovalReason>) -> JsonRpcResponse {
        let parsed: ControlToolArgs = match serde_json::from_value(args.clone()) {
            Ok(a) => a,
            Err(_) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    argument_problem("control_device", &args),
                    None,
                );
            }
        };
        let action = match control_action(
            &parsed.action,
            parsed.value,
            parsed.option.as_deref(),
            parsed.color.as_deref(),
            parsed.seconds,
        ) {
            Ok(action) => action,
            Err(message) => {
                if parsed.action == "identify" {
                    let limit = Action::Identify { seconds: None }.input_clamp(control::IDENTIFY_REQUEST, &[]);
                    return JsonRpcResponse::ok(id, tool_error(&json!({
                        "status":"invalid_action", "code":McpErrorCode::ValueOutOfClampedRange,
                        "message":message, "clamps":[limit]
                    })));
                }
                return JsonRpcResponse::ok(
                    id,
                    tool_error(&json!({ "status": "invalid_action", "message": message })),
                );
            }
        };
        let inventory = match self.index.read().await {
            Ok(list) => list,
            Err(err) => return JsonRpcResponse::ok(id, self.client_err(&err)),
        };
        let device = match discovery::resolve(&inventory, &parsed.device, Some(&action)) {
            Ok(device) => device.clone(),
            Err(error) => return JsonRpcResponse::ok(id,tool_error(&error)),
        };
        let accepted = inventory.schemas(&device);
        let done_words = control::done_words(&action);
        let plan = match control::plan(&device, &accepted, action.clone()) {
            Ok(plan) => plan,
            Err(cannot) => {
                if let Some(limit) = inventory.input_limit(&device, &parsed.action) {
                    return JsonRpcResponse::ok(id, tool_error(&json!({
                        "status":"out_of_range", "message":cannot.0, "clamps":[limit],
                    })));
                }
                return JsonRpcResponse::ok(
                    id,
                    tool_error(&json!({
                        "status": "not_supported",
                        "message": cannot_words(&cannot.0, &inventory.actions(&device)),
                    })),
                );
            }
        };
        // A toggle goes to the hub, which decides on or off one toggle at a time per device.
        let (Ok(path), Ok(schema)) = (
            Path::new(plan.via.as_deref().unwrap_or(device.path.as_str())),
            SchemaName::parse(&plan.schema),
        ) else {
            return JsonRpcResponse::ok(id, worker_stopped());
        };
        let kind = effective_kind(device.kind, &plan.schema);
        let deadline_ms = wrath_protocol::deadlines::default_deadline_ms(kind, CONTROL_DEADLINE_MS);
        if parsed.idempotency_key.as_deref().is_some_and(|key| !wrath_protocol::valid_change_key(key)) {
            return JsonRpcResponse::ok(id, tool_error(&json!({"status":"invalid_arguments","message":"Use 1 to 128 visible ASCII characters for the key."})));
        }
        let key = parsed.idempotency_key.or_else(|| (SlowChange::of(kind).is_some() || kind == DeviceKind::Thermostat)
            .then(|| Uuid::now_v7().to_string()));
        let mut request = SubmitRequestBody {
            path,schema,payload:plan.payload.clone(),deadline_ms,caused_by:parsed.caused_by.map(EventId),
        };
        if plan.is_toggle() {
            request.payload["expected_id"] = json!(device.id);
            request.payload["dry_run"] = json!(parsed.dry_run);
        }
        let device_json = json!({ "id": device.id, "name": device.name, "room": device.room });
        if let Some(reason) = approval {
            if plan.is_toggle() {
                return JsonRpcResponse::ok(id,tool_error(&json!({"status":"invalid_arguments",
                    "message":"Ask for an exact setting, such as turn_on or turn_off."})));
            }
            let body = wrath_protocol::RequestApproval { device_id: device.id, request, reason: reason.into_string() };
            let result = match self.client.request_approval(&body).await {
                Ok(ticket) => {
                    let mut ticket = json!(ticket);
                    ticket["status"] = json!("pending");
                    ticket["device_name"] = json!(device.name);
                    ticket["room"] = json!(device.room);
                    tool_ok(&ticket)
                }
                Err(ClientError::Api { code, .. }) if code == "device_replaced" => self.device_replaced().await,
                Err(error) => self.client_err(&error),
            };
            return JsonRpcResponse::ok(id,result);
        }
        if parsed.dry_run && !plan.is_toggle() {
            let result = match self.client.preview_request(&request).await {
                Ok(gate) if gate.revision.thing_id.id == device.id => {
                    if inventory.policy(&device).is_some_and(|p| p.hazard != gate.hazard || p.active_override != gate.active_override) {
                        self.index.dirty();
                    }
                    outcomes::preview(&gate,&request,&device,&action,&plan.doing)
                }
                Ok(_) => self.device_replaced().await,
                Err(err) => self.client_err(&err),
            };
            return JsonRpcResponse::ok(id,result);
        }
        let sent = self.send_watching(request.clone(), (!plan.is_toggle()).then_some(device.id),
            if parsed.dry_run { None } else { key.clone() }).await;
        let toggle_refusal = match &sent {
            Sent::Reply(reply) if plan.is_toggle() => match DeviceAnswer::parse(&reply.outcome.payload) {
                DeviceAnswer::Refused(detail) => Some(detail.code),
                DeviceAnswer::Accepted { .. } => None,
            },
            _ => None,
        };
        let replaced = toggle_refusal == Some(RefusalCode::DeviceReplaced)
            || matches!(&sent, Sent::Failed(ClientError::Api { status: 409, code, .. }) if code == "device_replaced");
        if replaced {
            return JsonRpcResponse::ok(id, self.device_replaced().await);
        }
        // The toggle deputy returns the same planned child on a live
        // policy refusal as it does on preview. Never replay a toggle.
        #[derive(Deserialize)]
        struct Preview {
            plan: wrath_core::safety::ActuationPlan,
            schema: SchemaName,
            payload: Value,
        }
        #[derive(Deserialize)]
        struct Answer {
            preview: Preview,
        }
        let preview = match &sent {
            Sent::Reply(reply) if parsed.dry_run || toggle_refusal == Some(RefusalCode::NotAllowed) => {
                Answer::deserialize(&reply.outcome.payload).ok().map(|answer| answer.preview)
            }
            _ => None,
        };
        if parsed.dry_run || preview.is_some() {
            let result = match (sent, preview) {
                (Sent::Reply(_), Some(Preview { plan: gate, schema, payload }))
                    if gate.revision.thing_id.id == device.id
                        && (parsed.dry_run || gate.admit(false).is_err()) => {
                    request.schema = schema;
                    request.payload = payload;
                    outcomes::preview(&gate, &request, &device, &action, &plan.doing)
                }
                (Sent::Failed(err), _) => self.client_err(&err),
                _ => denied_result(&plan.doing),
            };
            return JsonRpcResponse::ok(id, result);
        }
        let refused = matches!(sent, Sent::Denied)
            || matches!(&sent, Sent::Failed(ClientError::Api { status: 422, code, .. }) if code == "invalid_payload");
        if refused && !plan.is_toggle() {
            if let Ok(gate) = self.client.preview_request(&request).await {
                if gate.revision.thing_id.id == device.id && gate.admit(false).is_err() {
                    return JsonRpcResponse::ok(id,outcomes::preview(&gate,&request,&device,&action,&plan.doing));
                }
            }
        }
        // A group answers for each of its devices: say which did it and which did not.
        let group = match &sent {
            Sent::Reply(reply) if matches!(reply.outcome.kind, EventKind::Response { .. }) => {
                control::group_outcome(&reply.outcome.payload).filter(|g| !g.is_complete())
            }
            _ => None,
        };
        let helper_refusal = match &sent {
            Sent::Reply(reply) => control::helper_refusal(&device.name, &plan, &reply.outcome.payload),
            _ => None,
        };
        // A door's or lock's own answer: one it sent and did not see finish may still be moving.
        let door_words = match &sent {
            Sent::Reply(reply) => device_answer_words(&reply.outcome.payload, &device.name, kind),
            _ => None,
        };
        let change = match &sent { Sent::Reply(reply) => reply.change, _ => None };
        let applied = |mut body:Value| {
            if let Some(undo) = outcomes::undo(change) { body["undo"] = undo; }
            tool_ok(&body)
        };
        let result = match &sent {
            Sent::Reply(_) if group.is_some() => {
                let group = group.unwrap_or(control::GroupOutcome { changed: Vec::new(), not_done: Vec::new() });
                let message = group.words(&device.name, done_words, |path| {
                    inventory.get(path).map(|d| d.name.clone())
                });
                tool_error(&json!({
                    "outcome":if group.changed.is_empty() { ActionOutcome::Refused } else { ActionOutcome::Partial },
                    "applied":group.changed,"excluded":group.not_done,
                    "status": if group.changed.is_empty() { "failed" } else { "partly_done" },
                    "message": message,
                    "device": device_json,
                }))
            }
            Sent::Reply(_) if helper_refusal.is_some() => tool_error(&json!({
                "status": "not_accepted",
                "message": helper_refusal.unwrap_or_default(),
                "device": device_json,
            })),
            Sent::Reply(_) if door_words.is_some() => {
                let (status, message) = door_words.unwrap_or_default();
                let mut body = json!({"status":status,"message":message,"device":device_json,"outcome":ActionOutcome::Refused});
                if let ("not_confirmed",Some(key)) = (status,key.as_deref()) {
                    body["outcome"] = json!(ActionOutcome::InFlight);
                    body["settlement"] = json!(Settlement::InFlightSlowChange{idempotency_key:key});
                }
                tool_error(&body)
            }
            Sent::Reply(reply) => match &reply.outcome.kind {
                EventKind::Rejection { reason, .. } => {
                    let (status, message) = control_rejection(reason, &plan.doing, &device.name, kind);
                    let mut body = json!({"outcome":ActionOutcome::Refused,"status":status,"message":message,"device":device_json});
                    if let RejectionReason::RateLimited { retry_after_ms } = reason {
                        body["retry_after_ms"] = json!(retry_after_ms);
                    }
                    if let (RejectionReason::Timeout,Some(key)) = (reason,key.as_deref()) {
                        body["outcome"] = json!(ActionOutcome::InFlight);
                        body["settlement"] = json!(Settlement::InFlightSlowChange{idempotency_key:key});
                    }
                    tool_error(&body)
                }
                EventKind::Response { .. } if plan.is_toggle() => {
                    match (
                        toggle_refused_for_now(&plan.doing, toggle_refusal, &reply.outcome.payload)
                            .or_else(|| control::toggle_refusal(&device.name, &reply.outcome.payload)),
                        control::toggled(&device.name, &reply.outcome.payload),
                    ) {
                        (Some((status, message)), _) => tool_error(&json!({
                            "status": status,
                            "message": message,
                            "device": device_json,
                        })),
                        (None, Some(done)) => applied(json!({
                            "status": "ok",
                            "outcome":ActionOutcome::Applied,"settlement":Settlement::Confirmed,
                            "idempotency_key":key,"applied":[{"target":device_json,"schema":request.schema,"payload":request.payload}],
                            "message": done,
                            "device": device_json,
                        })),
                        (None, None) => tool_error(&json!({
                            "status": "failed",
                            "message": format!(
                                "{} did not work: {} answered that it could not do it. It may be off or unreachable.",
                                plan.doing, device.name
                            ),
                            "device": device_json,
                        })),
                    }
                }
                _ if answered_failure(&reply.outcome) => tool_error(&json!({
                    "status": "failed",
                    "message": format!(
                        "{} did not work: {} answered that it could not do it. It may be off or unreachable.",
                        plan.doing, device.name
                    ),
                    "device": device_json,
                })),
                _ => {
                    if let Some(message) = control::contradicted(&device.name, &plan, &reply.outcome.payload) {
                        tool_error(&json!({
                            "status": "not_confirmed",
                            "message": message,
                            "device": device_json,
                        }))
                    } else {
                        if let (Some(wrath_core::safety::ChangeReceipt::AwaitingReport),Some(key)) = (change,key.as_deref()) {
                            return JsonRpcResponse::ok(id,tool_ok(&json!({
                                "outcome":ActionOutcome::InFlight,"status":"in_flight","device":device_json,
                                "settlement":Settlement::InFlightSlowChange{idempotency_key:key},
                                "message":"Waiting for the device to confirm. Check again with the same key."
                            })));
                        }
                        applied(json!({
                            "status": "ok",
                            "outcome":ActionOutcome::Applied,"settlement":Settlement::Confirmed,
                            "idempotency_key":key,"applied":[{"target":device_json,"schema":request.schema,"payload":request.payload}],
                            "message": control::settled(&device.name, &plan, &reply.outcome.payload),
                            "device": device_json,
                        }))
                    }
                }
            },
            Sent::Pending { approval_id } => pending_result(*approval_id, &plan.doing),
            // The hub toggles for whoever may turn the device on and off; this access may not.
            Sent::Denied if plan.is_toggle() => tool_error(&json!({
                "status": "not_allowed",
                "message": format!(
                    "This access can't turn {} on or off, so it can't toggle it either.",
                    device.name
                ),
                "device": device_json,
            })),
            Sent::Denied => denied_result(&plan.doing),
            Sent::Failed(ClientError::Api { code, .. }) if code == "in_flight" => tool_ok(&json!({
                "outcome":ActionOutcome::InFlight,"status":"in_flight","device":device_json,
                "settlement":Settlement::InFlightSlowChange{idempotency_key:key.as_deref().unwrap_or_default()},
                "message":"The original change is still in progress. Do not repeat it."
            })),
            Sent::Failed(err) => self.client_err(err),
            Sent::Stopped => worker_stopped(),
        };
        JsonRpcResponse::ok(id, result)
    }
}

/// A toggle the hub refused for now, with when to try again, worded like every other change
/// refused for now: `doing` is the change in words ("Toggling Porch light").
fn toggle_refused_for_now(doing: &str, code: Option<RefusalCode<'_>>, answer: &Value) -> Option<(&'static str, String)> {
    #[derive(Deserialize)]
    struct Retry {
        retry_after_secs: u64,
    }
    let code = code?;
    let secs = Retry::deserialize(answer).ok()?.retry_after_secs.max(1);
    let unit = if secs == 1 { "second" } else { "seconds" };
    match code {
        RefusalCode::TooManyChanges => Some((
            "rate_limited",
            format!("{doing} was refused because too many changes were asked for at once. Try again in {secs} {unit}."),
        )),
        RefusalCode::Busy => Some((
            "busy",
            format!("{doing} was refused because too many toggles are waiting. Try again in {secs} {unit}."),
        )),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
struct RequestToolArgs {
    path: String,
    schema: String,
    payload: Value,
    #[serde(default)]
    deadline_ms: Option<u64>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    caused_by: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlToolArgs {
    #[serde(default)]
    dry_run: bool,
    idempotency_key: Option<String>,
    caused_by: Option<Uuid>,
    device: String,
    action: String,
    #[serde(default)]
    value: Option<f64>,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    option: Option<String>,
    #[serde(default)]
    seconds: Option<i64>,
}

/// The actions `control_device` accepts.
pub(super) const CONTROL_ACTIONS: [&str; 30] = [
    "turn_on",
    "turn_off",
    "toggle",
    "set_brightness",
    "set_temperature",
    "set_mode",
    "set_position",
    "set_volume",
    "set_speed",
    "set_color",
    "set_color_temperature",
    "lock",
    "unlock",
    "open",
    "close",
    "arm_home",
    "arm_away",
    "arm_night",
    "disarm",
    "set_value",
    "choose_option",
    "count_up",
    "count_down",
    "reset_count",
    "start_timer",
    "pause_timer",
    "resume_timer",
    "cancel_timer",
    "finish_timer",
    "identify",
];

/// A value, option and color `word` can be asked with on `device`, to learn whether it takes it.
pub(super) fn sample_for(word: &str, device: &Device) -> (Option<f64>, Option<&'static str>, Option<&'static str>) {
    match word {
        "set_temperature" => (Some(20.0), None, None),
        "set_color" => (None, None, Some("#FF6A00")),
        "set_color_temperature" => (Some(3000.0), None, None),
        // A number in the hub takes a value within its own range.
        "set_value" => (Some(device.state.get("min").and_then(Value::as_f64).unwrap_or(0.0)), None, None),
        "choose_option" => (None, Some("next"), None),
        "set_mode" => (None, Some("heat"), None),
        _ => (Some(50.0), None, None),
    }
}

/// Why a device can't do something, ending with what it can do, as `control_device` names it.
pub(super) fn cannot_words(why: &str, can: &[&str]) -> String {
    let why = why.split(" It can: ").next().unwrap_or(why).trim_end();
    let why = why.split(" It only reports its state.").next().unwrap_or(why).trim_end();
    if can.is_empty() {
        why.to_owned()
    } else {
        format!("{why} It can: {}.", can.join(", "))
    }
}

/// Turns a `control_device` action word (and its value, option, color or seconds) into an [`Action`].
pub(super) fn control_action(
    word: &str,
    value: Option<f64>,
    option: Option<&str>,
    color: Option<&str>,
    seconds: Option<i64>,
) -> Result<Action, String> {
    let value = value.filter(|v| v.is_finite());
    let setting = |setting: Setting| match value {
        Some(v) => Ok(Action::Set(setting, v)),
        None => Err(format!("{word} needs a number in 'value'.")),
    };
    match word {
        "turn_on" => Ok(Action::On),
        "turn_off" => Ok(Action::Off),
        "toggle" => Ok(Action::Toggle),
        "set_brightness" => setting(Setting::Brightness),
        "set_temperature" => setting(Setting::Temperature),
        "set_mode" => option
            .and_then(ThermostatMode::parse)
            .map(Action::Mode)
            .ok_or_else(|| format!("{word} needs heat, cool, auto or off in 'option'.")),
        "set_position" => setting(Setting::Position),
        "set_volume" => setting(Setting::Volume),
        "set_speed" => setting(Setting::Speed),
        "set_color" => {
            let raw = color.or(option).map(str::trim).filter(|s| !s.is_empty());
            let Some(raw) = raw else {
                return Err(format!(
                    "{word} needs a color in 'color', for example #FF6A00, rgb(255, 106, 0) or orange."
                ));
            };
            control::parse_color(raw)
                .map(|c| Action::SetColor {
                    hue: c.hue,
                    saturation: c.saturation,
                })
                .map_err(|err| format!("{word} could not read '{raw}': {err}"))
        }
        "set_color_temperature" => setting(Setting::ColorTemperature),
        "lock" => Ok(Action::Lock),
        "unlock" => Ok(Action::Unlock),
        "open" => Ok(Action::Open),
        "close" => Ok(Action::Close),
        "arm_home" => Ok(Action::Arm(ArmMode::Home)),
        "arm_away" => Ok(Action::Arm(ArmMode::Away)),
        "arm_night" => Ok(Action::Arm(ArmMode::Night)),
        "disarm" => Ok(Action::Disarm),
        "set_value" => value
            .map(Action::SetValue)
            .ok_or_else(|| format!("{word} needs a number in 'value'.")),
        "choose_option" => option
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .map(|o| Action::Choose(o.to_owned()))
            .ok_or_else(|| {
                format!("{word} needs one of the device's options in 'option' (or next or previous).")
            }),
        "count_up" => Ok(Action::Count(Count::Up)),
        "count_down" => Ok(Action::Count(Count::Down)),
        "reset_count" => Ok(Action::Count(Count::Reset)),
        "start_timer" => Ok(Action::Timer(TimerCommand::Start(value.filter(|v| *v > 0.0)))),
        "pause_timer" => Ok(Action::Timer(TimerCommand::Pause)),
        "resume_timer" => Ok(Action::Timer(TimerCommand::Resume)),
        "cancel_timer" => Ok(Action::Timer(TimerCommand::Cancel)),
        "finish_timer" => Ok(Action::Timer(TimerCommand::Finish)),
        "identify" => {
            let secs = match seconds {
                None => None,
                Some(raw) => {
                    let valid = u16::try_from(raw).ok().filter(|n| {
                        (control::MIN_IDENTIFY_SECS..=control::MAX_IDENTIFY_SECS).contains(n)
                    });
                    let Some(valid) = valid else {
                        return Err(format!(
                            "Identify duration must be between {} and {} seconds.",
                            control::MIN_IDENTIFY_SECS,
                            control::MAX_IDENTIFY_SECS
                        ));
                    };
                    Some(valid)
                }
            };
            Ok(Action::Identify { seconds: secs })
        }
        other => Err(format!(
            "'{other}' is not an action. Use one of: {}.",
            CONTROL_ACTIONS.join(", ")
        )),
    }
}

/// A device's technical path in words, for messages: `/home/hall/front-door` -> `front door`.
pub(super) fn device_words(path: &Path) -> String {
    let words = |raw: &str| raw.replace(['-', '_'], " ");
    match path.as_str().strip_prefix("/adapters/") {
        // The routines engine is where routines and scenes are asked for.
        Some("flow") => "the hub's routines and scenes".to_owned(),
        Some(part) => format!("the {} integration", words(part.split('/').next().unwrap_or(part))),
        None => words(path.as_str().rsplit('/').next().unwrap_or("")),
    }
}

/// A refusal that has words of its own, rather than the general sentence for its reason.
pub(super) fn refusal_for(path: &Path, schema: &SchemaName, reason: &RejectionReason) -> Option<String> {
    let RejectionReason::Denied { .. } = reason else {
        return None;
    };
    (path.as_str() == "/adapters/flow" && schema.as_str() == "flow.run.request@1").then(|| {
        "This assistant may see routines but not run them. Ask the person to run the routine."
            .to_owned()
    })
}
