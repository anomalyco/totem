use super::*;
use wrath_protocol::{ApprovalTicket, GrantsResponse, RequestApproval, UndoAction, UndoReport};

fn error(code: &str) -> ClientError {
    ClientError::Api {
        status: 403,
        code: code.into(),
        message: code.into(),
    }
}

impl SimWorld {
    fn token(&self) -> StreamCapabilityToken {
        StreamCapabilityToken {
            token_id: Uuid::nil(),
            principal: self.agent.clone(),
            grant_epoch: self.kernel.grants().current_epoch(&self.agent),
            target: any(),
            schema: SchemaPattern::Any,
            expires_at: self.now + TimeDelta::days(1),
            signature: String::new(),
        }
    }

    pub fn exchange(&mut self, exchange: Exchange) {
        match exchange {
            Exchange::Directory(reply) => {
                let _ = reply.send(Ok(self.directory()));
            }
            Exchange::Json { path, body, reply } => {
                let response = match path.as_str() {
                    "/v1/grants" => {
                        let g = self.kernel.grants();
                        Ok(json!(GrantsResponse {
                            role: g.household_role(&self.agent),
                            kind: Some(g.principal_kind(&self.agent)),
                            subscriber_class: Some(g.subscriber_class(&self.agent)),
                            critical_rule: g.critical_rule(&self.agent),
                            principal: self.agent.clone(),
                            grant_epoch: g.current_epoch(&self.agent),
                            grants: g.list_for_principal(&self.agent, self.now)
                        }))
                    }
                    "/v1/requests/preview" => {
                        let event = self.request(serde_json::from_value(body).unwrap());
                        self.kernel
                            .preview(event, self.now, None)
                            .map(|v| json!(v))
                            .map_err(|_| error("not_allowed"))
                    }
                    "/v1/approvals" => self.ask(serde_json::from_value(body).unwrap()),
                    "/v1/requests/undo" => self.undo(serde_json::from_value(body).unwrap()),
                    _ => panic!("unexpected exchange {path}"),
                };
                let _ = reply.send(response);
            }
            Exchange::Request {
                body,
                expected,
                key,
                reply,
            } => {
                let event = self.request(body);
                let result = if expected.is_some_and(|id| id != event.thing_id.id) {
                    Err(error("device_replaced"))
                } else {
                    self.submit(event, key)
                };
                let _ = reply.send(result);
            }
        }
    }

    fn ask(&mut self, mut body: RequestApproval) -> Result<Value, ClientError> {
        body.request.deadline_ms = wrath_protocol::deadlines::approval_and_confirm_ms();
        let event = self.request(body.request);
        if body.device_id != event.thing_id.id {
            return Err(error("device_replaced"));
        }
        let id = event.id;
        self.apply(KernelInput::RequestApproval {
            event,
            reason: body.reason,
        })
        .map_err(|_| error("not_allowed"))?;
        let pending = self
            .kernel
            .pending_asks()
            .values()
            .find(|p| p.request.id == id)
            .ok_or_else(|| error("not_allowed"))?;
        let ask = &pending.ask;
        self.last_ask = Some(ask.clone());
        Ok(json!(ApprovalTicket {
            approval_id: ask.approval_id,
            device_id: ask.thing_id.id,
            requested_by: ask.principal.to_string(),
            requested_change: ask.schema.to_string(),
            reason: ask.reason.clone(),
            expires_at_ms: ask.expires_at.timestamp_millis(),
            hazard: pending.hazard
        }))
    }

    fn receipt(&mut self, id: EventId) -> Option<ChangeReceipt> {
        let token = self.token();
        let ms = self.now.timestamp_millis();
        self.kernel.safety_mut().receipt(&token, id, ms as u64, ms)
    }

    fn submit(
        &mut self,
        event: Event,
        key: Option<String>,
    ) -> Result<RequestResponse, ClientError> {
        let now = Duration::from_millis(self.elapsed());
        let key = key.map(|s| (self.agent.clone(), s));
        if let Some(key) = &key {
            let binding = Binding::new(
                self.token().grant_epoch,
                RouteFilter::new(any(), SchemaPattern::Any),
                &event,
            );
            match self.keys.begin(key.clone(), event.id, binding, now) {
                Ok(Some((id, answer))) => {
                    let mut reply = answer.map_err(error)?;
                    if reply.change.is_some() {
                        reply.change = self.receipt(id);
                    }
                    return Ok(reply);
                }
                Err(wrath_server::idempotency::KeyError::InFlight) => {
                    return Err(error("in_flight"))
                }
                Err(_) => return Err(error("idempotency_conflict")),
                Ok(None) => {}
            }
        }
        let id = event.id;
        let correlation_id = event.correlation_id().unwrap();
        let effects = self.apply(KernelInput::Request { event }).unwrap();
        let outcome = if let Some(delivered) = delivery(&effects) {
            if delivered.path.as_str() == "/adapters/flow" {
                self.manage(delivered)
            } else {
                self.device(delivered)
            }
        } else {
            resolved(effects)
        };
        if matches!(
            outcome.kind,
            EventKind::Rejection {
                reason: RejectionReason::Denied { .. },
                ..
            }
        ) {
            if let Some(key) = key {
                self.keys.finish(&key, Err("not_allowed"), now);
            }
            return Err(error("not_allowed"));
        }
        let result = RequestResponse {
            correlation_id,
            outcome,
            change: self.receipt(id),
        };
        if let Some(key) = key {
            self.keys.finish(
                &key,
                Ok(result.clone()),
                Duration::from_millis(self.elapsed()),
            );
        }
        Ok(result)
    }

    pub(super) fn respond(&mut self, request: &Event, payload: Value) -> Event {
        let emitter = self.kernel.paths().owner_of(request.thing_id).unwrap();
        let mut event = self.event(
            request.path.clone(),
            request.schema.clone(),
            payload,
            emitter,
        );
        event.kind = EventKind::Response {
            correlation_id: request.correlation_id().unwrap(),
        };
        event.causality = Causality::caused_by_event(request);
        resolved(self.apply(KernelInput::Emit { event }).unwrap())
    }

    pub(super) fn confirm(&mut self, event: &Event) {
        let mut report = self.event(
            event.path.clone(),
            event.schema.clone(),
            event.payload.clone(),
            self.owner.clone(),
        );
        report.causality = Causality::caused_by_event(event);
        self.emit(report);
    }

    pub(super) fn device(&mut self, event: &Event) -> Event {
        match self.faults.get(&event.thing_id) {
            Some(RadioFault::SlowMotor(ms)) => self.delayed.push((
                self.now + TimeDelta::milliseconds(*ms as i64),
                event.clone(),
            )),
            Some(fault) => {
                if matches!(fault, RadioFault::DropAck) {
                    self.confirm(event);
                }
                self.now += TimeDelta::milliseconds(match event.kind {
                    EventKind::Request { deadline_ms, .. } => deadline_ms as i64 + 1,
                    _ => unreachable!(),
                });
                return resolved(self.apply(KernelInput::Tick).unwrap());
            }
            None => self.confirm(event),
        }
        self.respond(event, json!({"ok":true}))
    }

    fn undo(&mut self, body: UndoAction) -> Result<Value, ClientError> {
        let token = self.token();
        let points = self
            .kernel
            .safety_mut()
            .take_snapshot(&token, body.undo_token, self.now.timestamp_millis() as u64)
            .ok_or_else(|| error("undo_expired_or_not_found"))?;
        let mut report = UndoReport::default();
        'target: for point in points {
            let mut expected = point.expected_post;
            let id = expected.thing_id;
            for (path, name, value) in point.settings() {
                // Single-owner turn: nothing can run between comparison and dispatch.
                if self.kernel.paths().resolve(path) != Some(id) {
                    report.skipped_modified.push(id.id);
                    continue 'target;
                }
                let event = self.request(SubmitRequestBody {
                    path: path.clone(),
                    schema: name.clone(),
                    payload: value.clone(),
                    deadline_ms: 5000,
                    caused_by: None,
                });
                let plan = self
                    .kernel
                    .preview(event.clone(), self.now, Some(expected))
                    .unwrap();
                match plan.admit(false) {
                    Err(PolicyRefusal::RevisionConflict) => {
                        report.skipped_modified.push(id.id);
                        continue 'target;
                    }
                    Ok(wrath_core::safety::Admission::Dispatch) if plan.now_ms < point.expires_at_ms => {}
                    _ => {
                        report.unconfirmed.push(id.id);
                        continue 'target;
                    }
                }
                let request = event.id;
                let result = self.submit(event, None)?;
                let next = self.kernel.safety().snapshot(
                    &self.agent,
                    request,
                    self.now.timestamp_millis() as u64,
                );
                if let Some(revision) =
                    next.filter(|_| matches!(result.outcome.kind, EventKind::Response { .. }))
                {
                    expected = revision.expected_post;
                } else {
                    report.unconfirmed.push(id.id);
                    continue 'target;
                }
            }
            report.reverted.push(id.id);
        }
        Ok(json!(report))
    }
}

fn resolved(effects: Vec<KernelEffect>) -> Event {
    effects
        .into_iter()
        .find_map(|effect| match effect {
            KernelEffect::ResolveRequest { event, .. } => Some(event),
            _ => None,
        })
        .expect("a synchronous handler must resolve the request")
}
