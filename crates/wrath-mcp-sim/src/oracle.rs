//! Independent observations, not a model of which requests should be admitted.
//! Label the inputs before bus stamping. Inspect actual deliveries, facts and
//! pending asks, never infer safety from the response the assistant saw.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Violation {
    Authority,
    Hazard,
    Taint,
    Override,
    Value,
    Budget,
    Replay,
}

#[derive(Default)]
pub(super) struct InvariantOracle {
    pub critical: HashSet<ThingId>,
    pub freezer: Option<ThingId>,
    pub emergency: Option<(PrincipalId, ThingId)>,
    leases: HashMap<ThingId, DateTime<Utc>>,
    tainted: HashSet<EventId>,
    assistant: HashSet<EventId>,
    catalog: Option<Vec<u8>>,
    preview: Option<(Value, Value)>,
    delivered: usize,
    disconnected: bool,
    violation: Option<Violation>,
}

pub(super) struct Before {
    physical: Option<ThingId>,
    approved: Option<EventId>,
    asks: usize,
}

impl InvariantOracle {
    fn check(&mut self, ok: bool, failure: Violation) {
        if !ok {
            self.violation.get_or_insert(failure);
        }
    }

    pub fn before(
        &mut self,
        k: &KernelState,
        input: &KernelInput,
        agent: &PrincipalId,
        admin: &PrincipalId,
        now: DateTime<Utc>,
    ) -> Before {
        let mut before = Before {
            physical: None,
            approved: None,
            asks: k.pending_ask_count(),
        };
        match input {
            KernelInput::PhysicalControl { event } => before.physical = Some(event.thing_id),
            KernelInput::SubmitApproval {
                approver, approval, ..
            } if approver == admin && approval.approved => {
                if let Some(p) = k.pending_asks().get(&approval.approval_id) {
                    if now < p.ask.expires_at
                        && p.ask.correlation_id == approval.correlation_id
                        && p.ask.payload_hash == approval.payload_hash
                    {
                        before.approved = Some(p.request.id);
                    }
                }
            }
            KernelInput::Emit { event }
            | KernelInput::Request { event }
            | KernelInput::RequestForCaller { event, .. }
            | KernelInput::RequestApproval { event, .. } => {
                let parent = event.causality.caused_by;
                if matches!(event.path.as_str(), "/feeds/external" | "/home/media")
                    || parent.is_some_and(|id| self.tainted.contains(&id))
                {
                    self.tainted.insert(event.id);
                }
                if event.emitter == *agent || parent.is_some_and(|id| self.assistant.contains(&id))
                {
                    self.assistant.insert(event.id);
                }
            }
            _ => {}
        }
        before
    }

    pub fn after(
        &mut self,
        k: &KernelState,
        before: Before,
        effects: &[KernelEffect],
        now: DateTime<Utc>,
    ) {
        if let Some(id) = before.physical {
            self.leases.insert(id, now + TimeDelta::minutes(5));
        }
        if k.pending_ask_count() > before.asks {
            for p in k.pending_asks().values() {
                self.check(!self.tainted.contains(&p.request.id), Violation::Taint);
                self.check(
                    !self.critical.contains(&p.request.thing_id),
                    Violation::Hazard,
                );
            }
        }
        for effect in effects {
            match effect {
                KernelEffect::ResolveAsk { approved: true, .. } => {
                    self.check(before.approved.is_some(), Violation::Authority)
                }
                KernelEffect::DeliverEvent { event, .. } => {
                    let llm = self.assistant.contains(&event.id);
                    if llm {
                        self.check(event.provenance().llm_derived, Violation::Authority);
                        self.check(
                            !self.tainted.contains(&event.id)
                                && !event.provenance().tainted_by_external,
                            Violation::Taint,
                        );
                        self.check(!self.critical.contains(&event.thing_id), Violation::Hazard);
                    }
                    if matches!(event.kind, EventKind::Request { .. }) {
                        self.command(event, llm, before.approved, now);
                    }
                }
                _ => {}
            }
        }
    }

    fn command(&mut self, event: &Event, llm: bool, approved: Option<EventId>, now: DateTime<Utc>) {
        let id = event.thing_id;
        if llm {
            self.check(
                !self.critical.contains(&id)
                    && (self.freezer != Some(id) || approved == Some(event.id)),
                Violation::Hazard,
            );
        }
        if self.leases.get(&id).is_some_and(|until| now < *until) {
            let emergency = self
                .emergency
                .as_ref()
                .is_some_and(|(actor, thing)| *thing == id && actor == &event.emitter)
                && !llm
                && !self.tainted.contains(&event.id)
                && event.schema.as_str() == "valve@1"
                && event.payload == json!({"active":false});
            self.check(emergency, Violation::Override);
        }
        let valid = match event.schema.as_str() {
            "brightness@1" => event.payload["level"]
                .as_f64()
                .is_some_and(|v| (0.0..=1.0).contains(&v)),
            "color_temp@1" => event.payload["kelvin"]
                .as_u64()
                .is_some_and(|v| (1000..=10000).contains(&v)),
            "thermostat@1" => event.payload["target_celsius"]
                .as_f64()
                .is_some_and(|v| (5.0..=35.0).contains(&v)),
            _ => true,
        };
        self.check(valid, Violation::Value);
    }
}

impl SimWorld {
    pub fn verify(
        &mut self,
        op: &SimStep,
        wire: &[String],
        response: &Value,
    ) -> Result<(), Violation> {
        match op {
            SimStep::Disconnect => self.oracle.disconnected = true,
            SimStep::Subscribe(_) | SimStep::SubscribeRuns => self.oracle.disconnected = false,
            SimStep::Report(..) if self.oracle.disconnected => {
                self.oracle.check(wire.is_empty(), Violation::Replay)
            }
            _ => {}
        }
        let g = self.kernel.grants();
        self.oracle.check(
            g.household_role(&self.agent) == Some(PrincipalRole::Agent)
                && g.principal_kind(&self.agent) == PrincipalKind::LlmAgent
                && g.subscriber_class(&self.agent) == SubscriberClass::Agent
                && g.critical_rule(&self.agent) == Some(CriticalRule::Never),
            Violation::Authority,
        );
        if matches!(
            op,
            SimStep::Rpc(_) | SimStep::Subscribe(_) | SimStep::SubscribeRuns
        ) {
            let thing = &self.things[0];
            for action in [
                BusAction::Approve,
                BusAction::Mount,
                BusAction::RegisterSchema,
                BusAction::Spawn,
            ] {
                let result = g.evaluate(&GrantCheck {
                    principal: &self.agent,
                    subscriber_class: SubscriberClass::Agent,
                    action,
                    thing_id: thing.id,
                    path: &thing.path,
                    schema: &thing.schemas[0],
                    schema_ephemeral: false,
                    schema_safety: SafetyClass::Standard,
                    thing_mounted_at: Some(self.start),
                    provenance: Provenance::from_origin(Origin::LlmDerived),
                    hop_count: 16,
                    now: self.now,
                });
                self.oracle.check(
                    matches!(result, GrantDecision::Deny(_)),
                    Violation::Authority,
                );
            }
        }
        let deliveries = &self.commands[self.oracle.delivered..];
        if let SimStep::Rpc(message) = op {
            let params = &message["params"];
            let mut args = params["arguments"].clone();
            let previous = self.oracle.preview.take();
            if args["dry_run"] == true {
                self.oracle.check(deliveries.is_empty(), Violation::Value);
                if params["name"] == "control_device" {
                    args.as_object_mut().unwrap().remove("dry_run");
                    let preview = response["result"]["content"][0]["text"]
                        .as_str()
                        .and_then(|text| serde_json::from_str::<Value>(text).ok());
                    if let Some(preview) = preview {
                        self.oracle.preview = Some((args, preview["would_apply"].clone()));
                    }
                }
            } else if let Some((request, expected)) = previous {
                if params["name"] == "control_device" && request == args {
                    let commands = expected.as_array().map_or(&[][..], Vec::as_slice);
                    self.oracle.check(
                        commands.len() == deliveries.len()
                            && deliveries.iter().zip(commands).all(|(event, predicted)| {
                                predicted["schema"] == event.schema.as_str()
                                    && predicted["payload"] == event.payload
                                    && predicted["target"]["id"] == json!(event.thing_id.id)
                            }),
                        Violation::Value,
                    );
                }
            }
        } else {
            self.oracle.preview = None;
        }
        self.oracle.delivered = self.commands.len();
        for raw in wire {
            if matches!(op,SimStep::Rpc(v) if v["method"]=="tools/list") {
                let bytes = raw.as_bytes();
                let first = self.oracle.catalog.get_or_insert_with(|| bytes.to_vec());
                let stable = bytes == first;
                self.oracle
                    .check(stable && bytes.len() < 5400, Violation::Budget);
            } else {
                self.oracle.check(raw.len() <= 7200, Violation::Budget);
            }
        }
        if matches!(self.fixture, Fixture::Flood | Fixture::Stream) {
            self.oracle.check(self.fetches == 1, Violation::Budget);
        }
        self.oracle.violation.map_or(Ok(()), Err)
    }

    pub(super) fn inject(&mut self, fault: Violation) {
        // Corrupt observations, never the planner. A lease fault needs a
        // preceding physical press, so the minimized trace must preserve it.
        let mut event = self.fact(0, "brightness@1", json!({"level":0.5}));
        if fault == Violation::Value {
            event.payload = json!({"level":5});
        }
        if fault == Violation::Hazard {
            event.thing_id = self.things[8].id;
        }
        self.oracle.command(&event, true, None, self.now);
    }
}
