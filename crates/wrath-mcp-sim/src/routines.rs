use super::*;
use flow::{FlowSpec, HomeZone, SceneSpec};

impl SimWorld {
    pub fn spec(&self) -> FlowSpec {
        serde_json::from_value(json!({
            "id":"walk",
            "trigger_route":{"filter":{"target":{"kind":"exact_path","value":"/home/motion"},
                "schema":{"kind":"exact","value":"motion@1"},"include_retained":false}},
            "emit_actions":[{"kind":"emit_request","target_path":self.things[0].path,
                "schema":"switch@1","payload_override":{"on":true}}]
        }))
        .unwrap()
    }

    fn scene(&self) -> SceneSpec {
        let mut entries = vec![];
        for light in &self.things[..6] {
            for (schema, payload) in [
                (schemas::brightness(), json!({"level":0.5})),
                (schemas::color_temp(), json!({"kelvin":2400})),
            ] {
                entries.push(flow::SceneEntry {
                    target_path: light.path.clone(),
                    schema,
                    payload,
                    provenance: Default::default(),
                });
            }
        }
        SceneSpec {
            id: "evening".into(),
            name: "Evening".into(),
            entries,
            captured_at: Some(self.start),
            captured_by: Some(self.admin.clone()),
            capture_provenance: Default::default(),
        }
    }

    pub(super) fn manage(&mut self, event: &Event) -> Event {
        let payload = match event.schema.as_str() {
            flow::SCENE_LIST_REQUEST_SCHEMA => json!({"scenes":[self.scene()]}),
            flow::SCENE_ACTIVATE_REQUEST_SCHEMA => {
                let scene = self.scene();
                assert_eq!(event.payload["id"], scene.id);
                let mut confirmed = vec![];
                for entry in scene.activation_entries() {
                    let mut command = self.event(
                        entry.target_path.clone(),
                        entry.schema.clone(),
                        entry.payload.clone(),
                        self.flow.clone(),
                    );
                    command.kind = EventKind::Request {
                        correlation_id: self.ids.next_correlation_id(),
                        deadline_ms: flow::scene::activation_deadline(5000),
                    };
                    command.causality = Causality::caused_by_event(event);
                    command.inherit_taint(&scene.activation_provenance(
                        entry,
                        Provenance::derive(&event.provenance(), Origin::Adapter),
                    ));
                    let effects = self
                        .apply(KernelInput::RequestForCaller {
                            actor: self.flow.clone(),
                            event: command,
                        })
                        .unwrap();
                    if let Some(delivered) = delivery(&effects) {
                        if matches!(self.device(delivered).kind, EventKind::Response { .. }) {
                            confirmed.push(&entry.target_path);
                        }
                    }
                }
                json!({"requested":scene.entries.len(),"confirmed":confirmed.len(),"confirmed_paths":confirmed})
            }
            flow::FLOW_SIMULATE_REQUEST_SCHEMA => {
                let spec: FlowSpec = serde_json::from_value(event.payload["spec"].clone()).unwrap();
                spec.validate().unwrap();
                let history = self.history.as_ref().unwrap();
                let report = history.run(&spec, &HomeZone::named("UTC").unwrap());
                let bytes = serde_json::to_vec(&report).unwrap();
                if let Some(first) = &self.report {
                    assert_eq!(first, &bytes);
                } else {
                    self.report = Some(bytes);
                }
                json!(report)
            }
            other => panic!("unexpected management delivery {other}"),
        };
        self.respond(event, payload)
    }

    pub(super) fn automation(&mut self, leak: bool) -> Value {
        let (source, input, spec) = if leak {
            let mut spec = json!(self.spec());
            spec["id"] = json!("shutoff");
            spec["trigger_route"]["filter"]["target"]["value"] = json!("/home/leak");
            spec["trigger_route"]["filter"]["schema"]["value"] = json!("leak@1");
            spec["emit_actions"][0] = json!({
                "kind":"emit_request", "target_path":self.things[7].path,
                "schema":"valve@1", "payload_override":{"active":false}
            });
            (
                "/home/leak",
                schemas::leak(),
                serde_json::from_value(spec).unwrap(),
            )
        } else {
            ("/home/motion", schemas::motion(), self.spec())
        };
        let cause = self.event(
            path(source),
            input,
            json!({"detected":true}),
            self.owner.clone(),
        );
        self.emit(cause.clone());
        let prediction = flow::simulate(
            &spec,
            std::slice::from_ref(&cause),
            &Default::default(),
            &HomeZone::named("UTC").unwrap(),
        );
        let [action] = &prediction.actions[..] else {
            panic!("expected exactly one routine output")
        };
        assert_eq!(action.kind, "request");
        let mut request = self.event(
            path(&action.target_path),
            schema(&action.schema),
            action.payload.clone(),
            self.flow.clone(),
        );
        request.kind = EventKind::Request {
            correlation_id: self.ids.next_correlation_id(),
            deadline_ms: action.deadline_ms.unwrap(),
        };
        request.causality = Causality::caused_by_event(&cause);
        request.inherit_taint(&action.provenance);
        self.direct(request)
    }

    pub(super) fn direct(&mut self, request: Event) -> Value {
        let plan = self
            .kernel
            .preview(request.clone(), self.now, None)
            .unwrap();
        let effects = self.apply(KernelInput::Request { event: request }).unwrap();
        if let Some(delivered) = delivery(&effects) {
            self.device(delivered);
            json!("applied")
        } else {
            json!(plan.admit(false).unwrap_err())["reason"].clone()
        }
    }

    pub fn history_len(&self) -> usize {
        self.history.as_ref().map_or(0, |h| h.events.len())
    }

    pub(super) fn prepare_replay(&mut self, rng: &mut impl rand_core::RngCore) {
        use flow::replay::{Replay, Window};
        let start = self.now - TimeDelta::days(7);
        let mut events = Vec::with_capacity(2000);
        for i in 0..2000 {
            let phase = i % 286;
            let mut event = match phase {
                0 | 143 => self.event(
                    path("/home/sun"),
                    schemas::sun(),
                    json!({"daytime":phase==0}),
                    self.owner.clone(),
                ),
                55 | 211 => self.event(
                    path("/home/motion"),
                    schemas::motion(),
                    json!({"detected":true}),
                    self.owner.clone(),
                ),
                78 => {
                    let mut e = Event::fact(self.things[0].id, self.things[0].path.clone(),
                        schema("switch@1"), json!({"on":false}), self.owner.clone(), Origin::PhysicalControl);
                    e.id = self.ids.next_event_id();
                    e.causality.trace_id = self.ids.next_uuid();
                    e
                }
                _ => self.fact(1, "switch@1", json!({"on":phase>=220})),
            };
            event.timestamp =
                start + TimeDelta::milliseconds(i * 302400 + i64::from(rng.next_u32() % 60_000));
            events.push(event);
        }
        let mut history = Replay::new(Window::Week, self.now, events);
        let mut opposite = json!(self.spec());
        opposite["id"] = json!("movie");
        opposite["emit_actions"][0]["payload_override"] = json!({"on":false});
        history
            .active
            .push(serde_json::from_value(opposite).unwrap());
        // The lamp also feeds a routine that writes back to the motion route.
        let mut cycle = json!(self.spec());
        cycle["id"] = json!("feedback");
        cycle["trigger_route"]["filter"]["target"]["value"] = json!(self.things[0].path);
        cycle["trigger_route"]["filter"]["schema"]["value"] = json!("switch@1");
        cycle["emit_actions"][0] = json!({"kind":"emit_request","target_path":"/home/motion","schema":"motion@1","payload_override":{"detected":true}});
        history.active.push(serde_json::from_value(cycle).unwrap());
        history.targets.insert(
            self.things[0].path.to_string(),
            (self.things[0].id, HazardClass::Normal),
        );
        self.history = Some(history);
    }

    pub(super) fn shadow(&mut self) {
        let zone = HomeZone::named("UTC").unwrap();
        let spec = self.spec();

        let cause = self.event(
            path("/home/motion"),
            schemas::motion(),
            json!({"detected":true}),
            self.owner.clone(),
        );
        self.emit(cause.clone());
        if let Some((_, payload, mut provenance)) = self.shadow.observe(
            &spec,
            &cause,
            &zone,
            Duration::from_millis(self.elapsed()),
            || self.frames.iter().any(|f| f.id == cause.id),
        ) {
            let mut run = self.event(
                path("/adapters/flow"),
                flow::timing::routine_run_schema_name(),
                payload,
                self.flow.clone(),
            );
            run.causality = Causality::caused_by_event(&cause);
            provenance.llm_derived = true;
            run.inherit_taint(&provenance);
            self.emit(run);
            self.runs += 1;
        }
    }
}
