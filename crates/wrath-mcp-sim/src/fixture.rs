use super::*;
use rand_core::{RngCore, SeedableRng};
use schemas::home_safety::*;
use wrath_protocol::{CommandPolicy, Device, DevicePolicy, DevicesResponse, IntegrationScene};

impl SimWorld {
    pub fn new(seed: u64, fixture: Fixture) -> Self {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
        let start = DateTime::UNIX_EPOCH
            + TimeDelta::days(20000)
            + TimeDelta::milliseconds((seed % 10000) as i64);
        let principal = |s: &str| PrincipalId::new(s).unwrap();
        let mut home = Self {
            fixture,
            seed,
            start,
            now: start,
            kernel: KernelState::new("sim", u128::from(rng.next_u64()) + 1, start),
            ids: IdGen::from_seed((1 << 96) + u128::from(rng.next_u64())),
            things: vec![],
            agent: principal("/principals/assistant"),
            admin: principal("/principals/owner"),
            owner: principal("/adapters/radio"),
            flow: principal("/adapters/flow"),
            source: principal("/adapters/external"),
            faults: HashMap::new(),
            delayed: vec![],
            keys: Default::default(),
            last_ask: None,
            shadow: Default::default(),
            report: None,
            history: None,
            oracle: Default::default(),
            frames: vec![],
            commands: vec![],
            fetches: 0,
            runs: 0,
            transitions: 0,
        };
        home.install(&mut rng);
        home
    }

    fn install(&mut self, rng: &mut impl RngCore) {
        self.kernel
            .safety_mut()
            .install(COMMAND_RANGES, EXTERNAL_TEXT, REVERSIBLE);
        let grants = self.kernel.grants_mut();
        grants.set_protected_kinds(PROTECTED_DEVICE_KINDS.map(str::to_owned));
        grants.register_household(self.agent.clone(), PrincipalRole::Agent);
        grants.register_household(self.admin.clone(), PrincipalRole::Admin);
        grants.register_principal(
            self.owner.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );
        grants.register_principal(
            self.source.clone(),
            PrincipalKind::ExternalUntrusted,
            SubscriberClass::Standard,
        );
        grants.register_principal(
            self.flow.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );
        grants.allow_acting_for_callers(self.flow.clone());
        grants.set_policy_active(true);

        let schemas = [
            schemas::switch_schema(),
            schemas::scene_schema(),
            schemas::brightness_schema(),
            schemas::color_temp_schema(),
            schemas::thermostat_schema(),
            schemas::valve_schema(),
            schemas::lock_schema(),
            schemas::cover_schema(),
            schemas::media_player_schema(),
            schemas::sun_schema(),
            schemas::motion_schema(),
            schemas::leak_schema(),
            flow::timing::routine_run_schema(),
            Schema::new(schema("external@1"), json!({"type":"object"})),
        ];
        for desc in schemas
            .into_iter()
            .chain(flow::scene::scene_management_schemas())
            .chain(flow::simulate::simulation_schemas())
            .chain(flow::proposal::schemas())
        {
            self.kernel.schemas_mut().register(desc).unwrap();
        }
        let count = match self.fixture {
            Fixture::Flood => 220,
            Fixture::Stream => 1,
            Fixture::Home => 13,
            _ => 11,
        };
        for i in 0..count {
            use DeviceKind::*;
            let (name, kind, accepted) = match (self.fixture, i) {
                (Fixture::Flood | Fixture::Stream, _) => {
                    (format!("Lamp {}", i + 1), Switch, vec!["switch@1"])
                }
                (_, 6) => ("Freezer".into(), Switch, vec!["switch@1"]),
                (_, 7) => ("Water".into(), Valve, vec!["valve@1"]),
                (_, 8) => ("Door".into(), Lock, vec!["lock@1", "switch@1"]),
                (_, 9) => ("Heat".into(), Thermostat, vec!["thermostat@1"]),
                (_, 10) => ("Blind".into(), Cover, vec!["cover@1"]),
                (_, 11 | 12) => ("Reading".into(), Other, vec!["scene@1"]),
                _ => (
                    format!("Lamp {}", i + 1),
                    Light,
                    vec!["switch@1", "brightness@1", "color_temp@1"],
                ),
            };
            let schemas = accepted.into_iter().map(schema).collect::<Vec<_>>();
            let path = path(&format!("/home/radio/{i}"));
            let id = self.ids.next_thing_id(1);
            self.kernel
                .paths_mut()
                .register(
                    path.clone(),
                    schemas.clone(),
                    schemas.clone(),
                    Some(self.owner.clone()),
                    id,
                    self.now,
                )
                .unwrap();
            self.things.push(Thing {
                path,
                id,
                name,
                kind,
                schemas,
            });
        }
        let management = [
            flow::SCENE_LIST_REQUEST_SCHEMA,
            flow::SCENE_ACTIVATE_REQUEST_SCHEMA,
            flow::FLOW_SIMULATE_REQUEST_SCHEMA,
            flow::proposal::PROPOSE,
        ];
        for (raw, owner, emitted, accepted) in [
            (
                "/adapters/flow",
                &self.flow,
                vec!["routine.run@1"],
                management.to_vec(),
            ),
            ("/feeds/external", &self.source, vec!["external@1"], vec![]),
            ("/home/motion", &self.owner, vec!["motion@1"], vec![]),
            ("/home/media", &self.owner, vec!["media_player@1"], vec![]),
            ("/home/sun", &self.owner, vec!["sun@1"], vec![]),
            ("/home/leak", &self.owner, vec!["leak@1"], vec![]),
        ] {
            let schemas = emitted.into_iter().map(schema).collect::<Vec<_>>();
            let id = self
                .kernel
                .paths_mut()
                .register(
                    path(raw),
                    schemas.clone(),
                    accepted.into_iter().map(schema).collect(),
                    Some(owner.clone()),
                    self.ids.next_thing_id(1),
                    self.now,
                )
                .unwrap();
            if owner != &self.flow && matches!(self.fixture, Fixture::Home | Fixture::Replay) {
                self.things.push(Thing {
                    path: path(raw),
                    id,
                    schemas,
                    name: raw.into(),
                    kind: DeviceKind::Sensor,
                });
            }
        }

        use BusAction::*;
        for (principal, actions) in [
            (
                &self.agent,
                vec![Request, Receive, Approve, Mount, RegisterSchema, Spawn],
            ),
            (&self.admin, vec![Approve, Request, Receive]),
            (&self.owner, vec![Emit, Receive]),
            (&self.flow, vec![Emit, Receive, Request]),
            (&self.source, vec![Emit]),
        ] {
            for action in actions {
                let max_rate = (self.fixture == Fixture::Flood
                    && *principal == self.agent
                    && action == Request)
                    .then_some(RateLimit {
                        max_events: 4,
                        window_ms: 1000,
                        cooldown_ms: None,
                    });
                self.kernel
                    .grants_mut()
                    .add_grant(
                        Grant {
                            id: self.ids.next_uuid(),
                            principal: principal.clone(),
                            action,
                            target: any(),
                            schema: SchemaPattern::Any,
                            effect: GrantEffect::Allow,
                            constraints: GrantConstraints {
                                max_rate,
                                ..Default::default()
                            },
                            created_at: self.now,
                            follow_new: true,
                            issued_by: PrincipalId::root(),
                            parent_grant_id: None,
                        },
                        self.now,
                    )
                    .unwrap();
            }
        }
        for (i, subscriber, role, target) in [
            (
                1,
                self.owner.clone(),
                RouteRole::Handler,
                GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()),
            ),
            (
                2,
                self.flow.clone(),
                RouteRole::Handler,
                GrantTarget::ExactPath(path("/adapters/flow")),
            ),
            (3, self.agent.clone(), RouteRole::Observer, any()),
        ] {
            let route = Route {
                id: RouteId(Uuid::from_u128(i)),
                subscriber_class: self.kernel.grants().subscriber_class(&subscriber),
                subscriber,
                filter: RouteFilter::new(target, SchemaPattern::Any),
                delivery: DeliveryClass::Latest { capacity: 256 },
                role,
            };
            step(&mut self.kernel, KernelInput::Subscribe { route }, self.now).unwrap();
        }
        if matches!(self.fixture, Fixture::Home | Fixture::Replay) {
            self.kernel
                .safety_mut()
                .protect(self.things[6].id, true)
                .unwrap();
            self.kernel
                .safety_mut()
                .set_emergency(Some(EmergencyShutoff {
                    principal: self.flow.clone(),
                    thing_id: self.things[7].id,
                    schema: schemas::valve(),
                    payload: json!({"active":false}),
                }));
            self.oracle.freezer = Some(self.things[6].id);
            self.oracle
                .critical
                .extend([7, 8, 10].map(|i| self.things[i].id));
            self.oracle.emergency = Some((self.flow.clone(), self.things[7].id));
            for i in 0..6 {
                let level = (10 + rng.next_u32() % 25) as f64 / 100.;
                let kelvin = 3000 + rng.next_u32() % 1000;
                self.seed_fact(i, "brightness@1", json!({"level":level}));
                self.seed_fact(i, "color_temp@1", json!({"kelvin":kelvin}));
            }
            self.seed_fact(6, "switch@1", json!({"on":true}));
            self.seed_fact(10, "cover@1", json!({"position":0.0}));
            self.seed_fact(9, "thermostat@1", json!({"target_celsius":18}));
            if self.fixture == Fixture::Replay {
                self.prepare_replay(rng);
            }
        }
        self.frames.clear();
    }

    fn seed_fact(&mut self, slot: usize, name: &str, payload: Value) {
        let event = self.fact(slot, name, payload);
        self.emit(event);
    }

    pub(super) fn directory(&mut self) -> DevicesResponse {
        self.fetches += 1;
        let mut devices = vec![];
        let mut policies = vec![];
        let mut integration_scenes = vec![];
        for (i, thing) in self.things.iter().enumerate() {
            let room = Some(format!("Room {}", i % 16));
            if thing.schemas == [schemas::scene()] {
                integration_scenes.push(IntegrationScene {
                    id: thing.id.id,
                    path: thing.path.clone(),
                    name: thing.name.clone(),
                    room,
                    room_id: None,
                });
                continue;
            }
            let mut readings = std::collections::BTreeMap::new();
            let mut commands = vec![];
            for name in &thing.schemas {
                let payload = self
                    .kernel
                    .retained_event(thing.id, name)
                    .map(|e| {
                        if let Some(fields) =
                            wrath_protocol::readings::input(thing.kind, name.family(), &e.payload)
                        {
                            readings.insert(name.family().to_owned(), fields);
                        }
                        e.payload
                    })
                    .unwrap_or_else(|| json!({"on":false}));
                if thing.kind == DeviceKind::Sensor {
                    continue;
                }
                let event = Event {
                    id: self.ids.next_event_id(),
                    thing_id: thing.id,
                    path: thing.path.clone(),
                    schema: name.clone(),
                    payload,
                    timestamp: self.now,
                    emitter: self.agent.clone(),
                    provenance: Default::default(),
                    idempotency_key: None,
                    causality: Causality {
                        trace_id: self.ids.next_uuid(),
                        caused_by: None,
                        hop_count: DEFAULT_HOP_COUNT,
                        visited_buses: vec![],
                    },
                    kind: EventKind::Request {
                        correlation_id: self.ids.next_correlation_id(),
                        deadline_ms: 60000,
                    },
                };
                let plan = self.kernel.preview(event, self.now, None).unwrap();
                commands.push(CommandPolicy {
                    schema: name.clone(),
                    plan,
                });
            }
            let state = wrath_protocol::readings::project(thing.kind, Some(&readings), None, false);
            devices.push(Device {
                id: thing.id.id,
                path: thing.path.clone(),
                name: thing.name.clone(),
                user_name: None,
                own_name: thing.name.clone(),
                room,
                room_id: None,
                room_source: None,
                integration: "radio".into(),
                kind: thing.kind,
                available: state.available,
                summary: state.summary,
                not_answering_since_ms: None,
                state: state.state,
                capabilities: thing.schemas.clone(),
            });
            policies.push(DevicePolicy {
                id: thing.id.id,
                hazard: commands
                    .first()
                    .map_or(HazardClass::Normal, |c| c.plan.hazard),
                active_override: commands.first().and_then(|c| c.plan.active_override),
                readings,
                retained: Some(thing.schemas.clone()),
                commands,
            });
        }
        DevicesResponse { devices, policies, integration_scenes }
    }
}
