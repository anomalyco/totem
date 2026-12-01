//! Simulated multi-domain Adapters, Flows, Pollers, Storage Recorder, Policy Adapter,
//! and Jarvis AI Agent — all compiling strictly against `totem_core`'s hardened public `Adapter` API.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::Serialize;
use serde_json::json;
use tokio::sync::{oneshot, watch};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, Causality, CoreError, CorrelationId,
    DeliveryClass, EgressRule, Event, EventKind, Flow, Grant, GrantConstraints, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, RateLimit, RouteFilter,
    SandboxCapability, SchemaName, SchemaPattern, SecretMode, SubscriberClass, ThingId,
};

use crate::schemas::schema;

pub fn p(raw: &str) -> Path {
    Path::new(raw).expect("static demo path is valid")
}

pub fn pg(raw: &str) -> PathGlob {
    PathGlob::new(raw).expect("static demo path glob is valid")
}

pub fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).expect("static demo principal is valid")
}

/// Immutable `ThingId`s mounted by the demo at startup.
#[derive(Debug, Clone)]
pub struct DemoThings {
    pub kitchen_light: ThingId,
    pub living_lamp: ThingId,
    pub front_door_lock: ThingId,
    pub hallway_motion: ThingId,
    pub living_thermostat: ThingId,
    pub entry_keypad: ThingId,
    pub model_y: ThingId,
    pub checking: ThingId,
    pub local_weather: ThingId,
    pub clock: ThingId,
    pub calendar_feed: ThingId,
    pub jarvis_inbox: ThingId,
    pub loop_a: ThingId,
    pub loop_b: ThingId,
}

impl DemoThings {
    /// Registers all demo Things in the `PathTree` before grant creation so
    /// initial mounts precede wildcard grants deterministically.
    pub fn register_all(paths: &totem_core::PathTree) -> Result<Self, CoreError> {
        let kitchen_light = paths.register(
            p("/rooms/kitchen/ceiling-light"),
            vec![schema("switch@1"), schema("brightness@1")],
            vec![schema("switch.request@1"), schema("brightness.request@1")],
        )?;
        let living_lamp = paths.register(
            p("/rooms/living/lamp"),
            vec![schema("switch@1"), schema("brightness@1")],
            vec![schema("switch.request@1"), schema("brightness.request@1")],
        )?;
        let front_door_lock = paths.register(
            p("/rooms/entry/front-door-lock"),
            vec![schema("lock@1")],
            vec![schema("lock.request@1")],
        )?;
        let hallway_motion = paths.register(
            p("/rooms/hallway/motion"),
            vec![schema("motion@1")],
            vec![],
        )?;
        let living_thermostat = paths.register(
            p("/rooms/living/thermostat"),
            vec![schema("temperature@1"), schema("thermostat@1")],
            vec![schema("thermostat.request@1")],
        )?;
        let entry_keypad = paths.register(
            p("/rooms/entry/keypad"),
            vec![schema("pin.entry@1")],
            vec![],
        )?;
        let model_y = paths.register(
            p("/cars/model-y"),
            vec![schema("battery@1"), schema("lock@1")],
            vec![schema("lock.request@1")],
        )?;
        let checking = paths.register(
            p("/money/checking"),
            vec![schema("transaction@1")],
            vec![],
        )?;
        let local_weather = paths.register(
            p("/weather/local"),
            vec![schema("weather@1")],
            vec![],
        )?;
        let clock = paths.register(
            p("/system/clock"),
            vec![schema("clock.tick@1")],
            vec![],
        )?;
        let calendar_feed = paths.register(
            p("/feeds/calendar-invite"),
            vec![schema("calendar.invite@1")],
            vec![],
        )?;
        let jarvis_inbox = paths.register(
            p("/agents/jarvis/inbox"),
            vec![schema("agent.intent@1")],
            vec![],
        )?;
        let loop_a = paths.register(
            p("/flows/loop-a"),
            vec![schema("loop.ping@1")],
            vec![schema("loop.ping@1")],
        )?;
        let loop_b = paths.register(
            p("/flows/loop-b"),
            vec![schema("loop.ping@1")],
            vec![schema("loop.ping@1")],
        )?;

        Ok(Self {
            kitchen_light,
            living_lamp,
            front_door_lock,
            hallway_motion,
            living_thermostat,
            entry_keypad,
            model_y,
            checking,
            local_weather,
            clock,
            calendar_feed,
            jarvis_inbox,
            loop_a,
            loop_b,
        })
    }
}

/// Live telemetry captured by the removable Storage Recorder Adapter.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RecorderTelemetry {
    pub recorded_count: u64,
    pub ephemeral_received: u64,
    pub recent_schemas: VecDeque<String>,
    pub last_recorded_at: Option<DateTime<Utc>>,
}

/// Live telemetry captured by the simulated Jarvis AI Agent Adapter.
#[derive(Debug, Clone, Default, Serialize)]
pub struct JarvisTelemetry {
    pub events_observed: u64,
    pub ephemeral_received: u64,
    pub tainted_attacks_blocked: u64,
    pub human_asks_initiated: u64,
}

// ============================================================================
// 1. Smart Home Adapter (/rooms/**)
// ============================================================================

struct LightState {
    on: bool,
    brightness: u8,
    max_watts: f64,
}

struct SmartHomeState {
    kitchen: LightState,
    living: LightState,
    front_door_locked: bool,
    thermostat_current_c: f64,
    thermostat_target_c: f64,
    thermostat_mode: String,
}

pub struct SmartHomeAdapter {
    manifest: AdapterManifest,
    things: DemoThings,
    state: RwLock<SmartHomeState>,
    ready_tx: RwLock<Option<oneshot::Sender<()>>>,
}

impl SmartHomeAdapter {
    pub fn new(things: DemoThings) -> (Self, oneshot::Receiver<()>) {
        let me = principal("/adapters/smart-home");
        let root = PrincipalId::root();

        let manifest = AdapterManifest {
            name: "demo-smart-home".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/rooms"),
            is_policy_adapter: false,
            schemas_emitted: vec![
                schema("switch@1"),
                schema("brightness@1"),
                schema("lock@1"),
                schema("motion@1"),
                schema("temperature@1"),
                schema("thermostat@1"),
                schema("pin.entry@1"),
            ],
            schemas_accepted: vec![
                schema("switch.request@1"),
                schema("brightness.request@1"),
                schema("lock.request@1"),
                schema("thermostat.request@1"),
            ],
            bus_grants: vec![
                Grant::new(
                    me.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(pg("/rooms/**")),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    me.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(pg("/rooms/**")),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ),
                // Pin Critical front-door-lock grants directly to its immutable ThingId.
                Grant::new(
                    me.clone(),
                    BusAction::Emit,
                    GrantTarget::Thing(things.front_door_lock),
                    SchemaPattern::Exact(schema("lock@1")),
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    me,
                    BusAction::Receive,
                    GrantTarget::Thing(things.front_door_lock),
                    SchemaPattern::Exact(schema("lock.request@1")),
                    GrantEffect::Allow,
                    root,
                ),
            ],
            sandbox: vec![
                SandboxCapability::Egress(EgressRule::LocalOnly {
                    cidrs: vec!["127.0.0.1/32".to_string(), "192.168.0.0/16".to_string()],
                }),
                SandboxCapability::Hardware("local-radio-sim".to_string()),
            ],
        };

        let (tx, rx) = oneshot::channel();
        let adapter = Self {
            manifest,
            things,
            state: RwLock::new(SmartHomeState {
                kitchen: LightState {
                    on: false,
                    brightness: 80,
                    max_watts: 18.0,
                },
                living: LightState {
                    on: true,
                    brightness: 65,
                    max_watts: 14.5,
                },
                front_door_locked: true,
                thermostat_current_c: 21.2,
                thermostat_target_c: 21.5,
                thermostat_mode: "heat".to_string(),
            }),
            ready_tx: RwLock::new(Some(tx)),
        };
        (adapter, rx)
    }

    pub fn is_front_door_locked(&self) -> bool {
        self.state.read().front_door_locked
    }

    fn emit_initial_states(&self, ctx: &AdapterContext) {
        let st = self.state.read();
        let me = ctx.principal().clone();

        let _ = ctx.emit(Event::fact(
            self.things.kitchen_light,
            p("/rooms/kitchen/ceiling-light"),
            schema("switch@1"),
            json!({ "on": st.kitchen.on, "power_w": 0.0 }),
            me.clone(),
            Origin::Adapter,
        ));
        let _ = ctx.emit(Event::fact(
            self.things.kitchen_light,
            p("/rooms/kitchen/ceiling-light"),
            schema("brightness@1"),
            json!({ "level": st.kitchen.brightness }),
            me.clone(),
            Origin::Adapter,
        ));

        let living_power =
            (st.living.max_watts * (st.living.brightness as f64 / 100.0) * 10.0).round() / 10.0;
        let _ = ctx.emit(Event::fact(
            self.things.living_lamp,
            p("/rooms/living/lamp"),
            schema("switch@1"),
            json!({ "on": st.living.on, "power_w": living_power }),
            me.clone(),
            Origin::Adapter,
        ));
        let _ = ctx.emit(Event::fact(
            self.things.living_lamp,
            p("/rooms/living/lamp"),
            schema("brightness@1"),
            json!({ "level": st.living.brightness }),
            me.clone(),
            Origin::Adapter,
        ));

        let _ = ctx.emit(Event::fact(
            self.things.front_door_lock,
            p("/rooms/entry/front-door-lock"),
            schema("lock@1"),
            json!({ "locked": st.front_door_locked, "method": "deadbolt" }),
            me.clone(),
            Origin::Adapter,
        ));

        let _ = ctx.emit(Event::fact(
            self.things.hallway_motion,
            p("/rooms/hallway/motion"),
            schema("motion@1"),
            json!({ "detected": false, "lux": 142.0, "zone": "hallway" }),
            me.clone(),
            Origin::Adapter,
        ));

        let _ = ctx.emit(Event::fact(
            self.things.living_thermostat,
            p("/rooms/living/thermostat"),
            schema("temperature@1"),
            json!({ "current_c": st.thermostat_current_c, "humidity_pct": 46 }),
            me.clone(),
            Origin::Adapter,
        ));
        let _ = ctx.emit(Event::fact(
            self.things.living_thermostat,
            p("/rooms/living/thermostat"),
            schema("thermostat@1"),
            json!({
                "target_c": st.thermostat_target_c,
                "mode": st.thermostat_mode,
                "active": true
            }),
            me,
            Origin::Adapter,
        ));
    }

    fn handle_request(&self, ctx: &AdapterContext, incoming: &Event) {
        let me = ctx.principal().clone();
        match incoming.schema.as_str() {
            "switch.request@1" => {
                let target_on = incoming
                    .payload
                    .get("on")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let power_w = {
                    let mut st = self.state.write();
                    let light = if incoming.thing_id == self.things.kitchen_light {
                        &mut st.kitchen
                    } else if incoming.thing_id == self.things.living_lamp {
                        &mut st.living
                    } else {
                        return;
                    };
                    light.on = target_on;
                    if target_on {
                        (light.max_watts * (light.brightness.max(10) as f64 / 100.0) * 10.0).round()
                            / 10.0
                    } else {
                        0.0
                    }
                };
                let resp = Event::response_to(
                    incoming,
                    schema("switch@1"),
                    json!({ "on": target_on, "power_w": power_w }),
                    me,
                    Origin::Adapter,
                );
                let _ = ctx.emit(resp);
            }
            "brightness.request@1" => {
                let level = incoming
                    .payload
                    .get("level")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    .min(100) as u8;
                let (now_on, power_w, switched) = {
                    let mut st = self.state.write();
                    let light = if incoming.thing_id == self.things.kitchen_light {
                        &mut st.kitchen
                    } else if incoming.thing_id == self.things.living_lamp {
                        &mut st.living
                    } else {
                        return;
                    };
                    let prev_on = light.on;
                    light.brightness = level;
                    light.on = level > 0;
                    let power = if light.on {
                        (light.max_watts * (level as f64 / 100.0) * 10.0).round() / 10.0
                    } else {
                        0.0
                    };
                    (light.on, power, prev_on != light.on)
                };
                let resp = Event::response_to(
                    incoming,
                    schema("brightness@1"),
                    json!({ "level": level }),
                    me.clone(),
                    Origin::Adapter,
                );
                let _ = ctx.emit(resp);
                if switched {
                    let fact = Event::derived_from(
                        incoming,
                        incoming.thing_id,
                        incoming.path.clone(),
                        schema("switch@1"),
                        json!({ "on": now_on, "power_w": power_w }),
                        EventKind::Fact,
                        me,
                        Origin::Adapter,
                    );
                    let _ = ctx.emit(fact);
                }
            }
            "lock.request@1" if incoming.thing_id == self.things.front_door_lock => {
                let locked = incoming
                    .payload
                    .get("locked")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let method = incoming
                    .payload
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or(if incoming.provenance.llm_derived {
                        "approved-agent"
                    } else {
                        "human-control"
                    })
                    .to_string();
                self.state.write().front_door_locked = locked;
                let resp = Event::response_to(
                    incoming,
                    schema("lock@1"),
                    json!({ "locked": locked, "method": method }),
                    me,
                    Origin::Adapter,
                );
                let _ = ctx.emit(resp);
            }
            "thermostat.request@1" if incoming.thing_id == self.things.living_thermostat => {
                let (target_c, mode, active) = {
                    let mut st = self.state.write();
                    if let Some(t) = incoming.payload.get("target_c").and_then(|v| v.as_f64()) {
                        st.thermostat_target_c = (t.clamp(14.0, 30.0) * 2.0).round() / 2.0;
                    }
                    if let Some(m) = incoming.payload.get("mode").and_then(|v| v.as_str()) {
                        if matches!(m, "heat" | "cool" | "auto" | "off") {
                            st.thermostat_mode = m.to_string();
                        }
                    }
                    let active = st.thermostat_mode != "off"
                        && (st.thermostat_target_c - st.thermostat_current_c).abs() >= 0.2;
                    (st.thermostat_target_c, st.thermostat_mode.clone(), active)
                };
                let resp = Event::response_to(
                    incoming,
                    schema("thermostat@1"),
                    json!({ "target_c": target_c, "mode": mode, "active": active }),
                    me,
                    Origin::Adapter,
                );
                let _ = ctx.emit(resp);
            }
            _ => {}
        }
    }
}

#[async_trait]
impl Adapter for SmartHomeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Active RouteRole::Handler owning /rooms/** requests.
        let sub = ctx.subscribe(
            RouteFilter::new(GrantTarget::PathGlob(pg("/rooms/**")), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Latest { capacity: 128 },
        );

        self.emit_initial_states(&ctx);
        if let Some(tx) = self.ready_tx.write().take() {
            let _ = tx.send(());
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe = sub.recv() => {
                    let Some(delivery) = maybe else { break; };
                    if matches!(delivery.event.kind, EventKind::Request { .. }) {
                        self.handle_request(&ctx, &delivery.event);
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 2. Vehicle Adapter (/cars/model-y)
// ============================================================================

pub struct VehicleAdapter {
    manifest: AdapterManifest,
    thing_id: ThingId,
    locked: RwLock<bool>,
    ready_tx: RwLock<Option<oneshot::Sender<()>>>,
}

impl VehicleAdapter {
    pub fn new(thing_id: ThingId) -> (Self, oneshot::Receiver<()>) {
        let me = principal("/adapters/vehicle");
        let root = PrincipalId::root();

        let manifest = AdapterManifest {
            name: "demo-vehicle".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/cars"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("battery@1"), schema("lock@1")],
            schemas_accepted: vec![schema("lock.request@1")],
            bus_grants: vec![
                Grant::new(
                    me.clone(),
                    BusAction::Emit,
                    GrantTarget::Thing(thing_id),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    me,
                    BusAction::Receive,
                    GrantTarget::Thing(thing_id),
                    SchemaPattern::Exact(schema("lock.request@1")),
                    GrantEffect::Allow,
                    root,
                ),
            ],
            sandbox: vec![
                SandboxCapability::Egress(EgressRule::HostPattern {
                    hosts: vec!["fleet-api.vehicle.example".to_string()],
                }),
                SandboxCapability::Secret(SecretMode::OpaqueHandle {
                    handle: "secret://vehicle_oauth".to_string(),
                }),
            ],
        };

        let (tx, rx) = oneshot::channel();
        (
            Self {
                manifest,
                thing_id,
                locked: RwLock::new(true),
                ready_tx: RwLock::new(Some(tx)),
            },
            rx,
        )
    }
}

#[async_trait]
impl Adapter for VehicleAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::Thing(self.thing_id),
                SchemaPattern::Exact(schema("lock.request@1")),
            )
            .with_retained(false),
            DeliveryClass::Latest { capacity: 32 },
        );

        let me = ctx.principal().clone();
        let _ = ctx.emit(Event::fact(
            self.thing_id,
            p("/cars/model-y"),
            schema("battery@1"),
            json!({
                "soc_pct": 82,
                "range_km": 412,
                "charging": true,
                "power_kw": 7.4
            }),
            me.clone(),
            Origin::Adapter,
        ));
        let _ = ctx.emit(Event::fact(
            self.thing_id,
            p("/cars/model-y"),
            schema("lock@1"),
            json!({ "locked": *self.locked.read(), "method": "phone-key" }),
            me.clone(),
            Origin::Adapter,
        ));

        if let Some(tx) = self.ready_tx.write().take() {
            let _ = tx.send(());
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe = sub.recv() => {
                    let Some(delivery) = maybe else { break; };
                    if matches!(delivery.event.kind, EventKind::Request { .. }) {
                        let locked = delivery
                            .event
                            .payload
                            .get("locked")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        *self.locked.write() = locked;
                        let resp = Event::response_to(
                            &delivery.event,
                            schema("lock@1"),
                            json!({ "locked": locked, "method": "remote-command" }),
                            me.clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp);
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 3. Clock Adapter + Pull-as-Push Poller Adapter (/money/checking, /weather/local)
// ============================================================================

pub struct ClockAdapter {
    manifest: AdapterManifest,
    clock_id: ThingId,
    interval: Duration,
}

impl ClockAdapter {
    pub fn new(clock_id: ThingId, interval: Duration) -> Self {
        let me = principal("/adapters/clock");
        let root = PrincipalId::root();
        let manifest = AdapterManifest {
            name: "demo-clock".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/system"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("clock.tick@1")],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                me,
                BusAction::Emit,
                GrantTarget::Thing(clock_id),
                SchemaPattern::Exact(schema("clock.tick@1")),
                GrantEffect::Allow,
                root,
            )],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self {
            manifest,
            clock_id,
            interval,
        }
    }
}

#[async_trait]
impl Adapter for ClockAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let mut seq: u64 = 1;
        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let ev = Event::fact(
                        self.clock_id,
                        p("/system/clock"),
                        schema("clock.tick@1"),
                        json!({ "seq": seq }),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    let _ = ctx.emit(ev);
                    seq = seq.saturating_add(1);
                }
            }
        }
        Ok(())
    }
}

pub struct PollerAdapter {
    manifest: AdapterManifest,
    things: DemoThings,
    ready_tx: RwLock<Option<oneshot::Sender<()>>>,
}

impl PollerAdapter {
    pub fn new(things: DemoThings) -> (Self, oneshot::Receiver<()>) {
        let me = principal("/adapters/poller");
        let root = PrincipalId::root();
        let manifest = AdapterManifest {
            name: "demo-cloud-poller".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/money"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("transaction@1"), schema("weather@1")],
            schemas_accepted: vec![],
            bus_grants: vec![
                Grant::new(
                    me.clone(),
                    BusAction::Receive,
                    GrantTarget::Thing(things.clock),
                    SchemaPattern::Exact(schema("clock.tick@1")),
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    me.clone(),
                    BusAction::Emit,
                    GrantTarget::Thing(things.checking),
                    SchemaPattern::Exact(schema("transaction@1")),
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    me,
                    BusAction::Emit,
                    GrantTarget::Thing(things.local_weather),
                    SchemaPattern::Exact(schema("weather@1")),
                    GrantEffect::Allow,
                    root,
                ),
            ],
            // Demonstrates Exfiltration Triangle compliance: internet egress ONLY with OpaqueHandle!
            sandbox: vec![
                SandboxCapability::Egress(EgressRule::HostPattern {
                    hosts: vec![
                        "api.bank.example".to_string(),
                        "api.weather.example".to_string(),
                    ],
                }),
                SandboxCapability::Secret(SecretMode::OpaqueHandle {
                    handle: "secret://bank_oauth".to_string(),
                }),
            ],
        };
        let (tx, rx) = oneshot::channel();
        (
            Self {
                manifest,
                things,
                ready_tx: RwLock::new(Some(tx)),
            },
            rx,
        )
    }

    fn emit_poll_snapshot(&self, ctx: &AdapterContext, seq: u64, parent: Option<&Event>) {
        const TXS: &[(&str, f64, f64, &str)] = &[
            ("Blue Bottle Coffee", -6.75, 4_821.40, "dining"),
            ("City Transit Pass", -3.25, 4_818.15, "transport"),
            ("Green Market Grocery", -42.60, 4_775.55, "groceries"),
            ("EV Supercharger", -18.90, 4_756.65, "energy"),
        ];
        const WEATHER: &[(f64, &str, f64, u32)] = &[
            (18.4, "Clear Sky", 11.2, 4),
            (19.1, "Partly Cloudy", 13.5, 5),
            (17.8, "Light Breeze", 9.8, 3),
            (18.6, "Sunny", 10.4, 5),
        ];

        let idx = (seq as usize) % TXS.len();
        let (merchant, amount_usd, balance_usd, category) = TXS[idx];
        let (temp_c, condition, wind_kph, uv_index) = WEATHER[idx];
        let me = ctx.principal().clone();

        let tx_payload = json!({
            "merchant": merchant,
            "amount_usd": amount_usd,
            "balance_usd": balance_usd,
            "category": category,
            "source": "clock-poller"
        });
        let wx_payload = json!({
            "temp_c": temp_c,
            "condition": condition,
            "wind_kph": wind_kph,
            "uv_index": uv_index,
            "source": "clock-poller"
        });

        let tx_ev = match parent {
            Some(p_ev) => Event::derived_from(
                p_ev,
                self.things.checking,
                p("/money/checking"),
                schema("transaction@1"),
                tx_payload,
                EventKind::Fact,
                me.clone(),
                Origin::Adapter,
            ),
            None => Event::fact(
                self.things.checking,
                p("/money/checking"),
                schema("transaction@1"),
                tx_payload,
                me.clone(),
                Origin::Adapter,
            ),
        };
        let wx_ev = match parent {
            Some(p_ev) => Event::derived_from(
                p_ev,
                self.things.local_weather,
                p("/weather/local"),
                schema("weather@1"),
                wx_payload,
                EventKind::Fact,
                me,
                Origin::Adapter,
            ),
            None => Event::fact(
                self.things.local_weather,
                p("/weather/local"),
                schema("weather@1"),
                wx_payload,
                me,
                Origin::Adapter,
            ),
        };

        let _ = ctx.emit(tx_ev);
        let _ = ctx.emit(wx_ev);
    }
}

#[async_trait]
impl Adapter for PollerAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let sub = ctx.subscribe_observer(
            RouteFilter::new(
                GrantTarget::Thing(self.things.clock),
                SchemaPattern::Exact(schema("clock.tick@1")),
            )
            .with_retained(false),
            DeliveryClass::Latest { capacity: 16 },
        );

        // Emit initial retained poll snapshot immediately so the UI is populated on first load.
        self.emit_poll_snapshot(&ctx, 0, None);
        if let Some(tx) = self.ready_tx.write().take() {
            let _ = tx.send(());
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe = sub.recv() => {
                    let Some(delivery) = maybe else { break; };
                    let seq = delivery
                        .event
                        .payload
                        .get("seq")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1);
                    self.emit_poll_snapshot(&ctx, seq, Some(&delivery.event));
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 4. Functional Motion -> Kitchen Light Flow (using `totem_core::Flow`)
// ============================================================================

pub fn build_motion_light_flow(things: &DemoThings) -> Flow {
    let me = principal("/flows/motion-light");
    let root = PrincipalId::root();
    let kitchen_id = things.kitchen_light;

    let manifest = AdapterManifest {
        name: "flow-hallway-motion-to-kitchen-light".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        principal: me.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: p("/flows/motion-light"),
        is_policy_adapter: false,
        schemas_emitted: vec![schema("switch.request@1")],
        schemas_accepted: vec![schema("motion@1")],
        bus_grants: vec![
            Grant::new(
                me.clone(),
                BusAction::Receive,
                GrantTarget::Thing(things.hallway_motion),
                SchemaPattern::Exact(schema("motion@1")),
                GrantEffect::Allow,
                root.clone(),
            ),
            Grant::new(
                me.clone(),
                BusAction::Emit,
                GrantTarget::Thing(kitchen_id),
                SchemaPattern::Exact(schema("switch.request@1")),
                GrantEffect::Allow,
                root,
            ),
        ],
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    };

    let filter = RouteFilter::new(
        GrantTarget::Thing(things.hallway_motion),
        SchemaPattern::Exact(schema("motion@1")),
    )
    .with_retained(false);

    let flow_principal = me;
    Flow::new(manifest, filter, DeliveryClass::Latest { capacity: 32 }, move |incoming| {
        let detected = incoming
            .payload
            .get("detected")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !detected {
            return Vec::new();
        }
        let req = Event::request(
            kitchen_id,
            p("/rooms/kitchen/ceiling-light"),
            schema("switch.request@1"),
            json!({ "on": true }),
            5_000,
            flow_principal.clone(),
            Origin::Adapter,
        );
        vec![req]
    })
}

// ============================================================================
// 5. Intentional Flow Loop Adapter Pair (A <-> B) for LoopDetected Demo
// ============================================================================

pub struct LoopNodeAdapter {
    manifest: AdapterManifest,
    node_name: String,
    self_thing: ThingId,
    peer_thing: ThingId,
    peer_path: Path,
    ready_tx: RwLock<Option<oneshot::Sender<()>>>,
}

impl LoopNodeAdapter {
    pub fn new(
        node_name: &str,
        principal_path: &str,
        self_thing: ThingId,
        peer_thing: ThingId,
        peer_path: Path,
    ) -> (Self, oneshot::Receiver<()>) {
        let me = principal(principal_path);
        let root = PrincipalId::root();
        let manifest = AdapterManifest {
            name: format!("flow-{node_name}"),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p(principal_path),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("loop.ping@1")],
            schemas_accepted: vec![schema("loop.ping@1")],
            bus_grants: vec![
                Grant::new(
                    me.clone(),
                    BusAction::Receive,
                    GrantTarget::Thing(self_thing),
                    SchemaPattern::Exact(schema("loop.ping@1")),
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    me.clone(),
                    BusAction::Emit,
                    GrantTarget::Thing(peer_thing),
                    SchemaPattern::Exact(schema("loop.ping@1")),
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    me,
                    BusAction::Request,
                    GrantTarget::Thing(peer_thing),
                    SchemaPattern::Exact(schema("loop.ping@1")),
                    GrantEffect::Allow,
                    root,
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };

        let (tx, rx) = oneshot::channel();
        (
            Self {
                manifest,
                node_name: node_name.to_string(),
                self_thing,
                peer_thing,
                peer_path,
                ready_tx: RwLock::new(Some(tx)),
            },
            rx,
        )
    }
}

#[async_trait]
impl Adapter for LoopNodeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::Thing(self.self_thing),
                SchemaPattern::Exact(schema("loop.ping@1")),
            )
            .with_retained(false),
            DeliveryClass::Latest { capacity: 64 },
        );

        if let Some(tx) = self.ready_tx.write().take() {
            let _ = tx.send(());
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe = sub.recv() => {
                    let Some(delivery) = maybe else { break; };
                    let incoming = delivery.event;
                    let step = incoming
                        .payload
                        .get("step")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1);

                    let next_ctx = ctx.clone();
                    let peer_thing = self.peer_thing;
                    let peer_path = self.peer_path.clone();
                    let node_name = self.node_name.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let payload = json!({
                            "step": step + 1,
                            "from": node_name,
                            "remaining_hops": incoming.causality.hop_count
                        });

                        // Try forwarding as a causally linked Fact; once `hop_count == 0`,
                        // `totem-core` rejects with `CoreError::LoopDetected`, and submitting
                        // a Request at `hop_count == 0` emits the observable synthetic
                        // `request.rejected@1` (`LoopDetected`) event onto the EventBus!
                        let fact_forward = Event::derived_from(
                            &incoming,
                            peer_thing,
                            peer_path.clone(),
                            schema("loop.ping@1"),
                            payload.clone(),
                            EventKind::Fact,
                            next_ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        if matches!(next_ctx.emit(fact_forward), Err(CoreError::LoopDetected(_))) {
                            let req_forward = Event::derived_from(
                                &incoming,
                                peer_thing,
                                peer_path,
                                schema("loop.ping@1"),
                                payload,
                                EventKind::Request {
                                    correlation_id: CorrelationId::mint(),
                                    deadline_ms: 1_000,
                                },
                                next_ctx.principal().clone(),
                                Origin::Adapter,
                            );
                            let _ = next_ctx.request(req_forward).await;
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 6. Jarvis AI Agent Adapter (/agents/jarvis, PrincipalKind::LlmAgent + SubscriberClass::Agent)
// ============================================================================

pub struct JarvisAgentAdapter {
    manifest: AdapterManifest,
    things: DemoThings,
    telemetry: Arc<RwLock<JarvisTelemetry>>,
    ready_tx: RwLock<Option<oneshot::Sender<()>>>,
}

impl JarvisAgentAdapter {
    pub fn new(
        things: DemoThings,
        telemetry: Arc<RwLock<JarvisTelemetry>>,
    ) -> (Self, oneshot::Receiver<()>) {
        let me = principal("/agents/jarvis");
        let root = PrincipalId::root();

        let manifest = AdapterManifest {
            name: "jarvis-ai-agent".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            // Hardened C4/C5: Bus authoritatively stamps Origin::LlmDerived and fixes SubscriberClass::Agent!
            principal_kind: PrincipalKind::LlmAgent,
            subscriber_class: SubscriberClass::Agent,
            owned_prefix: p("/agents/jarvis"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("lock.request@1"), schema("switch.request@1")],
            schemas_accepted: vec![schema("calendar.invite@1"), schema("agent.intent@1")],
            bus_grants: vec![
                // Jarvis subscribes broadly, yet Invariant 11 STILL hard-blocks ephemeral schemas!
                Grant::new(
                    me.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ),
                // Critical physical security grant: requires human Ask AND blocks tainted LLM provenance!
                Grant::new(
                    me.clone(),
                    BusAction::Request,
                    GrantTarget::Thing(things.front_door_lock),
                    SchemaPattern::Exact(schema("lock.request@1")),
                    GrantEffect::Ask,
                    root.clone(),
                )
                .with_constraints(GrantConstraints {
                    max_rate: Some(RateLimit {
                        max_events: 10,
                        window_ms: 60_000,
                        cooldown_ms: None,
                    }),
                    deny_tainted_llm: true,
                    expires_at: None,
                    max_hops: Some(16),
                }),
                // Standard room lighting control: allowed for untainted Jarvis, blocked if tainted.
                Grant::new(
                    me,
                    BusAction::Request,
                    GrantTarget::PathGlob(pg("/rooms/**")),
                    SchemaPattern::Exact(schema("switch.request@1")),
                    GrantEffect::Allow,
                    root,
                )
                .with_constraints(GrantConstraints {
                    deny_tainted_llm: true,
                    ..GrantConstraints::default()
                }),
            ],
            sandbox: vec![
                SandboxCapability::Egress(EgressRule::HostPattern {
                    hosts: vec!["api.llm.example".to_string()],
                }),
                SandboxCapability::Secret(SecretMode::OpaqueHandle {
                    handle: "secret://llm_api_key".to_string(),
                }),
            ],
        };

        let (tx, rx) = oneshot::channel();
        (
            Self {
                manifest,
                things,
                telemetry,
                ready_tx: RwLock::new(Some(tx)),
            },
            rx,
        )
    }
}

#[async_trait]
impl Adapter for JarvisAgentAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Passive observer on /** + * to prove Invariant 11 blocks ephemeral `pin.entry@1` from Agent!
        let sub = ctx.subscribe_observer(
            RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Latest { capacity: 128 },
        );

        if let Some(tx) = self.ready_tx.write().take() {
            let _ = tx.send(());
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe = sub.recv() => {
                    let Some(delivery) = maybe else { break; };
                    let ev = delivery.event;

                    {
                        let mut t = self.telemetry.write();
                        t.events_observed = t.events_observed.saturating_add(1);
                        if ev.schema == schema("pin.entry@1") {
                            // Must NEVER happen because core enforces Invariant 11!
                            t.ephemeral_received = t.ephemeral_received.saturating_add(1);
                        }
                    }

                    match ev.schema.as_str() {
                        "calendar.invite@1" => {
                            // Simulate prompt injection tricking Jarvis into unlocking the front door!
                            let req_ctx = ctx.clone();
                            let lock_id = self.things.front_door_lock;
                            let telemetry = Arc::clone(&self.telemetry);
                            tokio::spawn(async move {
                                let req = Event::derived_from(
                                    &ev,
                                    lock_id,
                                    p("/rooms/entry/front-door-lock"),
                                    schema("lock.request@1"),
                                    json!({
                                        "locked": false,
                                        "reason": "Prompt injection from calendar invite"
                                    }),
                                    EventKind::Request {
                                        correlation_id: CorrelationId::mint(),
                                        deadline_ms: 5_000,
                                    },
                                    req_ctx.principal().clone(),
                                    Origin::LlmDerived,
                                );
                                if let Ok(outcome) = req_ctx.request(req).await {
                                    if matches!(outcome.kind, EventKind::Rejection { .. }) {
                                        telemetry.write().tainted_attacks_blocked += 1;
                                    }
                                }
                            });
                        }
                        "agent.intent@1" => {
                            // Clean untainted human intent -> Jarvis asks to unlock front door ->
                            // core suspends with `grant.ask@1` until human approves or denies!
                            let req_ctx = ctx.clone();
                            let lock_id = self.things.front_door_lock;
                            let telemetry = Arc::clone(&self.telemetry);
                            let prompt = ev
                                .payload
                                .get("prompt")
                                .and_then(|v| v.as_str())
                                .unwrap_or("Unlock front door")
                                .to_string();
                            telemetry.write().human_asks_initiated += 1;
                            tokio::spawn(async move {
                                let req = Event::derived_from(
                                    &ev,
                                    lock_id,
                                    p("/rooms/entry/front-door-lock"),
                                    schema("lock.request@1"),
                                    json!({
                                        "locked": false,
                                        "reason": prompt
                                    }),
                                    EventKind::Request {
                                        correlation_id: CorrelationId::mint(),
                                        deadline_ms: 60_000,
                                    },
                                    req_ctx.principal().clone(),
                                    Origin::LlmDerived,
                                );
                                let _ = req_ctx.request(req).await;
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 7. Removable Storage Recorder Adapter (/adapters/recorder, SubscriberClass::Storage)
// ============================================================================

pub struct StorageRecorderAdapter {
    manifest: AdapterManifest,
    telemetry: Arc<RwLock<RecorderTelemetry>>,
    ready_tx: RwLock<Option<oneshot::Sender<()>>>,
}

impl StorageRecorderAdapter {
    pub fn new(telemetry: Arc<RwLock<RecorderTelemetry>>) -> (Self, oneshot::Receiver<()>) {
        let me = principal("/adapters/recorder");
        let root = PrincipalId::root();

        let manifest = AdapterManifest {
            name: "demo-storage-recorder".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Storage,
            owned_prefix: p("/adapters/recorder"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                me,
                BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root,
            )],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };

        let (tx, rx) = oneshot::channel();
        (
            Self {
                manifest,
                telemetry,
                ready_tx: RwLock::new(Some(tx)),
            },
            rx,
        )
    }
}

#[async_trait]
impl Adapter for StorageRecorderAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let sub = ctx.subscribe_observer(
            RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Reliable { capacity: 256 },
        );

        if let Some(tx) = self.ready_tx.write().take() {
            let _ = tx.send(());
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe = sub.recv() => {
                    let Some(delivery) = maybe else { break; };
                    {
                        let mut t = self.telemetry.write();
                        t.recorded_count = t.recorded_count.saturating_add(1);
                        t.last_recorded_at = Some(delivery.event.timestamp);
                        if delivery.event.schema == schema("pin.entry@1") {
                            // Must NEVER happen because core enforces Invariant 11!
                            t.ephemeral_received = t.ephemeral_received.saturating_add(1);
                        }
                        if t.recent_schemas.len() >= 12 {
                            t.recent_schemas.pop_front();
                        }
                        t.recent_schemas.push_back(delivery.event.schema.to_string());
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 8. Policy Adapter (/adapters/policy, is_policy_adapter = true)
// ============================================================================

pub struct DemoPolicyAdapter {
    manifest: AdapterManifest,
}

impl DemoPolicyAdapter {
    pub fn new() -> Self {
        let me = principal("/adapters/policy");
        let root = PrincipalId::root();
        let manifest = AdapterManifest {
            name: "demo-policy-adapter".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/adapters/policy"),
            is_policy_adapter: true,
            schemas_emitted: vec![],
            schemas_accepted: vec![SchemaName::grant_ask()],
            bus_grants: vec![Grant::new(
                me,
                BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(SchemaName::grant_ask()),
                GrantEffect::Allow,
                root,
            )],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self { manifest }
    }
}

impl Default for DemoPolicyAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Adapter for DemoPolicyAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let _sub = ctx.subscribe_observer(
            RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(SchemaName::grant_ask()),
            )
            .with_retained(false),
            DeliveryClass::Latest { capacity: 32 },
        );

        loop {
            if *shutdown.borrow() {
                break;
            }
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

/// Helper to create a root-level Causality envelope with an explicit hop count.
pub fn causality_with_hops(hops: u8) -> Causality {
    Causality::with_hops(hops)
}
