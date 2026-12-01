//! `totem-demo`: Interactive zero-config Totem live demo combining multi-domain
//! simulated Adapters, Flows, AI Agent security invariants, and a sleek dark-mode
//! Control Plane calling strictly the public `/v1/*` HTTP + SSE API.

pub mod adapters;
pub mod schemas;
pub mod web;

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use tokio::net::TcpListener;
use totem_core::{
    BusAction, CoreError, EventBus, Grant, GrantEffect, GrantTarget, PathGlob, PrincipalId,
    PrincipalKind, SchemaPattern, SubscriberClass, Supervisor,
};

use crate::adapters::{
    build_motion_light_flow, p, principal, ClockAdapter, DemoPolicyAdapter, DemoThings,
    JarvisAgentAdapter, JarvisTelemetry, LoopNodeAdapter, PollerAdapter, RecorderTelemetry,
    SmartHomeAdapter, StorageRecorderAdapter, VehicleAdapter,
};
use crate::schemas::{register_demo_schemas, schema};
use crate::web::{DemoWebAdapter, DemoWebState, PrincipalDescriptor};

/// Running instance of the interactive Totem Demo.
pub struct DemoApp {
    addr: SocketAddr,
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    root_token: String,
    recorder_telemetry: Arc<RwLock<RecorderTelemetry>>,
    jarvis_telemetry: Arc<RwLock<JarvisTelemetry>>,
}

impl DemoApp {
    /// Boots the complete Totem Demo bound to `bind_addr` (e.g. `127.0.0.1:7777`).
    pub async fn start(bind_addr: SocketAddr) -> Result<Self, CoreError> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| CoreError::Adapter(format!("failed to bind {bind_addr}: {e}")))?;
        Self::with_listener(listener).await
    }

    /// Boots the complete Totem Demo on a pre-bound `TcpListener` (ideal for ephemeral port tests).
    pub async fn with_listener(listener: TcpListener) -> Result<Self, CoreError> {
        let bus = EventBus::new("totem-demo-bus");

        // 1. Register all versioned schemas in SchemaRegistry.
        register_demo_schemas(bus.schemas())?;

        // 2. Register all Things in PathTree BEFORE creating wildcard grants.
        let things = DemoThings::register_all(bus.paths())?;

        // 3. Install root human principal grants (including hardened Approve & RegisterSchema)
        //    and register the untrusted external feed principal with `PrincipalKind::ExternalUntrusted`.
        let root = PrincipalId::root();
        for action in [
            BusAction::Emit,
            BusAction::Receive,
            BusAction::Request,
            BusAction::Spawn,
            BusAction::Mount,
            BusAction::Approve,
            BusAction::RegisterSchema,
        ] {
            bus.grants().add_grant(Grant::new(
                root.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ))?;
        }

        let external_feed = principal("/adapters/external-feed");
        bus.grants().register_principal(
            external_feed.clone(),
            PrincipalKind::ExternalUntrusted,
            SubscriberClass::Standard,
        );
        bus.grants().add_grant(Grant::new(
            external_feed.clone(),
            BusAction::Emit,
            GrantTarget::Thing(things.calendar_feed),
            SchemaPattern::Exact(schema("calendar.invite@1")),
            GrantEffect::Allow,
            root.clone(),
        ))?;

        let root_token = bus
            .grants()
            .mint_stream_token(
                &root,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                86_400,
            )?
            .encode_bearer()?;

        // 4. Start all supervised Adapters & Flows cleanly through `Supervisor`.
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let recorder_telemetry = Arc::new(RwLock::new(RecorderTelemetry::default()));
        let jarvis_telemetry = Arc::new(RwLock::new(JarvisTelemetry::default()));

        let policy_adapter = Arc::new(DemoPolicyAdapter::new());
        let (recorder_adapter, recorder_rx) =
            StorageRecorderAdapter::new(Arc::clone(&recorder_telemetry));
        let (smart_home, smart_home_rx) = SmartHomeAdapter::new(things.clone());
        let smart_home = Arc::new(smart_home);
        let (vehicle, vehicle_rx) = VehicleAdapter::new(things.model_y);
        let (poller, poller_rx) = PollerAdapter::new(things.clone());
        let clock = ClockAdapter::new(things.clock, Duration::from_secs(20));
        let motion_flow = build_motion_light_flow(&things);
        let (loop_a, loop_a_rx) = LoopNodeAdapter::new(
            "loop-a",
            "/flows/loop-a",
            things.loop_a,
            things.loop_b,
            p("/flows/loop-b"),
        );
        let (loop_b, loop_b_rx) = LoopNodeAdapter::new(
            "loop-b",
            "/flows/loop-b",
            things.loop_b,
            things.loop_a,
            p("/flows/loop-a"),
        );
        let (jarvis, jarvis_rx) =
            JarvisAgentAdapter::new(things.clone(), Arc::clone(&jarvis_telemetry));

        supervisor.start_root_adapter(policy_adapter)?;
        supervisor.start_root_adapter(Arc::new(recorder_adapter))?;
        supervisor.start_root_adapter(Arc::clone(&smart_home) as Arc<dyn totem_core::Adapter>)?;
        supervisor.start_root_adapter(Arc::new(vehicle))?;
        supervisor.start_root_adapter(Arc::new(poller))?;
        supervisor.start_root_adapter(Arc::new(clock))?;
        supervisor.start_root_adapter(Arc::new(motion_flow))?;
        supervisor.start_root_adapter(Arc::new(loop_a))?;
        supervisor.start_root_adapter(Arc::new(loop_b))?;
        supervisor.start_root_adapter(Arc::new(jarvis))?;

        // Wait for all core demo adapters to subscribe and emit initial retained facts.
        let _ = tokio::join!(
            recorder_rx,
            smart_home_rx,
            vehicle_rx,
            poller_rx,
            loop_a_rx,
            loop_b_rx,
            jarvis_rx,
        );
        // Brief yield to ensure MotionLightFlow subscription is registered before serving requests.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let principals = vec![
            PrincipalDescriptor {
                principal: root,
                label: "Root Human".to_string(),
                role: "Authoritative Human principal with explicit BusAction::Approve grant".to_string(),
            },
            PrincipalDescriptor {
                principal: principal("/agents/jarvis"),
                label: "Jarvis AI Agent".to_string(),
                role: "Autonomous LlmAgent (Ask + deny_tainted_llm on critical locks; fixed Agent class blocks ephemeral)".to_string(),
            },
            PrincipalDescriptor {
                principal: principal("/adapters/smart-home"),
                label: "Smart Home Adapter".to_string(),
                role: "Owns /rooms/** (lights, critical lock, motion, thermostat, ephemeral keypad)".to_string(),
            },
            PrincipalDescriptor {
                principal: principal("/adapters/vehicle"),
                label: "Vehicle Adapter".to_string(),
                role: "Owns /cars/model-y (EV battery + critical lock via opaque OAuth handle)".to_string(),
            },
            PrincipalDescriptor {
                principal: principal("/adapters/poller"),
                label: "Cloud Poller Adapter".to_string(),
                role: "Clock-driven pull adapter emitting /money/checking & /weather/local (Principle 5)".to_string(),
            },
            PrincipalDescriptor {
                principal: principal("/flows/motion-light"),
                label: "Motion -> Light Flow".to_string(),
                role: "Pure functional Flow reducer mapping motion@1 -> switch.request@1".to_string(),
            },
            PrincipalDescriptor {
                principal: principal("/adapters/recorder"),
                label: "Storage Recorder".to_string(),
                role: "Removable Observer subscribed to /** (fixed Storage class hard-excludes ephemeral schemas)".to_string(),
            },
            PrincipalDescriptor {
                principal: principal("/adapters/policy"),
                label: "Policy Adapter".to_string(),
                role: "Active approval policy adapter (removing it makes core fail closed on Ask)".to_string(),
            },
            PrincipalDescriptor {
                principal: external_feed,
                label: "External Calendar Feed".to_string(),
                role: "ExternalUntrusted principal — bus authoritatively stamps tainted provenance (C4)".to_string(),
            },
        ];

        let web_state = DemoWebState {
            bus: Arc::clone(&bus),
            supervisor: Arc::clone(&supervisor),
            things,
            smart_home,
            recorder_telemetry: Arc::clone(&recorder_telemetry),
            jarvis_telemetry: Arc::clone(&jarvis_telemetry),
            root_token: root_token.clone(),
            principals,
            pin_counter: Arc::new(AtomicU64::new(0)),
        };

        let web_adapter = Arc::new(
            DemoWebAdapter::with_listener(listener, web_state)
                .map_err(|e| CoreError::Adapter(format!("listener error: {e}")))?,
        );
        let mut addr_rx = web_adapter.bound_addr_watcher();
        supervisor.start_root_adapter(web_adapter)?;

        let addr = loop {
            if let Some(a) = *addr_rx.borrow() {
                break a;
            }
            if addr_rx.changed().await.is_err() {
                return Err(CoreError::Adapter(
                    "web adapter closed before reporting bound address".to_string(),
                ));
            }
        };
        // Brief yield so axum::serve is actively accepting connections.
        tokio::time::sleep(Duration::from_millis(25)).await;

        Ok(Self {
            addr,
            bus,
            supervisor,
            root_token,
            recorder_telemetry,
            jarvis_telemetry,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    pub fn supervisor(&self) -> &Arc<Supervisor> {
        &self.supervisor
    }

    pub fn root_token(&self) -> &str {
        &self.root_token
    }

    pub fn recorder_telemetry(&self) -> RecorderTelemetry {
        self.recorder_telemetry.read().clone()
    }

    pub fn jarvis_telemetry(&self) -> JarvisTelemetry {
        self.jarvis_telemetry.read().clone()
    }

    pub fn shutdown(&self) {
        self.supervisor.shutdown_all();
    }
}
