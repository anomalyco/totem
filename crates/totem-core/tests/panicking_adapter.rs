//! An integration whose own code panics is shown failed by the core's supervisor, whether or
//! not it uses the SDK's runner or the hub's wrapper: it never reads as running with nothing
//! behind it, and it loses its access like any integration that stopped.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, CoreError, EgressRule,
    EventBus, Grant, GrantEffect, GrantTarget, Path, PathGlob, PrincipalId, PrincipalKind,
    SandboxCapability, SchemaPattern, SubscriberClass, Supervisor, ADAPTER_PANIC_REASON,
};

struct Panics {
    manifest: AdapterManifest,
    started: watch::Sender<bool>,
}

#[async_trait]
impl Adapter for Panics {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        _ctx: AdapterContext,
        _shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let _ = self.started.send(true);
        tokio::task::yield_now().await;
        panic!("a fault on purpose");
    }
}

fn manifest(name: &str) -> AdapterManifest {
    let principal = PrincipalId::new(format!("/adapters/{name}")).unwrap();
    AdapterManifest {
        name: name.to_string(),
        version: "0.1.0".to_string(),
        principal: principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new(format!("/adapters/{name}")).unwrap(),
        is_policy_adapter: false,
        schemas_emitted: vec![],
        schemas_accepted: vec![],
        bus_grants: vec![Grant::new(
            principal,
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new(format!("/adapters/{name}/**")).unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        )],
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    }
}

/// Lets every task that is ready run, on this single-threaded runtime, until `principal` has
/// left `Running` or nothing is left to run.
async fn settle(supervisor: &Supervisor, principal: &PrincipalId) -> Option<AdapterStatus> {
    for _ in 0..64 {
        let status = supervisor.status(principal);
        if !matches!(status, Some(AdapterStatus::Running | AdapterStatus::Starting)) {
            return status;
        }
        tokio::task::yield_now().await;
    }
    supervisor.status(principal)
}

#[tokio::test(flavor = "current_thread")]
async fn an_integration_that_panics_is_failed_and_loses_its_access() {
    let bus = EventBus::new("panicking-adapter");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let (started, mut started_rx) = watch::channel(false);
    let adapter = Panics {
        manifest: manifest("panics"),
        started,
    };
    let principal = adapter.manifest.principal.clone();
    supervisor.start_root_adapter(Arc::new(adapter)).unwrap();
    while !*started_rx.borrow() {
        started_rx.changed().await.unwrap();
    }
    assert_eq!(supervisor.running_count(), 1);

    let status = settle(&supervisor, &principal).await;
    let Some(AdapterStatus::Failed { message }) = status else {
        panic!("a panicking integration still reads {status:?}");
    };
    assert!(message.contains(ADAPTER_PANIC_REASON), "{message}");
    assert!(message.contains("a fault on purpose"), "{message}");
    assert_eq!(supervisor.running_count(), 0);
    assert!(
        !bus.grants().has_any_grants(&principal),
        "a panicked integration kept its access"
    );
}
