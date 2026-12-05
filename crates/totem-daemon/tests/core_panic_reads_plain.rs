//! A panic the core's own supervisor catches (an integration that does not use the SDK's
//! runner and was not wrapped by the hub) reads exactly like one the SDK or the hub caught:
//! the same plain reason for people, the panic's own words only for the log.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, CoreError, EgressRule, EventBus, Path,
    PrincipalId, PrincipalKind, SandboxCapability, SubscriberClass, Supervisor,
};

struct Panics {
    manifest: AdapterManifest,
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
        panic!("a fault on purpose");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_panic_the_core_caught_reads_like_one_the_sdk_caught() {
    assert_eq!(totem_core::ADAPTER_PANIC_REASON, totem_adapter_sdk::PANIC_REASON);

    let supervisor = Supervisor::new(EventBus::new("core-panic-reads-plain"));
    let principal = PrincipalId::new("/adapters/raw").unwrap();
    supervisor
        .start_root_adapter(Arc::new(Panics {
            manifest: AdapterManifest {
                name: "raw".to_string(),
                version: "0.1.0".to_string(),
                principal: principal.clone(),
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: Path::new("/adapters/raw").unwrap(),
                is_policy_adapter: false,
                schemas_emitted: vec![],
                schemas_accepted: vec![],
                bus_grants: vec![],
                sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
            },
        }))
        .unwrap();

    // On this single-threaded runtime the integration's tasks run while this one yields.
    let mut status = supervisor.status(&principal);
    for _ in 0..64 {
        if !matches!(status, Some(AdapterStatus::Running | AdapterStatus::Starting)) {
            break;
        }
        tokio::task::yield_now().await;
        status = supervisor.status(&principal);
    }
    let Some(AdapterStatus::Failed { message }) = status else {
        panic!("a panicking integration reads {status:?}");
    };
    assert_eq!(
        totem_adapter_sdk::panic_detail(&message),
        Some("a fault on purpose"),
        "{message}"
    );
}
