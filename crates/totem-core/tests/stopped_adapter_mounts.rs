//! An adapter that was stopped may still be finishing its work. Whatever it tries to mount
//! then is refused: retiring its Things happens once, right after the stop, and a mount
//! after that would outlive it, listed and impossible to control.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, EventBus, Path, PrincipalId,
    PrincipalKind, SubscriberClass, Supervisor,
};

struct LateMounter {
    manifest: AdapterManifest,
    ready: mpsc::UnboundedSender<()>,
    outcome: mpsc::UnboundedSender<Result<(), CoreError>>,
}

#[async_trait]
impl Adapter for LateMounter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        ctx.register_thing(Path::new("/late/early")?, vec![], vec![])?;
        let _ = self.ready.send(());
        let _ = shutdown.wait_for(|stop| *stop).await;
        // Still finishing: report a connection one last time, which mounts a Thing.
        let late = ctx.register_thing(Path::new("/late/connection")?, vec![], vec![]);
        let _ = self.outcome.send(late.map(|_| ()));
        Ok(())
    }
}

#[tokio::test]
async fn a_stopped_adapter_cannot_mount_after_its_things_were_retired() {
    let bus = EventBus::new("late-mount");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/late").unwrap();
    let (ready_tx, mut ready) = mpsc::unbounded_channel();
    let (outcome_tx, mut outcome) = mpsc::unbounded_channel();
    let adapter = LateMounter {
        manifest: AdapterManifest {
            name: "late".into(),
            version: "1".into(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/late").unwrap(),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![],
            sandbox: vec![],
        },
        ready: ready_tx,
        outcome: outcome_tx,
    };
    supervisor.start_root_adapter(Arc::new(adapter)).unwrap();
    ready.recv().await.expect("adapter ran");

    assert!(supervisor.stop_adapter(&principal));
    let retired = supervisor.retire_owned_things(&principal).unwrap();
    assert_eq!(retired.len(), 1);

    let late = outcome.recv().await.expect("adapter finished");
    assert!(matches!(late, Err(CoreError::Denied(_))), "{late:?}");
    assert!(bus.paths().list().iter().all(|record| !record.primary_path.as_str().starts_with("/late")));
}
