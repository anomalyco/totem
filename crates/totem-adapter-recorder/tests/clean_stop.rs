//! A clean stop writes every activity event that is still queued, within a bounded time, and
//! reports what it could not write when that time runs out.
//!
//! Before this, the recorder left its loop on the stop signal and dropped its queue: a burst of
//! requests just before a clean stop lost most of its activity history without a word.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use totem_adapter_recorder::{
    start_recorder, RecorderConfig, RecorderStorage, RecorderStore,
};
use totem_core::{
    BusAction, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};

const BURST: u64 = 500;

fn temp_db(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("totem-recorder-{tag}-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("recorder.db");
    (dir, db)
}

/// Starts a recorder on a file store and queues `BURST` facts without letting it run: the
/// test runtime has one thread and nothing here yields between the emits.
async fn queue_a_burst(config: RecorderConfig) -> (Arc<Supervisor>, totem_adapter_recorder::RecorderHandle) {
    let bus = EventBus::new("bus-recorder-clean-stop");
    let name = SchemaName::parse("switch@1").unwrap();
    bus.schemas()
        .register(Schema::new(name.clone(), json!({ "type": "object" })))
        .unwrap();
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let emitter = PrincipalId::new("/adapters/helpers").unwrap();
    bus.grants()
        .register_principal(emitter.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    bus.grants()
        .add_grant(Grant::new(
            emitter.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let handle = start_recorder(&supervisor, config).unwrap();
    handle.wait_ready().await.unwrap();

    let path = Path::new("/helpers/porch-light").unwrap();
    let thing = bus.paths().register(path.clone(), vec![name.clone()], vec![]).unwrap();
    for n in 0..BURST {
        bus.emit(Event::fact(
            thing,
            path.clone(),
            name.clone(),
            json!({ "on": n % 2 == 0, "n": n }),
            emitter.clone(),
            Origin::Adapter,
        ))
        .unwrap();
    }
    (supervisor, handle)
}

#[tokio::test]
async fn a_clean_stop_writes_everything_still_queued() {
    let (dir, db) = temp_db("drain");
    let config = RecorderConfig::new().with_storage(RecorderStorage::SqliteFile(db.clone()));
    let (supervisor, handle) = queue_a_burst(config).await;

    let stopped = handle.stop_watch();
    supervisor.shutdown_all();
    let report = stopped
        .wait(Duration::from_secs(30))
        .await
        .expect("the recorder reports when it has stopped");
    drop(handle);

    // The loop may have written an event or two before it saw the stop; the rest are written
    // by the stop itself, and nothing is left behind.
    assert_eq!(report.left_behind, 0, "{report:?}");
    assert!(!report.out_of_time, "{report:?}");
    assert!(report.written > 0, "{report:?}");
    let reopened = RecorderStore::open(&RecorderStorage::SqliteFile(db)).unwrap();
    assert_eq!(reopened.count().unwrap() as u64, BURST, "every queued event was written");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_stop_that_runs_out_of_time_says_how_much_it_left() {
    let (dir, db) = temp_db("budget");
    let config = RecorderConfig::new()
        .with_storage(RecorderStorage::SqliteFile(db.clone()))
        .with_stop_budget(Duration::ZERO);
    let (supervisor, handle) = queue_a_burst(config).await;

    let stopped = handle.stop_watch();
    supervisor.shutdown_all();
    let report = stopped
        .wait(Duration::from_secs(30))
        .await
        .expect("the recorder reports when it has stopped");
    drop(handle);

    assert!(report.out_of_time, "{report:?}");
    assert!(report.left_behind > 0, "{report:?}");
    let reopened = RecorderStore::open(&RecorderStorage::SqliteFile(db)).unwrap();
    assert_eq!(
        reopened.count().unwrap() as u64 + report.left_behind,
        BURST,
        "every queued event is either written or counted as left behind: {report:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}
