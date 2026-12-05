//! A message definition the hub refuses stops the HTTP integration with a reason naming it.

use std::sync::Arc;

use serde_json::json;
use totem_adapter_http::{schemas, HttpAdapter, PayloadMapping, PollTargetConfig, UnifiedHttpConfig};
use totem_core::{AdapterStatus, EventBus, Path, Schema, SchemaName, Supervisor};

#[tokio::test]
async fn a_built_in_definition_defined_differently_stops_it_with_its_name() {
    let bus = EventBus::new("http-refused-definitions");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    // The first of its own definitions the hub does not hold yet, registered differently first.
    let mine = schemas::builtin_http_schemas()
        .into_iter()
        .find(|mine| {
            bus.schemas()
                .register(Schema::new(mine.name.clone(), json!({"type": "object", "description": "another version"})))
                .is_ok()
        })
        .expect("a definition of its own");
    let mapping = PayloadMapping::new(SchemaName::parse("metric.sample@1").unwrap()).with_field("temp", "temp");
    let config = UnifiedHttpConfig::new(
        None,
        Vec::new(),
        vec![PollTargetConfig::new(
            "pull",
            "http://127.0.0.1:9/reading".to_string(),
            Path::new("/adapters/http/pull").unwrap(),
            mapping,
        )],
    );
    let handle = supervisor.start_root_adapter(Arc::new(HttpAdapter::new(config))).unwrap();
    let reason = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match supervisor.status(&handle.principal) {
                Some(AdapterStatus::Failed { message }) => return message,
                Some(AdapterStatus::Running | AdapterStatus::Starting) => tokio::task::yield_now().await,
                other => panic!("expected a failure, got {other:?}"),
            }
        }
    })
    .await
    .expect("it stops instead of running half working");
    assert!(reason.contains(&format!("{} messages differently", mine.name)), "{reason}");
}

#[tokio::test]
async fn a_webhook_may_map_onto_a_definition_the_hub_already_has() {
    let bus = EventBus::new("http-existing-definition");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let existing = SchemaName::parse("reading.shared@1").unwrap();
    bus.schemas()
        .register(Schema::new(existing.clone(), json!({"type": "object", "required": ["temp"]})))
        .unwrap();
    let config = UnifiedHttpConfig::new(
        None,
        Vec::new(),
        vec![PollTargetConfig::new(
            "pull",
            "http://127.0.0.1:9/reading".to_string(),
            Path::new("/adapters/http/pull").unwrap(),
            PayloadMapping::new(existing).with_field("temp", "temp"),
        )],
    );
    let handle = supervisor.start_root_adapter(Arc::new(HttpAdapter::new(config))).unwrap();
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(supervisor.status(&handle.principal), Some(AdapterStatus::Running));
    supervisor.shutdown_all();
}
