//! A message definition the hub refuses stops an SDK adapter with a reason naming it.

use std::sync::Arc;

use serde_json::json;
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::AdapterApp;
use totem_core::{Schema, SchemaName};

#[tokio::test]
async fn a_definition_defined_differently_already_stops_the_adapter_with_its_name() {
    let harness = TestHarness::new();
    let name = SchemaName::parse("clash.reading@1").unwrap();
    harness
        .register_schema(Schema::new(name.clone(), json!({"type": "object", "required": ["a"]})))
        .unwrap();
    let app = AdapterApp::builder("clashing", "/clashing")
        .unwrap()
        .register_schema(Schema::new(name, json!({"type": "object"})))
        .build()
        .unwrap();
    let refused = harness.mount_app(Arc::new(app)).await.expect_err("it must not run");
    let reason = refused.to_string();
    assert!(reason.contains("clash.reading@1 messages differently"), "{reason}");
    assert!(!reason.contains("schema"), "{reason}");
}

#[tokio::test]
async fn the_same_definition_registered_first_by_the_hub_is_fine() {
    let harness = TestHarness::new();
    let schema = Schema::new(SchemaName::parse("same.reading@1").unwrap(), json!({"type": "object"}));
    harness.register_schema(schema.clone()).unwrap();
    let app = AdapterApp::builder("same", "/same").unwrap().register_schema(schema).build().unwrap();
    harness.mount_app(Arc::new(app)).await.expect("runs");
}
