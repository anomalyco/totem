//! A hub for end-to-end tests: the SDK's test harness with every schema a plugin publishes.

#![allow(dead_code)]

use std::sync::Arc;

use serde_json::json;
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::testing::TestHarness;
use wrath_core::{Schema, SchemaName};

pub fn hub() -> TestHarness {
    let harness = TestHarness::new();
    let mut all = vec![
        schemas::color_schema(),
        schemas::lock_schema(),
        schemas::battery_schema(),
        schemas::power_schema(),
        schemas::energy_schema(),
        schemas::energy_price_schema(),
        schemas::motion_schema(),
        schemas::availability_schema(),
        Schema::new(
            SchemaName::parse("name@1").unwrap(),
            json!({ "type": "object", "required": ["name"] }),
        )
        .with_retained(true),
        Schema::new(
            SchemaName::parse("number@1").unwrap(),
            json!({ "type": "object", "required": ["value"] }),
        )
        .with_retained(true),
        Schema::new(
            SchemaName::parse("select@1").unwrap(),
            json!({ "type": "object", "required": ["option"] }),
        )
        .with_retained(true),
        Schema::new(
            SchemaName::parse("button@1").unwrap(),
            json!({ "type": "object", "required": ["press"] }),
        )
        .with_retained(false),
    ];
    all.extend(schemas::common_schemas());
    for schema in all {
        let _ = harness.register_schema(schema);
    }
    harness
}

/// A family member who may change everything under `prefix`, but whose change to a Critical
/// Thing waits for the owner (`CriticalRule::AskFirst`).
pub fn family_member(harness: &TestHarness, prefix: &str) -> wrath_core::PrincipalId {
    use wrath_core::{BusAction, CriticalRule, PrincipalKind, SchemaPattern, SubscriberClass};
    let member = harness
        .register_principal(
            "/principals/sam",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .unwrap();
    let glob = format!("{prefix}/**");
    harness
        .allow(&member, BusAction::Request, &glob, SchemaPattern::Any)
        .unwrap();
    harness
        .allow(&member, BusAction::Receive, &glob, SchemaPattern::Any)
        .unwrap();
    harness
        .bus()
        .grants()
        .set_critical_rule(member.clone(), CriticalRule::AskFirst);
    member
}

pub fn schema(name: &str) -> SchemaName {
    SchemaName::parse(name).unwrap()
}

pub fn clock() -> Arc<wrath_plugin_host::engine::ManualClock> {
    Arc::new(wrath_plugin_host::engine::ManualClock::new(
        1_700_000_000_000,
        1,
    ))
}
