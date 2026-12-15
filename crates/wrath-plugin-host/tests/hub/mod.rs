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

/// A finite script runs against the same supervisor and grants as live adapters.
/// The caller can reuse its store across runs.
pub async fn run_script(capabilities: &str, run: &str, store: Arc<wrath_plugin_host::MemoryKv>) {
    use wrath_adapter_vault::{EgressBroker, VaultStore};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let source = format!(
        r#"
        const spec={{id:"sample", name:"Sample",category:"other",summary:"Test device",
            profiles:{{lamp:["switch"]}}, capabilities:{{{capabilities}}}}};
        async function run(ctx) {{
            function check(b) {{ if (!b) throw Error("check failed"); }}
            async function denied(action) {{
                try {{ await action(); }} catch (e) {{ return; }}
                throw Error("expected refusal");
            }}
            {run}
        }}
    "#
    );
    let script = ScriptPackage::compile(&source, Some(&["127.0.0.1/32"])).unwrap();
    let adapter = ScriptAdapter::new(
        script,
        Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory()))),
        store,
        json!({}),
    );
    let harness = hub();
    let handle = harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match harness.supervisor().status(&handle.principal) {
                Some(wrath_core::AdapterStatus::Failed { message }) => panic!("{message}"),
                Some(wrath_core::AdapterStatus::Stopped) => break,
                _ => tokio::task::yield_now().await,
            }
        }
    })
    .await
    .expect("script did not finish");
}
