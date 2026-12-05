//! An adapter whose own code panics stops as failed, with a plain reason, instead of staying
//! marked running with nothing behind it.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::{schemas, AdapterApp, HandlerResponse, PANIC_REASON};
use totem_core::{AdapterStatus, PrincipalId};

/// Waits until the supervisor no longer says `principal` is running, and returns its status.
async fn stopped(harness: &TestHarness, principal: &PrincipalId) -> AdapterStatus {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match harness.supervisor().status(principal) {
                Some(AdapterStatus::Running | AdapterStatus::Starting) => tokio::task::yield_now().await,
                Some(other) => return other,
                None => return AdapterStatus::Stopped,
            }
        }
    })
    .await
    .expect("it stops instead of staying marked running")
}

fn assert_failed_with_the_plain_reason(status: AdapterStatus) {
    match status {
        AdapterStatus::Failed { message } => {
            assert!(message.contains(PANIC_REASON), "{message}");
            assert!(message.contains("on purpose"), "the panic's own words follow, for the log: {message}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[tokio::test]
async fn a_request_handler_that_panics_stops_the_adapter_as_failed() {
    let harness = TestHarness::new();
    let app = AdapterApp::builder("panicking-handler", "/panicking-handler")
        .unwrap()
        .mount_thing("/panicking-handler/lamp", vec![schemas::switch()], vec![schemas::switch()])
        .unwrap()
        .on_request_json("/panicking-handler/lamp", totem_core::SchemaPattern::Exact(schemas::switch()), |_req| async move {
            if true {
                panic!("a fault on purpose");
            }
            Ok(HandlerResponse::json(json!({})))
        })
        .unwrap()
        .build()
        .unwrap();
    let app = Arc::new(app);
    let handle = harness.mount_app(Arc::clone(&app)).await.unwrap();
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        harness.request("/panicking-handler/lamp", schemas::switch(), json!({"on": true})),
    )
    .await;
    assert_failed_with_the_plain_reason(stopped(&harness, &handle.principal).await);
}

#[tokio::test]
async fn a_runner_that_panics_stops_the_adapter_as_failed() {
    let harness = TestHarness::new();
    let app = AdapterApp::builder("panicking-runner", "/panicking-runner")
        .unwrap()
        .on_run(|_rt| async move {
            tokio::task::yield_now().await;
            panic!("a fault on purpose");
        })
        .build()
        .unwrap();
    let handle = harness.mount_app(Arc::new(app)).await.unwrap();
    assert_failed_with_the_plain_reason(stopped(&harness, &handle.principal).await);
}

#[tokio::test]
async fn an_init_hook_that_panics_fails_readiness_and_the_adapter() {
    let harness = TestHarness::new();
    let app = AdapterApp::builder("panicking-init", "/panicking-init")
        .unwrap()
        .on_init(|_rt| async move { panic!("a fault on purpose") })
        .build()
        .unwrap();
    let app = Arc::new(app);
    let refused = harness.mount_app(Arc::clone(&app)).await.expect_err("never ready");
    assert!(refused.to_string().contains(PANIC_REASON), "{refused}");
    let principal = PrincipalId::new("/adapters/panicking-init").unwrap();
    assert_failed_with_the_plain_reason(stopped(&harness, &principal).await);
}
