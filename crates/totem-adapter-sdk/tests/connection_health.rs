//! The shared connection-health helper every device integration reports through.
//!
//! An integration's runner (or a shared transport helper on its behalf) says whether its device
//! answers with `connected` / `not_connected`, `device_connected` / `device_not_connected` when
//! it talks to several devices, or a `connection_report` handed to a transport helper. All of
//! them feed one tracker per adapter, shared by every clone of its runtime, and publish the
//! retained `adapter.health@1` fact the hub reads only when something changed.

use std::sync::Arc;
use std::time::Duration;

use totem_adapter_sdk::{AdapterApp, TestHarness};
use totem_core::SchemaName;

const WAIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn every_way_of_reporting_goes_through_one_tracker_and_publishes_changes_only() {
    let harness = TestHarness::new();
    let app = Arc::new(
        AdapterApp::builder("looping-lights", "/looping")
            .unwrap()
            .egress_none()
            .on_run(|rt| async move {
                // A device that keeps failing the same way is reported once.
                rt.not_connected("connection refused");
                rt.not_connected("connection refused");
                // Any clone of the runtime reports into the same tracker.
                rt.clone().connected();
                rt.connected();
                // Several devices fold into one report.
                rt.device_connected("den");
                rt.device_not_connected("kitchen", "timed out");
                rt.device_not_connected("kitchen", "timed out");
                // A transport helper's report is the same tracker again.
                let report = rt.connection_report();
                report(Err("the device closed the connection".to_string()));
                let _ = rt.shutdown().changed().await;
                Ok(())
            })
            .build()
            .unwrap(),
    );
    harness.mount_app(Arc::clone(&app)).await.expect("mount");

    let mut seen = Vec::new();
    for _ in 0..4 {
        let fact = harness
            .next_fact_matching("/looping/connection", SchemaName::adapter_health(), WAIT)
            .await
            .expect("a health report");
        assert_eq!(fact.payload["adapter"], "looping-lights");
        seen.push((
            fact.payload["status"].as_str().unwrap_or_default().to_string(),
            fact.payload["reason"].as_str().unwrap_or_default().to_string(),
        ));
    }
    assert_eq!(
        seen,
        vec![
            ("disconnected".to_string(), "connection refused".to_string()),
            ("running".to_string(), String::new()),
            (
                "degraded".to_string(),
                "1 of 2 devices not answering: timed out".to_string()
            ),
            (
                "disconnected".to_string(),
                "the device closed the connection".to_string()
            ),
        ]
    );
    // Nothing else was published: repeats of an unchanged state stay quiet.
    assert!(harness
        .next_fact_matching(
            "/looping/connection",
            SchemaName::adapter_health(),
            Duration::from_millis(200)
        )
        .await
        .is_err());
}
