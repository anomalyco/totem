//! A clean stop of a real hub keeps the activity history of everything it answered.
//!
//! The hub is the `totemd` binary. A burst of switch requests is answered, the hub is asked to
//! stop at once (SIGTERM, as a service manager does), and after it exits the activity history
//! must hold every one of those requests. Before the fix the recorder dropped its queue on the
//! stop signal and the process exited without waiting, so most of a burst was lost.
//!
//! The hub answers on its address before its integrations have started, so the burst waits
//! until the hub says its helpers are running. A request that reaches the porch light before
//! its helper listens is refused with nothing to answer it (a `no_route` rejection, still an
//! HTTP 200), and a refused request is never handed to anyone, the activity history included.
//! Only requests the porch light answered count as answered.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_recorder::{RecorderQueryRequest, RecorderStorage, RecorderStore};
use totem_core::{EventKind, Path, SchemaName};

const TOKEN: &str = "totem_clean_stop_root_token_0123456789abcdef";
const BURST: usize = 500;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_stop_keeps_the_activity_of_every_answered_request() {
    let dir = std::env::temp_dir().join(format!("totemd-clean-stop-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbus_id = \"clean-stop\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{0}\"\n\
             state_db = \"{0}/state.db\"\nroot_token = \"${{TOTEM_CLEAN_STOP_TOKEN}}\"\n\
             log_level = \"warn\"\n\n[recorder]\nenabled = true\n\n[helpers]\nenabled = true\n\
             owned_prefix = \"/helpers\"\n\n[[helpers.input_booleans]]\n\
             path = \"/helpers/porch-light\"\nname = \"Porch light\"\ninitial = false\n",
            dir.display()
        ),
    )
    .expect("write config");

    let mut hub = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(&config)
        .env("HOME", &dir)
        .env("TOTEM_CLEAN_STOP_TOKEN", TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start totemd");
    let mut stderr = BufReader::new(hub.stderr.take().expect("stderr"));
    let mut seen = String::new();
    let url = loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).expect("read the hub's output") == 0 {
            let _ = hub.kill();
            panic!("the hub stopped before it was running:\n{seen}");
        }
        seen.push_str(&line);
        if let Some(at) = line.find("http://127.0.0.1:") {
            break line[at..].trim().to_string();
        }
    };

    let client = reqwest::Client::new();
    wait_for_helpers_running(&client, &url).await;

    let mut requests = tokio::task::JoinSet::new();
    // A few dozen at a time, like several apps at once; thousands of simultaneous connects
    // would only test the listen backlog.
    let in_flight = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    for n in 0..BURST {
        let client = client.clone();
        let url = url.clone();
        let in_flight = std::sync::Arc::clone(&in_flight);
        requests.spawn(async move {
            let _permit = in_flight.acquire_owned().await.expect("semaphore");
            let response = client
                .post(format!("{url}/v1/requests"))
                .bearer_auth(TOKEN)
                .json(&json!({
                    "path": "/helpers/porch-light",
                    "schema": "switch@1",
                    "payload": { "on": n % 2 == 0 },
                    "deadline_ms": 10_000,
                }))
                .send()
                .await
                .expect("request sent");
            let status = response.status().as_u16();
            let body = response.text().await.expect("read the answer");
            (status, body)
        });
    }
    let mut answered = 0;
    let mut not_answered = Vec::new();
    while let Some(result) = requests.join_next().await {
        let (status, body) = result.expect("request task");
        let kind = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|answer| answer["outcome"]["kind"]["type"].as_str().map(str::to_owned));
        if status == 200 && kind.as_deref() == Some("response") {
            answered += 1;
        } else {
            not_answered.push(format!("{status} {body}"));
        }
    }
    assert_eq!(
        answered, BURST,
        "the porch light answered every request in the burst; not answered:\n{}",
        not_answered.join("\n")
    );

    // Stop at once, as a service manager does.
    let status = Command::new("kill")
        .arg("-TERM")
        .arg(hub.id().to_string())
        .status()
        .expect("send SIGTERM");
    assert!(status.success());
    let mut rest = String::new();
    for line in stderr.lines() {
        rest.push_str(&line.expect("read the hub's output"));
        rest.push('\n');
    }
    let exit = hub.wait().expect("the hub exits");
    assert!(exit.success(), "the hub stopped cleanly: {exit:?}\n{seen}{rest}");

    let store = RecorderStore::open(&RecorderStorage::SqliteFile(dir.join("recorder.db")))
        .expect("open the activity history");
    let recorded = store
        .query(&RecorderQueryRequest {
            path: Some(Path::new("/helpers/porch-light").expect("path")),
            schema: Some(SchemaName::parse("switch@1").expect("schema")),
            limit: Some(100_000),
            ..RecorderQueryRequest::default()
        })
        .expect("query the activity history");
    let requests_recorded = recorded
        .events
        .iter()
        .filter(|event| matches!(event.kind, EventKind::Request { .. }))
        .count();
    assert_eq!(
        requests_recorded, BURST,
        "every answered request is in the activity history after a clean stop \
         ({} switch events recorded in all)\n{rest}",
        recorded.events.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Waits until the hub says its helpers are running, read from the retained
/// `integration.status@1` Fact the hub keeps for them. Running means the helpers started and
/// are ready, and a helper is ready only once it listens for requests.
async fn wait_for_helpers_running(client: &reqwest::Client, url: &str) {
    let mut status = client
        .get(format!("{url}/v1/events"))
        .query(&[
            ("path_glob", "/system/integrations/helpers"),
            ("schema", "integration.status@1"),
        ])
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("GET /v1/events");
    assert!(status.status().is_success(), "the hub streams its status: {}", status.status());
    let mut seen = String::new();
    let running = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(chunk) = status.chunk().await.expect("read the hub's status") {
            seen.push_str(&String::from_utf8_lossy(&chunk));
            let said_running = seen
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .filter_map(|data| serde_json::from_str::<Value>(data.trim()).ok())
                .any(|frame| frame["event"]["payload"]["state"] == "running");
            if said_running {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(running, Ok(true), "the hub never said its helpers are running:\n{seen}");
}
