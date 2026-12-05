//! A clean stop of a real hub keeps the activity history of everything it answered.
//!
//! The hub is the `totemd` binary. A burst of switch requests is answered, the hub is asked to
//! stop at once (SIGTERM, as a service manager does), and after it exits the activity history
//! must hold every one of those requests. Before the fix the recorder dropped its queue on the
//! stop signal and the process exited without waiting, so most of a burst was lost.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::process::{Command, Stdio};

use serde_json::json;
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
            client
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
                .map(|response| response.status().as_u16())
        });
    }
    let mut answered = 0;
    while let Some(result) = requests.join_next().await {
        if result.expect("request task").expect("request sent") == 200 {
            answered += 1;
        }
    }
    assert_eq!(answered, BURST, "every request in the burst was answered");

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
