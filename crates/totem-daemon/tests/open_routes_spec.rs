//! The served OpenAPI document and the hub agree on a wrong token, route by route.
//!
//! Every route checks a token that is sent, the open ones (`/v1/hub`, `/v1/health`,
//! `/v1/openapi.json`) included, and refuses a wrong one with 401. A client generated from the
//! document must find that answer listed, so each operation the hub serves is called with a
//! wrong token and the status it answers must be one its operation lists.

use std::path::{Path, PathBuf};

use serde_json::Value;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "totem_e2e_root_token_open_routes_spec_012345";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &Path) -> DaemonConfig {
    let dir = dir.display();
    let text = format!(
        r#"
[daemon]
bus_id = "open-routes-spec"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

/// `path` with each `{parameter}` filled in with a placeholder.
fn concrete(path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest[open..].find('}').map_or(rest.len(), |at| open + at + 1);
        out.push_str("placeholder");
        rest = &rest[close..];
    }
    out.push_str(rest);
    out
}

#[tokio::test]
async fn every_route_the_document_lists_answers_a_wrong_token_with_a_status_it_lists() {
    let dir = std::env::temp_dir().join(format!("totem-open-routes-spec-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("the hub starts");
    let base = format!("http://{}", daemon.http_addr());
    let client = reqwest::Client::new();

    let document: Value = client
        .get(format!("{base}/v1/openapi.json"))
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("the served document is JSON");
    let paths = document["paths"].as_object().expect("the document lists paths");

    let mut checked = Vec::new();
    let mut disagree = Vec::new();
    for (path, operations) in paths {
        for (method, operation) in operations.as_object().expect("operations") {
            let Ok(verb) = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes()) else {
                continue;
            };
            let mut request = client
                .request(verb, format!("{base}{}", concrete(path)))
                .bearer_auth("totem_p_not_a_real_token");
            if operation.get("requestBody").is_some() {
                request = request.json(&serde_json::json!({}));
            }
            let status = request.send().await.expect("request").status().as_u16().to_string();
            let listed = operation["responses"].as_object().expect("responses");
            if !listed.contains_key(&status) {
                disagree.push(format!(
                    "{} {path} answered {status}; the document lists {:?}",
                    method.to_ascii_uppercase(),
                    listed.keys().collect::<Vec<_>>()
                ));
            }
            checked.push(format!("{method} {path}"));
        }
    }
    daemon.shutdown().await.expect("the hub stops");

    for open in ["get /v1/hub", "get /v1/health", "get /v1/openapi.json"] {
        assert!(checked.iter().any(|route| route == open), "{open} is in the document");
    }
    assert!(disagree.is_empty(), "the hub and its document disagree:\n{}", disagree.join("\n"));
}
