//! A token that may not see the hub's integrations is told so: `GET /v1/integrations` says
//! the list is hidden, never that the hub has none.

use std::path::PathBuf;

use serde_json::Value;
use wrath_adapter_state::PrincipalRole;
use wrath_core::{BusAction, Grant, GrantEffect, GrantTarget, PathGlob, PrincipalId, SchemaPattern};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_integrations_hidden_0123";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn a_token_that_may_not_see_integrations_is_told_they_are_hidden() {
    let dir = TempDir(std::env::temp_dir().join(format!("wrath-hidden-e2e-{}", uuid::Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let path = dir.0.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-hidden-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{path}"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[helpers]
enabled = true
[[helpers.input_booleans]]
path = "/helpers/porch"
name = "Porch light"
"#
    );
    let config = DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration");
    let daemon = DaemonRuntime::start(config).await.expect("hub starts");
    let addr = daemon.http_addr();
    let client = reqwest::Client::new();
    let list = |token: String| {
        let client = client.clone();
        async move {
            client
                .get(format!("http://{addr}/v1/integrations"))
                .bearer_auth(token)
                .send()
                .await
                .expect("GET /v1/integrations")
                .json::<Value>()
                .await
                .expect("json")
        }
    };

    let owner = list(ROOT_TOKEN.to_string()).await;
    assert!(!owner["integrations"].as_array().unwrap().is_empty(), "{owner}");
    assert_ne!(owner["hidden"], Value::Bool(true), "{owner}");

    for (name, role) in [("bot", PrincipalRole::Agent), ("visitor", PrincipalRole::Guest)] {
        let principal = PrincipalId::new(format!("/principals/{name}")).unwrap();
        let token = daemon
            .state_store()
            .mint_principal(principal.clone(), role, name)
            .expect("token minted")
            .bearer_token;
        if role == PrincipalRole::Agent {
            // The default role gets status summaries. A more restrictive
            // household policy must still hide the whole directory.
            let summary = list(token.clone()).await;
            let rows = summary["integrations"].as_array().unwrap();
            assert!(rows.iter().any(|row| row["id"] == "helpers" && row["name"] == "Helpers"));
            assert!(rows.iter().all(|row| row["state"].is_string() && row.get("message").is_none()));
            assert_ne!(summary["hidden"], Value::Bool(true));
            daemon.bus().grants().add_revoking_deny(Grant::new(
                principal, BusAction::Receive, GrantTarget::PathGlob(PathGlob::new("/system/**").unwrap()),
                SchemaPattern::Any, GrantEffect::Deny, PrincipalId::root(),
            )).unwrap();
        }
        let seen = list(token).await;
        assert_eq!(seen["integrations"], Value::Array(Vec::new()), "{name}: {seen}");
        assert_eq!(seen["hidden"], Value::Bool(true), "{name}: {seen}");
    }
    drop(daemon);
}
