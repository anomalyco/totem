//! End to end: "Found on your network" is not empty after a hub restart.
//!
//! The hub's discovery announces a bridge; the app lists it. The hub restarts, and nothing
//! announces again: the bridge is still listed, with the age it had. An announcement that
//! expired meanwhile is not.

use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use chrono::Utc;
use serde_json::Value;
use totem_adapter_discovery::schemas::all_discovery_schemas;
use totem_adapter_discovery::{CatalogMatch, DiscoveryFoundPayload, DiscoveryTransport};
use totem_core::{Event, Origin, Path, PrincipalId};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_found_0123456789abcdef";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-found-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn start(dir: &FsPath) -> RunningDaemon {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "found-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    let config = DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture config");
    DaemonRuntime::start(config).await.expect("hub starts")
}

async fn found(daemon: &RunningDaemon) -> Vec<Value> {
    let body: Value = reqwest::Client::new()
        .get(format!("http://{}/v1/integrations/found", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("json");
    body["found"].as_array().cloned().unwrap_or_default()
}

/// Announces `payloads` the way the hub's discovery does.
fn announce(daemon: &RunningDaemon, payloads: &[DiscoveryFoundPayload]) {
    for schema in all_discovery_schemas() {
        let _ = daemon.bus().schemas().register(schema);
    }
    let candidates = Path::new("/adapters/discovery/candidates/e2e").unwrap();
    let thing = daemon
        .bus()
        .paths()
        .register(candidates.clone(), all_discovery_schemas().into_iter().map(|s| s.name).collect(), Vec::new())
        .expect("discovery fixture path");
    let discovery = PrincipalId::new("/adapters/discovery").unwrap();
    daemon.bus().grants().register_principal(
        discovery.clone(),
        totem_core::PrincipalKind::Adapter,
        totem_core::SubscriberClass::Standard,
    );
    daemon
        .bus()
        .grants()
        .add_grant(totem_core::Grant::new(
            discovery.clone(),
            totem_core::BusAction::Emit,
            totem_core::GrantTarget::PathGlob(totem_core::PathGlob::new("/adapters/discovery/**").unwrap()),
            totem_core::SchemaPattern::Any,
            totem_core::GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .expect("discovery may emit");
    for payload in payloads {
        daemon
            .bus()
            .emit(Event::fact(
                thing,
                candidates.clone(),
                all_discovery_schemas()[0].name.clone(),
                serde_json::to_value(payload).unwrap(),
                discovery.clone(),
                Origin::Adapter,
            ))
            .expect("announce");
    }
}

fn bridge(fingerprint: &str, name: &str, address: &str, seen: chrono::DateTime<Utc>, ttl: i64) -> DiscoveryFoundPayload {
    DiscoveryFoundPayload {
        fingerprint: fingerprint.into(),
        transport: DiscoveryTransport::Mdns,
        scope: "lan".into(),
        service_type: "_hue._tcp".into(),
        instance_name: name.into(),
        host: None,
        addresses: vec![address.into()],
        port: Some(443),
        location: None,
        properties: Default::default(),
        ttl_secs: 300,
        first_seen: seen,
        last_seen: seen,
        expires_at: seen + chrono::Duration::seconds(ttl),
        matched_adapters: vec![CatalogMatch {
            adapter_id: "totem-adapter-hue".into(),
            rule_name: "philips-hue".into(),
            display_name: name.into(),
            third_party: false,
        }],
    }
}

#[tokio::test]
async fn what_was_found_is_still_listed_after_a_restart_with_its_age() {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let seen = Utc::now() - chrono::Duration::seconds(30);
    announce(
        &daemon,
        &[
            bridge("fp-hall", "Hall Bridge", "192.168.1.30", seen, 3600),
            // Expires a moment after it is announced: gone by the time the hub is back.
            bridge("fp-short", "Short Bridge", "192.168.1.31", seen, 31),
        ],
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let before = loop {
        let listed = found(&daemon).await;
        if listed.iter().any(|item| item["name"] == "Hall Bridge") {
            break listed;
        }
        assert!(tokio::time::Instant::now() < deadline, "nothing found: {listed:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let hall = |list: &[Value]| list.iter().find(|item| item["name"] == "Hall Bridge").cloned();
    let before = hall(&before).expect("the bridge is listed");
    assert_eq!(before["last_seen_ms"], seen.timestamp_millis());
    daemon.shutdown().await.expect("clean shutdown");

    // Let the short one expire while the hub is down.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let daemon = start(&dir.0).await;
    let after = found(&daemon).await;
    assert_eq!(hall(&after), Some(before), "listed after the restart: {after:?}");
    assert!(after.iter().all(|item| item["name"] != "Short Bridge"), "{after:?}");
    daemon.shutdown().await.expect("clean shutdown");
}
