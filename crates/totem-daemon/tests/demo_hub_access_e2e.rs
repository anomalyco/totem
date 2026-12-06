//! The demo hub (`simulated-home`) gives its owner, its routines engine and its approvals the
//! same access as the hub, so a routine on the demo hub that unlocks a door waits for a person
//! exactly as it does on the hub.
//!
//! The demo hub once kept its own copy of the hub's access setup and left out the rule that
//! makes the routines engine ask first: a routine there unlocked the simulated lock with no
//! approval. Both now call the same functions in `totem_core::household`; this test fails as
//! soon as either one gives something the other does not.

use std::path::PathBuf;
use std::time::Duration;

use simulated_home::{start_simulated_home, SimulatedHomeConfig};
use totem_core::household::household_access;
use totem_core::{CriticalRule, PrincipalId};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_demo_access_0123456789";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hub_config(dir: &std::path::Path) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "totem-demo-access-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
definitions = []
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_demo_hub_gives_the_same_access_as_the_hub() {
    let dir = TempDir(std::env::temp_dir().join(format!("totem-demo-access-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).expect("temporary folder");
    let engine = PrincipalId::new("/adapters/flow").expect("routines engine principal");

    let hub = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let demo = start_simulated_home(SimulatedHomeConfig {
        bind: "127.0.0.1:0".parse().expect("loopback"),
        homekit_port: 0,
        ..SimulatedHomeConfig::default()
    })
    .await
    .expect("the demo hub starts");

    let on_hub = household_access(hub.bus().grants(), &engine);
    let on_demo = household_access(demo.bus.grants(), &engine);

    tokio::time::timeout(Duration::from_secs(10), demo.shutdown())
        .await
        .expect("the demo hub stops");
    hub.shutdown().await.expect("the hub stops");

    // What the household promise needs, so two hubs that both forgot it cannot pass.
    assert_eq!(on_hub.engine_rule, Some(CriticalRule::AskFirst));
    assert_eq!(on_hub.owner_rule, Some(CriticalRule::Owner));
    assert_eq!(on_demo, on_hub, "the demo hub's access differs from the hub's");
}
