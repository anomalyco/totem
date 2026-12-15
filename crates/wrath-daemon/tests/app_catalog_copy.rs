//! The app keeps a copy of the hub's integration catalog for its demo home, tests and snapshot
//! scenes (`apps/wrath-ui/src/manage/hub_catalog.json`). This test asks a fresh hub for its
//! catalog and fails when the copy differs, so the copy can't keep fields the hub dropped.
//!
//! The hub is the one source: run this test with `WRATH_WRITE_APP_CATALOG=1` to write the copy
//! from it. The copy is a hub that sees no serial ports, so a serial-port choice lists none
//! whatever is plugged into the computer running the test.

use std::path::{Path as FsPath, PathBuf};

use serde::Serialize;
use serde_json::Value;
use wrath_daemon::catalog;
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::DaemonRuntime;
use wrath_protocol::integration_admin::{CatalogResponse, FormField};
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_catalog_0123456789abcdef";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-catalog-copy-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-catalog-copy"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture configuration")
}

fn app_copy() -> PathBuf {
    FsPath::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/wrath-ui/src/manage/hub_catalog.json")
}

/// A serial-port choice as a hub with no serial ports offers it: nothing to choose.
fn without_serial_ports(fields: &mut [FormField], specs: &[catalog::FieldSpec]) {
    for field in fields {
        let Some(spec) = specs.iter().find(|spec| field.key == spec.key) else {
            continue;
        };
        if spec.serial_ports {
            field.options = Some(Vec::new());
            field.default = None;
        }
        if let Some(items) = field.fields.as_mut() {
            without_serial_ports(items, spec.items);
        }
    }
}

/// The catalog the way the app's copy keeps it: in the hub's order, pretty JSON with one space
/// per level.
fn written(catalog: &CatalogResponse) -> String {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, serde_json::ser::PrettyFormatter::with_indent(b" "));
    catalog.serialize(&mut serializer).expect("JSON");
    String::from_utf8(out).expect("UTF-8") + "\n"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_apps_copy_of_the_catalog_is_the_hubs_catalog() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let response = reqwest::Client::new()
        .get(format!("http://{}/v1/integrations/catalog", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("the hub answers");
    assert!(response.status().is_success(), "{}", response.status());
    let mut listed: CatalogResponse = response.json().await.expect("a catalog");
    daemon.shutdown().await.expect("the hub stops");

    let mut names = std::collections::BTreeSet::new();
    for entry in &mut listed.integrations {
        assert!(names.insert(entry.name.clone()), "duplicate picker label: {}", entry.name);
        // Plugin fields come from their manifests and have no serial port choices.
        if let Some(spec) = catalog::spec(&entry.id) {
            without_serial_ports(&mut entry.fields, spec.fields);
        }
    }
    let hub = serde_json::to_value(&listed).expect("JSON");

    let path = app_copy();
    if std::env::var_os("WRATH_WRITE_APP_CATALOG").is_some() {
        std::fs::write(&path, written(&listed)).expect("write the app's copy");
        return;
    }
    let copy: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("the app's copy")).expect("JSON");
    let differ: Vec<String> = hub["integrations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| copy["integrations"].as_array().into_iter().flatten().all(|kept| kept != *entry))
        .map(|entry| entry["id"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(
        copy == hub,
        "the app's copy of the catalog differs from the hub's (entries {differ:?}). Write it again with \
         WRATH_WRITE_APP_CATALOG=1 cargo test -p wrath-daemon --test app_catalog_copy"
    );
}
