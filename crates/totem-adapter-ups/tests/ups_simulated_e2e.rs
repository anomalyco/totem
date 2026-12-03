//! Simulated end-to-end tests: a real `totem-core` bus, a real adapter, a fake NUT data server.
//!
//! The fake server is a real TCP listener on loopback that speaks the same line protocol `upsd`
//! does: it answers `LIST UPS`, `LIST VAR <name>`, `GET VAR <name> <var>` and `LOGOUT`, and it
//! answers anything else with `ERR UNKNOWN-COMMAND`. Nothing here leaves loopback, and no
//! wall-clock value affects an assertion — every wait is a bounded timeout on an observed event.
//!
//! The point of these tests is the *shell*: connection lifecycle, the bounded line reader, the
//! poll interval, reconnect after a dropped connection, mounting and fact emission. The mapping
//! from text to facts is covered exhaustively in `pure_codec.rs`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use totem_adapter_sdk::totem_core::{PrincipalId, PrincipalKind, SubscriberClass};
use totem_adapter_sdk::TestHarness;
use totem_adapter_ups::schemas::{battery, power, ups_status};
use totem_adapter_ups::{UpsAdapter, UpsAdapterConfig};

const UNIT_PATH: &str = "/ups/su700";
const UNIT_NAME: &str = "su700";
const UNIT_DESCRIPTION: &str = "APC Smart-UPS 700";

/// One unit the fake server serves.
#[derive(Debug, Clone)]
struct FakeUnit {
    name: String,
    description: String,
    vars: BTreeMap<String, String>,
}

impl FakeUnit {
    fn healthy() -> Self {
        Self {
            name: UNIT_NAME.to_string(),
            description: UNIT_DESCRIPTION.to_string(),
            vars: BTreeMap::from([
                ("ups.status".to_string(), "OL CHRG".to_string()),
                ("battery.charge".to_string(), "100.0".to_string()),
                ("battery.runtime".to_string(), "1080".to_string()),
                ("ups.load".to_string(), "023.4".to_string()),
                ("ups.realpower".to_string(), "300".to_string()),
                ("input.voltage".to_string(), "230.5".to_string()),
                ("ups.model".to_string(), "Smart-UPS 700".to_string()),
            ]),
        }
    }

    fn on_battery() -> Self {
        let mut unit = Self::healthy();
        unit.vars
            .insert("ups.status".to_string(), "OB DISCHRG LB".to_string());
        unit.vars
            .insert("battery.charge".to_string(), "18".to_string());
        unit.vars
            .insert("battery.runtime".to_string(), "240".to_string());
        unit.vars
            .insert("input.voltage".to_string(), "0".to_string());
        unit
    }
}

/// How the fake server behaves.
#[derive(Debug, Clone, Default)]
struct FakeState {
    units: Vec<FakeUnit>,
    /// When set, every command is answered with `ERR <this>` instead of data.
    error: Option<String>,
    /// When true, the server accepts a connection and never answers a line.
    silent: bool,
}

struct FakeUpsd {
    addr: SocketAddr,
    state: Arc<Mutex<FakeState>>,
    generation: watch::Sender<u64>,
    counter: AtomicU64,
    task: JoinHandle<()>,
}

impl FakeUpsd {
    async fn start(state: FakeState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the fake upsd binds");
        let addr = listener.local_addr().expect("the fake upsd has an address");
        let state = Arc::new(Mutex::new(state));
        let (generation, generation_rx) = watch::channel(0u64);

        let loop_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&loop_state);
                let generation_rx = generation_rx.clone();
                tokio::spawn(async move {
                    serve(stream, state, generation_rx).await;
                });
            }
        });

        Self {
            addr,
            state,
            generation,
            counter: AtomicU64::new(1),
            task,
        }
    }

    fn with_units(units: Vec<FakeUnit>) -> FakeState {
        FakeState {
            units,
            error: None,
            silent: false,
        }
    }

    /// Replaces every unit's variables with `unit`'s.
    fn replace_units(&self, units: Vec<FakeUnit>) {
        self.state.lock().expect("state lock").units = units;
    }

    /// Makes every command answer with `ERR <code>`.
    fn set_error(&self, code: &str) {
        self.state.lock().expect("state lock").error = Some(code.to_string());
    }

    /// Makes the server stop answering without closing the connection.
    fn set_silent(&self, silent: bool) {
        self.state.lock().expect("state lock").silent = silent;
    }

    /// Closes every connection that is open right now.
    fn close_connections(&self) {
        let next = self.counter.fetch_add(1, Ordering::SeqCst);
        let _ = self.generation.send(next);
    }
}

impl Drop for FakeUpsd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    stream: TcpStream,
    state: Arc<Mutex<FakeState>>,
    mut generation: watch::Receiver<u64>,
) {
    let seen = *generation.borrow();
    let (read_half, mut write_half) = stream.into_split();
    let mut lines = BufReader::new(read_half).lines();

    loop {
        tokio::select! {
            changed = generation.changed() => {
                if changed.is_err() || *generation.borrow() != seen {
                    break;
                }
            }
            line = lines.next_line() => {
                let Ok(Some(line)) = line else { break };
                let snapshot = state.lock().expect("state lock").clone();
                if snapshot.silent {
                    continue;
                }
                let reply = handle_command(&line, &snapshot);
                if write_half.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Answers one command exactly as a NUT data server would.
fn handle_command(line: &str, state: &FakeState) -> String {
    if let Some(code) = &state.error {
        return format!("ERR {code}\n");
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["LIST", "UPS"] => {
            let mut out = String::from("BEGIN LIST UPS\n");
            for unit in &state.units {
                out.push_str(&format!("UPS {} \"{}\"\n", unit.name, unit.description));
            }
            out.push_str("END LIST UPS\n");
            out
        }
        ["LIST", "VAR", name] => match state.units.iter().find(|unit| unit.name == *name) {
            Some(unit) => {
                let mut out = format!("BEGIN LIST VAR {name}\n");
                for (key, value) in &unit.vars {
                    out.push_str(&format!("VAR {name} {key} \"{value}\"\n"));
                }
                out.push_str(&format!("END LIST VAR {name}\n"));
                out
            }
            None => "ERR UNKNOWN-UPS\n".to_string(),
        },
        ["GET", "VAR", name, var] => match state.units.iter().find(|unit| unit.name == *name) {
            Some(unit) => match unit.vars.get(*var) {
                Some(value) => format!("VAR {name} {var} \"{value}\"\n"),
                None => "ERR VAR-NOT-SUPPORTED\n".to_string(),
            },
            None => "ERR UNKNOWN-UPS\n".to_string(),
        },
        ["LOGOUT"] => "OK Goodbye\n".to_string(),
        _ => "ERR UNKNOWN-COMMAND\n".to_string(),
    }
}

fn config(server: &FakeUpsd) -> UpsAdapterConfig {
    UpsAdapterConfig::new()
        .with_static_targets([server.addr.to_string()])
        .with_poll_interval(Duration::from_secs(2))
        .with_connect_timeout(Duration::from_millis(500))
        .with_discovery_wait(Duration::from_secs(3))
}

async fn start(config: UpsAdapterConfig) -> (TestHarness, UpsAdapter) {
    let harness = TestHarness::new();
    let adapter = UpsAdapter::build(config).expect("the adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("the adapter becomes ready");
    (harness, adapter)
}

async fn boot_with(state: FakeState) -> (TestHarness, UpsAdapter, FakeUpsd) {
    let server = FakeUpsd::start(state).await;
    let (harness, adapter) = start(config(&server)).await;
    adapter
        .wait_discovered()
        .await
        .expect("the fake upsd is discovered");
    (harness, adapter, server)
}

async fn boot() -> (TestHarness, UpsAdapter, FakeUpsd) {
    boot_with(FakeUpsd::with_units(vec![FakeUnit::healthy()])).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_server_mounts_the_unit_and_publishes_all_three_schemas() {
    let (harness, _adapter, _server) = boot().await;

    let status = harness
        .next_fact_matching("/ups/**", ups_status(), Duration::from_secs(5))
        .await
        .expect("a ups.status fact");
    assert_eq!(status.path.as_str(), UNIT_PATH);
    assert_eq!(status.payload["online"], json!(true));
    assert_eq!(status.payload["on_battery"], json!(false));
    assert_eq!(status.payload["low_battery"], json!(false));
    assert_eq!(status.payload["forced_shutdown"], json!(false));
    assert_eq!(status.payload["charging"], json!(true));
    assert_eq!(status.payload["load_pct"], json!(23.4));
    assert_eq!(status.payload["runtime_secs"], json!(1_080));
    assert_eq!(status.payload["input_voltage"], json!(230.5));

    let battery_fact = harness
        .next_fact_matching(UNIT_PATH, battery(), Duration::from_secs(5))
        .await
        .expect("a battery fact");
    assert_eq!(battery_fact.payload["level"], json!(100.0));
    assert_eq!(battery_fact.payload["low"], json!(false));
    assert_eq!(battery_fact.payload["runtime_secs"], json!(1_080));

    let power_fact = harness
        .next_fact_matching(UNIT_PATH, power(), Duration::from_secs(5))
        .await
        .expect("a power fact");
    assert_eq!(power_fact.payload["watts"], json!(300.0));
    assert_eq!(power_fact.payload["voltage"], json!(230.5));
    assert_eq!(power_fact.payload["load_pct"], json!(23.4));

    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mains_failure_is_published_on_the_next_poll() {
    let (harness, _adapter, server) = boot().await;
    harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await
        .expect("the initial status");
    harness.drain_events();

    server.replace_units(vec![FakeUnit::on_battery()]);

    let status = harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(10))
        .await
        .expect("the outage status");
    assert_eq!(status.payload["online"], json!(false));
    assert_eq!(status.payload["on_battery"], json!(true));
    assert_eq!(status.payload["low_battery"], json!(true));
    assert_eq!(status.payload["discharging"], json!(true));
    assert_eq!(status.payload["runtime_secs"], json!(240));
    assert_eq!(status.payload["input_voltage"], json!(0.0));

    let battery_fact = harness
        .next_fact_matching(UNIT_PATH, battery(), Duration::from_secs(5))
        .await
        .expect("the outage battery fact");
    assert_eq!(battery_fact.payload["level"], json!(18.0));
    assert_eq!(battery_fact.payload["low"], json!(true));

    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unchanged_server_publishes_nothing_on_the_next_poll() {
    let (harness, _adapter, _server) = boot().await;
    harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await
        .expect("the initial status");
    harness
        .next_fact_matching(UNIT_PATH, battery(), Duration::from_secs(5))
        .await
        .expect("the initial battery fact");
    harness
        .next_fact_matching(UNIT_PATH, power(), Duration::from_secs(5))
        .await
        .expect("the initial power fact");
    harness.drain_events();

    // Several poll intervals pass with nothing changing.
    let repeat = harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await;
    assert!(
        repeat.is_err(),
        "an unchanged reply must not re-publish a fact: {repeat:?}"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_server_reports_and_keeps_the_last_facts() {
    let (harness, _adapter, server) = boot().await;
    harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await
        .expect("the initial status");
    harness.drain_events();

    server.set_error("DATA-STALE");

    let repeat = harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await;
    assert!(
        repeat.is_err(),
        "a stale reading must not produce a fact: {repeat:?}"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_connection_is_reopened_on_the_next_poll() {
    let (harness, _adapter, server) = boot().await;
    harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await
        .expect("the initial status");
    harness.drain_events();

    server.close_connections();
    server.replace_units(vec![FakeUnit::on_battery()]);

    let status = harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(15))
        .await
        .expect("the status after a reconnect");
    assert_eq!(status.payload["on_battery"], json!(true));
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_stops_answering_keeps_the_last_facts() {
    let (harness, _adapter, server) = boot().await;
    harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await
        .expect("the initial status");
    harness.drain_events();

    server.set_silent(true);
    server.replace_units(vec![FakeUnit::on_battery()]);

    let repeat = harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await;
    assert!(
        repeat.is_err(),
        "a server that answers nothing must not move a fact: {repeat:?}"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_unit_name_mounts_nothing() {
    let mut hostile = FakeUnit::healthy();
    hostile.name = "../../etc/passwd".to_string();
    let server = FakeUpsd::start(FakeUpsd::with_units(vec![hostile])).await;
    let (harness, adapter) = start(config(&server)).await;

    let discovered = tokio::time::timeout(Duration::from_secs(2), adapter.wait_discovered()).await;
    assert!(
        discovered.is_err(),
        "a unit name that is not a safe NUT token must mount nothing"
    );

    let fact = harness
        .next_fact_matching("/ups/**", ups_status(), Duration::from_millis(500))
        .await;
    assert!(fact.is_err(), "no fact may be published for a refused unit");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_server_does_not_fail_startup() {
    let mut state = FakeUpsd::with_units(vec![FakeUnit::healthy()]);
    state.silent = true;
    let server = FakeUpsd::start(state).await;
    let (harness, adapter) =
        start(config(&server).with_discovery_wait(Duration::from_millis(300))).await;

    let discovered =
        tokio::time::timeout(Duration::from_millis(500), adapter.wait_discovered()).await;
    assert!(discovered.is_err(), "nothing was ever discovered");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_server_does_not_fail_startup() {
    // Bind and drop, so the port is almost certainly closed.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds a port to free it");
    let addr = listener.local_addr().expect("an address");
    drop(listener);

    let harness = TestHarness::new();
    let adapter = UpsAdapter::build(
        UpsAdapterConfig::new()
            .with_static_targets([addr.to_string()])
            .with_discovery_wait(Duration::from_millis(300))
            .with_connect_timeout(Duration::from_millis(200)),
    )
    .expect("the adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("readiness must not depend on a server being reachable");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_units_on_one_server_mount_two_things() {
    let mut second = FakeUnit::healthy();
    second.name = "rack-2".to_string();
    second.description = "Rack 2 UPS".to_string();
    second
        .vars
        .insert("ups.status".to_string(), "OB".to_string());

    let (harness, _adapter, _server) =
        boot_with(FakeUpsd::with_units(vec![FakeUnit::healthy(), second])).await;

    let first = harness
        .next_fact_matching("/ups/su700", ups_status(), Duration::from_secs(5))
        .await
        .expect("the first unit");
    assert_eq!(first.payload["online"], json!(true));

    let other = harness
        .next_fact_matching("/ups/rack-2", ups_status(), Duration::from_secs(5))
        .await
        .expect("the second unit");
    assert_eq!(other.payload["online"], json!(false));
    assert_eq!(other.payload["on_battery"], json!(true));

    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_cannot_request_anything_from_a_ups_thing() {
    let (harness, _adapter, _server) = boot().await;
    harness
        .next_fact_matching(UNIT_PATH, ups_status(), Duration::from_secs(5))
        .await
        .expect("the unit is mounted and publishing");

    let stranger = harness
        .register_principal(
            "/principals/stranger",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("the principal registers");
    assert_ne!(stranger, PrincipalId::root());

    // This adapter accepts no schema at all, so every Request is denied by the grant table.
    for schema in [ups_status(), battery(), power()] {
        harness
            .assert_request_denied(&stranger, UNIT_PATH, schema, json!({}))
            .await;
    }
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_manifest_declares_local_egress_only_and_no_accepted_schema() {
    let adapter = UpsAdapter::build(UpsAdapterConfig::new()).expect("the adapter builds");
    let app = adapter.app();
    let manifest = totem_adapter_sdk::totem_core::Adapter::manifest(app.as_ref());

    assert_eq!(manifest.name, "ups");
    assert_eq!(manifest.owned_prefix.as_str(), "/ups");
    assert!(manifest.schemas_accepted.is_empty());
    let emitted: Vec<&str> = manifest
        .schemas_emitted
        .iter()
        .map(|name| name.as_str())
        .collect();
    for expected in ["ups.status@1", "battery@1", "power@1"] {
        assert!(emitted.contains(&expected), "missing {expected}");
    }
}
