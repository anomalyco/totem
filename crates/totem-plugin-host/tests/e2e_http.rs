//! Shelly and Nuki end to end over real HTTP: the vault's egress broker answers Shelly's digest
//! challenge and puts Nuki's token in the query, on the hub; the engine and the codec only ever
//! see `secret://` names. A shutter and a lock are Critical because the hub says so, so a
//! request waits for a person's approval before it reaches the plugin.

mod hub;
mod support;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::json;
use support::*;
use tokio::net::TcpListener;
use totem_adapter_vault::egress::{digest_response, parse_digest_challenge};
use totem_adapter_vault::{EgressBroker, SecretEntry, SecretKind, SecretValue, VaultStore};
use totem_core::PrincipalId;
use totem_plugin_host::engine::{PluginAdapter, Target};
use totem_plugin_host::kv::MemoryKv;
use totem_plugin_host::manifest::Derived;
use totem_plugin_host::transport::HostTransport;

const WAIT: Duration = Duration::from_secs(5);
const PASSWORD: &str = "shelly-password";
const TOKEN: &str = "nuki-bridge-token";
const CHALLENGE: &str =
    "Digest qop=\"auth\", realm=\"shellyplus2pm-a8032ab1\", nonce=\"6521a9f0\", algorithm=SHA-256";

async fn listen(router: Router) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    port
}

fn vault_broker(plugin: &str, secret: &str, value: &str) -> Arc<EgressBroker> {
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            PrincipalId::new(format!("/adapters/{plugin}")).unwrap(),
            secret,
            vec!["127.0.0.1".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(value),
            None,
        ))
        .unwrap();
    Arc::new(EgressBroker::new(store))
}

fn http_transport(derived: &Derived, broker: Arc<EgressBroker>) -> Arc<HostTransport> {
    Arc::new(HostTransport::http(
        broker,
        derived.adapter_manifest("0.1.0"),
        derived.egress_options(),
    ))
}

#[derive(Clone)]
struct Shelly {
    fake: Arc<Mutex<FakeShelly>>,
    statuses: Arc<AtomicUsize>,
    unauthorised: Arc<AtomicUsize>,
}

fn digest_ok(headers: &HeaderMap) -> bool {
    let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let params: HashMap<String, String> = auth
        .trim_start_matches("Digest ")
        .split(", ")
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.trim_matches('"').to_string()))
        .collect();
    let challenge = parse_digest_challenge(CHALLENGE).unwrap();
    let expected = digest_response(
        &challenge,
        "GET",
        &params["uri"],
        &params["username"],
        PASSWORD,
        &params["nc"],
        &params["cnonce"],
    );
    params["username"] == "admin" && expected.as_deref() == Some(params["response"].as_str())
}

async fn shelly_rpc(
    State(server): State<Shelly>,
    Path(method): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !digest_ok(&headers) {
        server.unauthorised.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", CHALLENGE)],
            "",
        )
            .into_response();
    }
    if method == "Shelly.GetStatus" {
        server.statuses.fetch_add(1, Ordering::SeqCst);
    }
    Json(server.fake.lock().rpc(&method, &query)).into_response()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shelly_answers_digest_on_the_hub_reads_once_per_tick_and_its_shutter_waits_for_a_person() {
    let server = Shelly {
        fake: Arc::new(Mutex::new(FakeShelly::new("a8032ab1"))),
        statuses: Arc::default(),
        unauthorised: Arc::default(),
    };
    let port = listen(
        Router::new()
            .route("/rpc/{method}", get(shelly_rpc))
            .with_state(server.clone()),
    )
    .await;
    let derived = derive_local(
        "shelly",
        &[("[http]\nauth", &format!("[http]\nport = {port}\nauth"))],
    );
    let transport = http_transport(&derived, vault_broker("shelly", "password", PASSWORD));
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(ShellyCodec),
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Hall", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery: one GetStatus, answered with digest
    let before = server.statuses.load(Ordering::SeqCst);
    assert_eq!(before, 1);
    assert!(
        server.unauthorised.load(Ordering::SeqCst) >= 1,
        "the first try carries no password"
    );
    ticks.tick().await; // one poll for three Things
    assert_eq!(
        server.statuses.load(Ordering::SeqCst) - before,
        1,
        "one Shelly.GetStatus per tick"
    );
    let power = harness
        .next_fact_matching("/shelly/a8032ab1-switch0", hub::schema("power@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(power.payload, json!({"watts": 0.0}));

    let on = harness
        .request(
            "/shelly/a8032ab1-switch1",
            hub::schema("switch@1"),
            json!({"on": true}),
        )
        .await
        .unwrap();
    assert_eq!(on.payload, json!({"on": true}));
    assert_eq!(server.fake.lock().outputs, [false, true]);

    // cover@1 is Critical in the hub's table, not by anything the plugin said: a family
    // member's change waits for the owner.
    let sam = hub::family_member(&harness, "/shelly");
    let pending = harness
        .assert_ask_required(
            &sam,
            "/shelly/a8032ab1-cover0",
            hub::schema("cover@1"),
            json!({"position": 1.0}),
        )
        .await;
    assert_eq!(
        server.fake.lock().cover_state,
        "closed",
        "nothing moves before the approval"
    );
    let opening = pending.approve().await.unwrap();
    assert_eq!(
        opening.payload,
        json!({"state": "opening", "position": 0.0}),
        "moving toward the target counts"
    );
}

#[derive(Clone)]
struct Bridge {
    fake: Arc<Mutex<FakeNuki>>,
    lists: Arc<AtomicUsize>,
    tokens: Arc<Mutex<Vec<String>>>,
}

fn token_ok(bridge: &Bridge, query: &HashMap<String, String>) -> bool {
    bridge
        .tokens
        .lock()
        .push(query.get("token").cloned().unwrap_or_default());
    query.get("token").map(String::as_str) == Some(TOKEN)
}

async fn nuki_list(
    State(bridge): State<Bridge>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !token_ok(&bridge, &query) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    bridge.lists.fetch_add(1, Ordering::SeqCst);
    Json(bridge.fake.lock().list()).into_response()
}

async fn nuki_action(
    State(bridge): State<Bridge>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !token_ok(&bridge, &query) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let id = query["nukiId"].parse().unwrap();
    let action = query["action"].parse().unwrap();
    Json(bridge.fake.lock().lock_action(id, action)).into_response()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nuki_gets_its_token_from_the_vault_lists_once_for_two_locks_and_a_lock_waits_for_a_person()
{
    let bridge = Bridge {
        fake: Arc::new(Mutex::new(FakeNuki {
            locks: vec![(11, "Front".into(), 3, 80), (12, "Back".into(), 1, 55)],
            jammed: false,
        })),
        lists: Arc::default(),
        tokens: Arc::default(),
    };
    let router = Router::new()
        .route("/list", get(nuki_list))
        .route("/lockAction", get(nuki_action))
        .with_state(bridge.clone());
    let port = listen(router).await;
    let derived = derive_local("nuki", &[("port = 8080", &format!("port = {port}"))]);
    let transport = http_transport(&derived, vault_broker("nuki", "token", TOKEN));
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(NukiCodec),
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Bridge", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await;
    let name = harness
        .next_fact_matching("/nuki/nuki-11", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.payload, json!({"name": "Front"}));
    let lists = bridge.lists.load(Ordering::SeqCst);
    ticks.tick().await;
    assert_eq!(
        bridge.lists.load(Ordering::SeqCst) - lists,
        1,
        "/list once for two locks"
    );
    let battery = harness
        .next_fact_matching("/nuki/nuki-12", hub::schema("battery@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(battery.payload, json!({"level": 55.0}));

    let sam = hub::family_member(&harness, "/nuki");
    let pending = harness
        .assert_ask_required(
            &sam,
            "/nuki/nuki-11",
            hub::schema("lock@1"),
            json!({"locked": true}),
        )
        .await;
    let locked = pending.approve().await.unwrap();
    assert_eq!(locked.payload, json!({"locked": true, "state": "locked"}));
    assert_eq!(bridge.fake.lock().locks[0].2, 1);
    assert!(
        bridge.tokens.lock().iter().all(|t| t == TOKEN),
        "every call carried the vault's token"
    );
}
