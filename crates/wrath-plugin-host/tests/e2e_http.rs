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
use wrath_adapter_vault::egress::{digest_response, parse_digest_challenge};
use wrath_adapter_vault::{EgressBroker, SecretEntry, SecretKind, SecretValue, VaultStore};
use wrath_core::PrincipalId;
use wrath_plugin_host::engine::{PluginAdapter, Target};
use wrath_plugin_host::kv::MemoryKv;
use wrath_plugin_host::manifest::Derived;
use wrath_plugin_host::transport::HostTransport;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_http_write_that_stalls_returns_device_timeout_not_unreachable() {
    use std::sync::atomic::AtomicBool;

    #[derive(Clone)]
    struct SlowBridge {
        fake: Arc<Mutex<FakeNuki>>,
        stall_write: Arc<AtomicBool>,
        writes_received: Arc<AtomicUsize>,
    }

    async fn list_handler(
        State(bridge): State<SlowBridge>,
        Query(query): Query<HashMap<String, String>>,
    ) -> Response {
        if query.get("token").map(String::as_str) != Some(TOKEN) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        Json(bridge.fake.lock().list()).into_response()
    }

    async fn action_handler(
        State(bridge): State<SlowBridge>,
        Query(query): Query<HashMap<String, String>>,
    ) -> Response {
        if query.get("token").map(String::as_str) != Some(TOKEN) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        bridge.writes_received.fetch_add(1, Ordering::SeqCst);
        let id = query["nukiId"].parse().unwrap();
        let action = query["action"].parse().unwrap();
        // Device applies the command BEFORE stalling its HTTP response (Hunt 11 S1-1a).
        let reply = bridge.fake.lock().lock_action(id, action);
        if bridge.stall_write.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        Json(reply).into_response()
    }

    let bridge = SlowBridge {
        fake: Arc::new(Mutex::new(FakeNuki {
            locks: vec![(11, "Front Door".into(), 1, 80)],
            jammed: false,
        })),
        stall_write: Arc::new(AtomicBool::new(true)),
        writes_received: Arc::default(),
    };
    let router = Router::new()
        .route("/list", get(list_handler))
        .route("/lockAction", get(action_handler))
        .with_state(bridge.clone());
    let port = listen(router).await;

    let mut derived = derive_local("nuki", &[("port = 8080", &format!("port = {port}"))]);
    derived.request_timeout = Duration::from_millis(250);
    let transport = http_transport(&derived, vault_broker("nuki", "token", TOKEN));
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(NukiCodec),
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Front Bridge", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await;
    harness
        .next_fact_matching("/nuki/nuki-11", hub::schema("name@1"), WAIT)
        .await
        .unwrap();

    harness
        .bus()
        .grants()
        .set_critical_rule(PrincipalId::root(), wrath_core::CriticalRule::Owner);

    // Unlock stalls after accepting and applying the command: must answer `device_timeout`,
    // never `device_unreachable`.
    let refused = harness
        .request_as(
            &PrincipalId::root(),
            "/nuki/nuki-11",
            hub::schema("lock@1"),
            json!({"locked": false}),
            5_000,
        )
        .await
        .unwrap();
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert_eq!(refused.payload["ok"], json!(false));
    assert_eq!(
        refused.payload["code"],
        json!("device_timeout"),
        "slow write after request is accepted must report device_timeout, not device_unreachable: {:?}",
        refused.payload
    );
    assert!(
        bridge.writes_received.load(Ordering::SeqCst) >= 1,
        "server accepted the write before stalling"
    );
    assert_eq!(
        bridge.fake.lock().locks[0].2,
        3,
        "device unlocked even though its HTTP response timed out"
    );

    // Contrast: when the server refuses the TCP connection before any write is accepted,
    // the error stays `device_unreachable`.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let mut down_derived = derive_local("nuki", &[("port = 8080", &format!("port = {closed_port}"))]);
    down_derived.request_timeout = Duration::from_millis(250);
    let down_transport = http_transport(&down_derived, vault_broker("nuki", "token", TOKEN));
    // Pre-populate kv with the known lock so the adapter mounts it without discovery.
    let kv = Arc::new(MemoryKv::new());
    let known = serde_json::to_vec(&vec![wrath_plugin_host::codec::Device {
        id: "nuki-11".into(),
        slug: "nuki-11".into(),
        profile: "lock".into(),
        host: Some("127.0.0.1".into()),
        name: "Front Door".into(),
        data: json!({"nukiId": 11, "deviceType": 0}),
    }])
    .unwrap();
    wrath_plugin_host::kv::KvBackend::save(
        kv.as_ref(),
        wrath_plugin_host::engine::DEVICES_KEY,
        Some(&known),
    );

    let (down_adapter, _down_ticks) = PluginAdapter::new(
        down_derived,
        "0.1.0",
        Arc::new(NukiCodec),
        down_transport,
        kv,
        vec![Target::new("Front Bridge", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let down_harness = hub::hub();
    down_harness.mount_adapter(Arc::new(down_adapter)).await.unwrap();
    down_harness
        .next_fact_matching("/nuki/nuki-11", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    down_harness
        .bus()
        .grants()
        .set_critical_rule(PrincipalId::root(), wrath_core::CriticalRule::Owner);

    let unreachable = down_harness
        .request_as(
            &PrincipalId::root(),
            "/nuki/nuki-11",
            hub::schema("lock@1"),
            json!({"locked": true}),
            5_000,
        )
        .await
        .unwrap();
    assert_eq!(unreachable.schema.as_str(), "adapter.error@1");
    assert_eq!(unreachable.payload["ok"], json!(false));
    assert_eq!(
        unreachable.payload["code"],
        json!("device_unreachable"),
        "connection refused before sending must report device_unreachable: {:?}",
        unreachable.payload
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn script_polling_lock_uses_digest_and_confirms_after_two_requests() {
    use wrath_plugin_host::{Clock, ScriptAdapter, ScriptPackage};
    let (calls, mut received) = tokio::sync::mpsc::channel(8);
    let port = listen(
        Router::new()
            .route(
                "/state",
                get({
                    let calls = calls.clone();
                    move |headers: HeaderMap| async move {
                        if !digest_ok(&headers) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                [("www-authenticate", CHALLENGE)],
                                "",
                            )
                                .into_response();
                        }
                        let locked = calls.capacity() < 8;
                        calls.send("read").await.unwrap();
                        Json(json!({"locked":locked,"echo": PASSWORD})).into_response()
                    }
                }),
            )
            .route(
                "/wake_up",
                axum::routing::post({
                    let calls = calls.clone();
                    move |headers: HeaderMap| async move {
                        assert_eq!(headers["x-mode"], "wake");
                        calls.send("wake").await.unwrap();
                    }
                }),
            )
            .route(
                "/command/door_lock",
                axum::routing::post(move |Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(body, json!({"locked":true}));
                    calls.send("lock").await.unwrap();
                }),
            ),
    )
    .await;
    let source = r#"
        const spec = {
            id:"entry", name:"Entry", category:"security", summary:"Test lock",
            capabilities:{lanHttp:{port:PORT,auth:{scheme:"digest",user:"admin",secret:"password"}}},
            profiles:{entry:["lock"]}, discovery:{targetsField:"devices"},
            fields:[{key:"password",kind:"secret",label:"Password"}]
        };
        const run = wrath.definePollingIntegration({
            pollEveryMs: 60000,
            discover: async (ctx, target) => {
                if (ctx.settings.password || ctx.tcp || ctx.udp) throw Error("unexpected capability");
                return [{id:"front", name:"Front", profile:"entry", host:target.host}];
            },
            poll: dev => ({host:dev.host,path:"/state"}),
            decode: (dev, res) => {
                if (res.json().echo !== "[REDACTED]") throw Error("leaked credential");
                return {lock:{locked:res.json().locked}};
            },
            actuate: async (ctx, dev, cmd) => {
                const start = ctx.clock.now();
                await ctx.http.fetch({host:dev.host,path:"/wake_up",method:"POST",headers:{"x-mode":"wake"}});
                await ctx.clock.sleep(100);
                if (ctx.clock.now() !== start + 100) throw Error("wrong time");
                await ctx.http.fetch({host:dev.host,path:"/command/door_lock",method:"POST",body:cmd.payload});
            }
        });
    "#.replace("PORT",&port.to_string());
    let script = ScriptPackage::compile(&source, Some(&["127.0.0.1/32"])).unwrap();
    let clock = hub::clock();
    let before = clock.now_ms();
    let adapter = ScriptAdapter::new(
        script,
        vault_broker("entry", "password", PASSWORD),
        Arc::new(MemoryKv::new()),
        json!({"devices":[{"name":"Front","host":"127.0.0.1"}],"password":PASSWORD}),
    )
    .with_clock(clock.clone());
    let harness = hub::hub();
    let handle = harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    let state = harness
        .next_fact_matching("/entry/front", hub::schema("lock@1"), WAIT)
        .await;
    assert_eq!(
        state.ok().map(|e| e.payload),
        Some(json!({"locked":false})),
        "{:?}",
        harness.supervisor().status(&handle.principal)
    );
    let member = hub::family_member(&harness, "/entry");
    let pending = harness
        .assert_ask_required(
            &member,
            "/entry/front",
            hub::schema("lock@1"),
            json!({"locked":true}),
        )
        .await;
    assert_eq!(received.len(), 1);
    let answer = tokio::time::timeout(WAIT, pending.approve())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer.payload, json!({"locked":true}));
    assert_eq!(clock.now_ms(), before + 100);
    for expected in ["read", "wake", "lock", "read"] {
        assert_eq!(received.try_recv().unwrap(), expected);
    }
    harness.shutdown();
}
#[tokio::test]
async fn empty_authoritative_discovery_removes_only_the_reporting_hosts_devices() {
    hub::run_script("lanHttp:{}", r#"
        let time = 0, calls = 0;
        const removed = [];
        const runPolls = wrath.definePollingIntegration({
            authoritative: true,
            discover: async (_, t) => time && t.host === "one" ? [] : [{id:t.host, profile:"lamp"}],
            poll: async () => true,
            decode: () => ({switch:{on:true}}),
        });
        const bus = {
            ...ctx.bus,
            unmount: async id => { await ctx.bus.unmount(id); removed.push(id); },
            nextCommand: async () => {
                if (++calls === 1) { time = 300000; return null; }
                throw Error("finished");
            },
        };
        try {
            await runPolls({...ctx, bus, targets:[{host:"one"},{host:"two"}], clock:{now:()=>time}});
        } catch (failure) { check(failure.message === "finished"); }
        check(removed.length === 1 && removed[0] === "one");
    "#, Arc::default()).await;
}

#[tokio::test]
async fn script_crypto_kv_and_fact_validation() {
    let store = Arc::new(MemoryKv::new());
    hub::run_script("lanHttp:{}",r#"
        await denied(() => new Uint8Array(9 * 1024 * 1024));
        const crypto=ctx.crypto;
        check(crypto.sha256("abc")==="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        check(crypto.md5("abc")==="900150983cd24fb0d6963f7d28e17f72");
        check(crypto.crc32("123456789")===3421780262);
        check(crypto.hexEncode(crypto.base64Decode("AP8="))==="00ff");
        check(crypto.base64Encode(crypto.hexDecode("00ff"))==="AP8=");
        check(globalThis.wrath.rgbToHs(0,255,0).hue===120);
        check(wrath.hsToRgb(240,1).b===255);
        check(wrath.kelvinToMireds(4000)===250);
        check(wrath.backoff(2,500,1200)===1200);
        await ctx.kv.set("state",{number:1});
        await denied(() => ctx.kv.set("large","x".repeat(65536)));
        await denied(() => ctx.kv.set("tls:origin","fake"));
        await denied(() => ctx.bus.mount({id:"../other",profile:"lamp"}));
        await ctx.bus.mount({id:"one",profile:"lamp"});
        await denied(() => ctx.bus.emit("one","lock",{locked:true}));
        await denied(() => ctx.bus.emit("one","switch",{on:"invalid"}));
        await ctx.bus.emit("one","switch",{on:true});
        await ctx.bus.unmount("one");
        await denied(() => ctx.bus.emit("one","switch",{on:false}));
    "#,store.clone()).await;
    hub::run_script(
        "lanHttp:{}",
        r#"
        check((await ctx.kv.get("state")).number===1);
        await ctx.kv.delete("state");
        check(await ctx.kv.get("state")===null);
    "#,
        store,
    )
    .await;
}

#[tokio::test]
async fn script_fetch_methods_bodies_headers_and_origin_are_checked() {
    use axum::http::Method;
    let port = listen(Router::new().route(
        "/echo",
        axum::routing::any(
            |method: Method, headers: HeaderMap, body: axum::body::Bytes| async move {
                assert_eq!(headers["x-test"], "value");
                ([("x-method", method.to_string())], body)
            },
        ),
    ))
    .await;
    hub::run_script(
        &format!("lanHttp:{{port:{port}}}"),
        r#"
        const req={host:"127.0.0.1",path:"/echo",headers:{"x-test":"value"}};
        for (const method of ["GET","PUT","DELETE","PATCH","POST"]) {
            const res=await ctx.http.fetch({...req,method,body:"test"});
            check(res.status===200 && res.text==="test" && res.headers["x-method"]===method);
        }
        const binary=await ctx.http.fetch({...req,method:"POST",body:ctx.crypto.hexDecode("00ff")});
        check(ctx.crypto.hexEncode(binary.bytes)==="00ff");
        for (const patch of [
            {path:"//other.test/echo"}, {path:"/echo?k=secret%3A%2F%2Ftoken"},
            {method:"CONNECT"}, {port:81}, {host:"127.0.0.2"},
            {headers:{"Host":"elsewhere"}}, {headers:{"x-test":"secret://unbound"}}
        ]) await denied(() => ctx.http.fetch({...req,...patch}));
    "#,
        Arc::default(),
    )
    .await;
}

#[tokio::test]
async fn script_tofu_remembers_the_key_and_refuses_a_replacement() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for key in 0..2 {
            let cert = rcgen::generate_simple_self_signed(vec!["device.local".into()]).unwrap();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            if key == 0 {
                let (probe, _) = listener.accept().await.unwrap();
                acceptor.accept(probe).await.unwrap();
            }
            let (peer, _) = listener.accept().await.unwrap();
            let result = acceptor.accept(peer).await;
            if key == 1 {
                assert!(result.is_err(), "unexpected replacement key");
                return;
            }
            let mut stream = result.unwrap();
            let mut buf = [0; 1024];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let cap = format!("lanHttp:{{port:{port},tls:{{tofu:true}}}}");
    let store = Arc::new(MemoryKv::new());
    hub::run_script(
        &cap,
        r#"check((await ctx.http.fetch({host:"127.0.0.1",path:"/"})).text==="ok");"#,
        store.clone(),
    )
    .await;
    hub::run_script(
        &cap,
        r#"await denied(() => ctx.http.fetch({host:"127.0.0.1",path:"/"}));"#,
        store,
    )
    .await;
    tokio::time::timeout(WAIT, server).await.unwrap().unwrap();
}
