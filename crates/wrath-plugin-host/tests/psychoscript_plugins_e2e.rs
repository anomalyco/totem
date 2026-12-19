//! Exercise first-party scripts and legacy manifest plugins against mock APIs,
//! loopback devices and the real hub bus and policy checks.

mod hub;
mod support;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::{json, Value};
use support::{kasa_decrypt, kasa_encrypt, FakeNuki, FakeShelly, FakeWiz};
use tokio::net::{TcpListener, UdpSocket};
use wrath_adapter_vault::egress::{digest_response, parse_digest_challenge, EgressOptions};
use wrath_adapter_vault::{EgressBroker, SecretEntry, SecretKind, SecretValue, VaultStore};
use wrath_core::{EgressRule, PrincipalId, SandboxCapability};
use wrath_plugin_host::codec::{CodecContext, CodecRequest, CodecRunner, Command, Device};
use wrath_plugin_host::engine::{PluginAdapter, Target};
use wrath_plugin_host::kv::MemoryKv;
use wrath_plugin_host::manifest::Derived;
use wrath_plugin_host::package::{load_plugin, LoadedPlugin};
use wrath_plugin_host::replies::{lint, replay, Replies};
use wrath_plugin_host::transport::{HostTransport, Reply, Transport, TransportError, Wire};
use wrath_plugin_host::udp::{UdpLanBroker, UdpLanPolicy};

const WAIT: Duration = Duration::from_secs(5);
const LOOPBACK: &[&str] = &["127.0.0.0/8", "192.168.0.0/16"];

fn integrations() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../integrations")
}

#[test]
fn first_party_specs_have_valid_authority_and_profiles() {
    use wrath_plugin_host::{load_integration, traits::validate_profile, LoadedIntegration};
    let mut errors = Vec::new();
    let mut count = 0;
    for entry in std::fs::read_dir(integrations()).unwrap() {
        let dir = entry.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        let id = dir.file_name().unwrap().to_str().unwrap();
        let package = match load_integration(&dir, None) {
            Ok(LoadedIntegration::Script(script)) => script,
            Ok(_) => panic!("{id}: expected index.js"),
            Err(e) => {
                errors.push(format!("{id}: {e}"));
                continue;
            }
        };
        let derived = package.derived();
        assert_eq!(id, derived.id);
        // A port must keep the installed device contract and vault bindings.
        if !matches!(
            id,
            "govee"
                | "wled"
                | "lifx"
                | "meross"
                | "sonoff"
                | "ups"
                | "hvac"
                | "irrigation"
                | "solar"
                | "tuya"
                | "vacuum"
                | "media"
                | "tv"
                | "calendar"
                | "notify"
                | "ev"
                | "bambu"
                | "frigate"
                | "sonos"
                | "unifi"
                | "sunrun"
        ) {
            let legacy = load_plugin(&example(id), None).unwrap().derived;
            assert_eq!(derived.secret_fields, legacy.secret_fields, "{id}");
            if !matches!(id, "kasa" | "shelly") {
                assert_eq!(
                    derived.accepted_schemas(),
                    legacy.accepted_schemas(),
                    "{id}"
                );
                assert_eq!(derived.emitted_schemas(), legacy.emitted_schemas(), "{id}");
            }
            for name in legacy.accepted_schemas() {
                assert!(derived.accepted_schemas().contains(&name), "{id}: {name}");
            }
            for name in legacy.emitted_schemas() {
                assert!(derived.emitted_schemas().contains(&name), "{id}: {name}");
            }
            assert_eq!(derived.transport, legacy.transport, "{id}");
            assert_eq!(derived.http.cleartext, id == "nuki", "{id}");
            assert_eq!(derived.http.headers, legacy.http.headers, "{id}");
            assert_eq!(derived.http.query, legacy.http.query, "{id}");
            assert_eq!(derived.http.oauth, legacy.http.oauth, "{id}");
        }
        wrath_core::validate_sandbox_capabilities(&derived.capabilities).unwrap();
        derived.adapter_manifest("1").validate().unwrap();
        for profile in derived.profiles.values() {
            validate_profile(profile).unwrap();
        }
        count += 1;
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert_eq!(count, 35);
}

fn script_source(id: &str) -> String {
    std::fs::read_to_string(integrations().join(id).join("index.js")).unwrap()
}

async fn mount_script(
    source: &str,
    broker: Arc<EgressBroker>,
    settings: Value,
) -> wrath_adapter_sdk::testing::TestHarness {
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let script = ScriptPackage::compile(source, Some(&["127.0.0.1/32"])).unwrap();
    let adapter = ScriptAdapter::new(script, broker, Arc::new(MemoryKv::new()), settings)
        .with_udp_network(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST)
        .with_clock(hub::clock());
    let harness = hub::hub();
    for schema in [
        wrath_adapter_sdk::schemas::outlet_schema(),
        wrath_adapter_sdk::schemas::contact_schema(),
        wrath_adapter_sdk::schemas::valve_schema(),
        wrath_adapter_sdk::schemas::blind_schema(),
    ] {
        harness.register_schema(schema).unwrap();
    }
    for schema in wrath_plugin_host::traits::service_schemas()
        .into_iter()
        .chain([wrath_adapter_sdk::schemas::media_player_schema()])
    {
        harness.register_schema(schema).unwrap();
    }
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    harness
}

// Queue the remote API at the guest's fetch boundary. Leave the package, kit,
// command stream, schema checks, clock, KV and supervisor running as shipped.
// A different method, path or ordering cannot produce the expected fact.
async fn mock_api(
    id: &str,
    calls: &[impl serde::Serialize],
    settings: Value,
) -> wrath_adapter_sdk::testing::TestHarness {
    let steps = serde_json::to_string(calls).unwrap();
    let source = format!(
        r#"{}
        const steps = {steps};
        ctx.http.fetch = async (req) => {{
            const [expected, body, status = 200] = steps.shift();
            const actual = (req.method ?? "GET") + " " + req.path;
            if (expected !== actual) throw Error("unexpected API request");
            return {{ ok: status >= 200 && status < 300, status, json: () => body }};
        }};
        "#,
        script_source(id)
    );
    mount_script(&source, vault_broker(id, &[]), settings).await
}

async fn first_fact(
    harness: &wrath_adapter_sdk::testing::TestHarness,
    path: &str,
    schema: &str,
) -> Value {
    let result = harness
        .next_fact_matching(path, hub::schema(schema), WAIT)
        .await;
    result
        .unwrap_or_else(|e| {
            let id = path.split('/').nth(1).unwrap();
            let principal = PrincipalId::new(format!("/adapters/{id}")).unwrap();
            panic!(
                "{path} {schema}: {e}; {:?}",
                harness.supervisor().status(&principal)
            )
        })
        .payload
}

#[tokio::test]
async fn lan_vacuum_discovers_capabilities_and_sends_a_single_start() {
    let source = script_source("vacuum")
        + r#"
        let state = "docked", speed = "HIGH";
        ctx.http.fetch = async req => {
            const root = "/api/v2/robot/";
            const cap = root + "capabilities/";
            if (req.path === cap + "BasicControlCapability/start" && req.method === "POST" && state === "docked") {
                state = "cleaning";
                return {ok:true};
            }
            if (req.path === cap + "FanSpeedControlCapability/preset" && req.method === "PUT" && req.body.name === "low") {
                speed = "low";
                return {ok:true};
            }
            if (req.path === cap + "MapSegmentationCapability") return {ok:true, json:()=>({properties:{segments:[{id:2},"1","2","../"]}})};
            if (req.path === cap + "FanSpeedControlCapability") return {ok:true, json:()=>({properties:{availablePresets:["HIGH","low"]}})};
            if (req.path !== root + "state") throw Error("unexpected request");
            return {ok:true,json:()=>({attributes:[
                {__class:"StatusStateAttribute",value:state},
                {__class:"BatteryStateAttribute",level:18,flag:"charging"},
                {__class:"FanSpeedStateAttribute",value:speed},
            ]})};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("vacuum", &[]),
        json!({"devices":[{"name":"Bot","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/vacuum/bot-robot";
    let status = first_fact(&hub, path, "select@1").await;
    assert_eq!(status["segments"], json!(["1", "2"]));
    assert_eq!(status["fan_speed"], "high");
    assert_eq!(first_fact(&hub, path, "battery@1").await["low"], true);
    let reply = hub
        .request(path, hub::schema("select@1"), json!({"option":"start"}))
        .await
        .unwrap();
    assert_eq!(reply.payload["state"], "cleaning");
    let reply = hub
        .request(
            path,
            hub::schema("select@1"),
            json!({"option":"set_fan_speed","fan_speed":"low"}),
        )
        .await
        .unwrap();
    assert_eq!(reply.payload["fan_speed"], "low");
    hub.shutdown();
}

#[tokio::test]
async fn lan_irrigation_caps_the_run_and_confirms_the_zone() {
    let source = script_source("irrigation")
        + r#"
        let active = 0, delay = 0;
        ctx.http.fetch = async req => {
            if (req.path === "/cv?rd=720") { delay = 1; return {ok:true,json:()=>({result:1})}; }
            if (req.path === "/cm?sid=0&en=1&t=120" && !active) {
                active = 1;
                return {ok:true,json:()=>({result:1})};
            }
            const doc = {"/js":{sn:[active,0]}, "/jc":{rd:delay,devt:1000,ps:[[active*99,100,980],[0,0,0]]},
                "/jn":{snames:["Grass","Tree"],stn_dis:[2]}, "/jo":{mas:0,wl:60}}[req.path];
            return {ok:!!doc,json:()=>doc};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("irrigation", &[]),
        json!({"devices":[{"name":"Yard","host":"127.0.0.1","max_run_secs":120}]}),
    )
    .await;
    let path = "/irrigation/yard-zone0";
    assert_eq!(
        first_fact(&hub, path, "valve@1").await["zone_name"],
        "Grass"
    );
    assert_eq!(
        first_fact(&hub, "/irrigation/yard-zone1", "valve@1").await["disabled"],
        true
    );
    let member = hub::family_member(&hub, "/irrigation");
    let reply = hub
        .assert_ask_required(
            &member,
            path,
            hub::schema("valve@1"),
            json!({"active":true,"set_duration_secs":600}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(reply.payload["active"], true);
    assert_eq!(reply.payload["set_duration_secs"], 120);
    let rain = hub
        .assert_ask_required(
            &member,
            "/irrigation/yard-rain-delay",
            hub::schema("valve@1"),
            json!({"active":true,"hours":999}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(rain.payload["active"], true);
    let disabled = hub
        .assert_ask_required(
            &member,
            "/irrigation/yard-zone1",
            hub::schema("valve@1"),
            json!({"active":true}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(disabled.payload["code"], "not_confirmed");
    hub.shutdown();
}

#[tokio::test]
async fn lan_hvac_converts_venstar_setpoints_and_preserves_schedule() {
    let source = script_source("hvac").replace("const useTcp = true;", "const useTcp = false;")
        + r#"
        let heat = 68;
        ctx.http.fetch = async req => {
            if (req.path === "/control" && req.method === "POST" && req.body.schedule === 1
                && req.body.heat_setpoint === 71.5 && req.body.cool_setpoint === 77) {
                heat = req.body.heat_setpoint;
                return {ok:true,json:()=>({success:true})};
            }
            if (req.path !== "/query/info") throw Error("unexpected request");
            return {ok:true,json:()=>({mode:1,heat_setpoint:heat,cool_setpoint:77,temp:68,humidity:55,schedule:1})};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("hvac", &[]),
        json!({"devices":[{"name":"Hall","host":"127.0.0.1","kind":"venstar"}]}),
    )
    .await;
    let path = "/hvac/hall-climate0";
    let state = first_fact(&hub, path, "thermostat@1").await;
    assert_eq!(state["target_celsius"], 20);
    assert_eq!(state["mold_risk"], "low");
    let answer = hub
        .request(
            path,
            hub::schema("thermostat@1"),
            json!({"target_celsius":22}),
        )
        .await
        .unwrap();
    assert_eq!(answer.payload["heat_setpoint_celsius"], 21.94);
    for request in [
        json!({"heat_celsius":22}),
        json!({"heat_setpoint_celsius":22,"cool_celsius":25}),
    ] {
        let reply = hub
            .request(path, hub::schema("thermostat@1"), request)
            .await
            .unwrap();
        assert_eq!(reply.payload["heat_setpoint_celsius"], 21.94);
    }
    hub.shutdown();
}

#[tokio::test]
async fn lan_hvac_version_two_checks_the_token_before_reporting_state() {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyInit};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 39];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[..7], &[0x5a, 0x5a, 36, 0xaa, 0xac, 2, 0x40]);
        let aes = aes::Aes128::new_from_slice(&[0x23; 16]).unwrap();
        let mut plain = vec![0x12; 16];
        plain.push(0);
        assert_eq!(
            request[7..],
            aes.clone().encrypt_padded_vec_mut::<Pkcs7>(&plain)
        );
        plain.pop();
        plain.extend([3, 3, 2, 42, 0, 200, 127, 255, 55]);
        plain.push(plain[16..].iter().fold(0, |a, b| a ^ b));
        let mut reply = vec![0x5a, 0x5a, 36, 0xaa, 0xac, 2, 0xa0];
        reply.extend(aes.encrypt_padded_vec_mut::<Pkcs7>(&plain));
        stream.write_all(&reply).await.unwrap();
    });
    let source = script_source("hvac").replace("port: 6444", &format!("port: {port}"));
    let secret = format!("{}:{}", "12".repeat(16), "23".repeat(16));
    let hub = mount_script(
        &source,
        vault_broker("hvac", &[("key", &secret)]),
        json!({"devices":[{"name":"Room","host":"127.0.0.1","kind":"midea","midea_version":"2"}]}),
    )
    .await;
    let state = first_fact(&hub, "/hvac/room-climate0", "thermostat@1").await;
    assert_eq!(state["mode"], "heat");
    assert_eq!(state["eco"], true);
    assert!(state.get("outdoor_celsius").is_none());
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_tcp_cannot_use_a_secret_for_a_different_peer_or_read_unbounded_frames() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let source = format!(
        r#"
        export const spec = {{
            id:"session",name:"Session",category:"other",summary:"Test a scoped key.",
            capabilities:{{tcp:{{port:{port},raw:true,secret:"key"}}}},
            discovery:{{targetsField:"devices",every_secs:60}},
            profiles:{{meter:["power"]}},
            fields:[{{key:"key",kind:"secret",label:"Key"}},{{key:"devices",kind:"group",label:"Devices",items:[
                {{key:"name",kind:"text",label:"Name",required:true}},{{key:"host",kind:"host",label:"Address",required:true}}
            ]}}]
        }};
        export async function run(ctx) {{
            let denied=0;
            for (const op of ["encrypt","recv"]) {{
                await ctx.tcp.connect({{host:"127.0.0.1"}});
                try {{
                    if(op==="encrypt") await ctx.tcp.crypt({{op,data:new Uint8Array(16)}});
                    else await ctx.tcp.recv(65537);
                }} catch (failure) {{ denied++; }}
            }}
            await ctx.bus.mount({{id:"test",name:"Test",profile:"meter"}});
            await ctx.bus.emit("test","power",{{watts:denied}});
            await ctx.clock.sleep(30000);
        }}
    "#
    );
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            PrincipalId::new("/adapters/session").unwrap(),
            "key",
            vec!["192.168.1.2".into()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("0123456789abcdef"),
            None,
        ))
        .unwrap();
    let hub = mount_script(
        &source,
        Arc::new(EgressBroker::new(store)),
        json!({"devices":[{"name":"Test","host":"127.0.0.1"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/session/test", "power@1").await["watts"],
        2
    );
    hub.shutdown();
}

#[tokio::test]
async fn lan_hvac_binary_query_and_status_include_the_xor_byte() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut query = [0; 8];
        stream.read_exact(&mut query).await.unwrap();
        assert_eq!(query, [0x5a, 0x5a, 5, 0xaa, 0xac, 3, 0x40, 0x45]);
        let mut reply = vec![
            0x5a, 0x5a, 14, 0xaa, 0xac, 3, 0xa0, 1, 1, 2, 46, 0, 210, 0xff, 0xf6, 60,
        ];
        reply.push(reply[3..].iter().fold(0, |a, b| a ^ b));
        stream.write_all(&reply).await.unwrap();
    });
    let source = script_source("hvac").replace("port: 6444", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("hvac", &[]),
        json!({"devices":[{"name":"Room","host":"127.0.0.1","kind":"midea"}]}),
    )
    .await;
    let state = first_fact(&hub, "/hvac/room-climate0", "thermostat@1").await;
    assert_eq!(state["outdoor_celsius"], -1);
    assert_eq!(state["mode"], "cool");
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_merges_envoy_readings_and_splits_grid_power() {
    let hub = mock_api("solar",&[
        json!(["GET /production.json",{"production":[{"wNow":2750,"whLifetime":4321}],"storage":{"wNow":130,"soc":75}}]),
        json!(["GET /ivp/meters/readings",[{"meterType":"net","activePower":-345,"whExported":8900}]])
    ],json!({"devices":[{"name":"Roof","host":"127.0.0.1","dialect":"envoy"}]})).await;
    assert_eq!(
        first_fact(&hub, "/solar/roof-production", "energy@1").await,
        json!({"kwh":4.321,"role":"solar","cumulative":true})
    );
    assert_eq!(
        first_fact(&hub, "/solar/roof-grid-export", "power@1").await["watts"],
        345
    );
    assert_eq!(
        first_fact(&hub, "/solar/roof-battery", "battery@1").await["charging"],
        true
    );
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_reads_only_the_integer_sunspec_model_and_its_scale_factors() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = vec![0u16; 37];
        data[12] = 1250;
        data[13] = 65535;
        data[23] = 3500;
        for (index, (start, registers)) in [
            (40000u16, vec![0x5375, 0x6e53]),
            (40002, vec![101, 50]),
            (40004, data),
            (40054, vec![65535, 0]),
        ]
        .into_iter()
        .enumerate()
        {
            let mut request = [0; 12];
            stream.read_exact(&mut request).await.unwrap();
            let n = registers.len() as u8;
            assert_eq!(
                request,
                [
                    0,
                    index as u8 + 1,
                    0,
                    0,
                    0,
                    6,
                    1,
                    3,
                    (start >> 8) as u8,
                    start as u8,
                    0,
                    n
                ]
            );
            let mut reply = vec![0, index as u8 + 1, 0, 0, 0, 3 + 2 * n, 1, 3, 2 * n];
            reply.extend(registers.into_iter().flat_map(u16::to_be_bytes));
            stream.write_all(&reply).await.unwrap();
        }
    });
    let source = script_source("solar").replace(
        "const transport = \"https\";",
        "const transport = \"sunspec\";",
    );
    let package = wrath_plugin_host::ScriptPackage::compile(&source, None).unwrap();
    assert!(package.derived().accepted_schemas().is_empty());
    let source = source.replace("port: 502", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("solar", &[]),
        json!({"devices":[{"name":"Roof","host":"127.0.0.1","dialect":"sunspec"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/solar/roof-production", "power@1").await["watts"],
        125
    );
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_tuya_validates_encrypted_frames_and_maps_the_selected_data_point() {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyInit};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = "0123456789abcdef";
    let server = tokio::spawn(async move {
        let aes = aes::Aes128::new_from_slice(key.as_bytes()).unwrap();
        for (cmd, on, rgb) in [
            (10u32, false, "ffffff"),
            (7, true, "ffffff"),
            (10, true, "ffffff"),
            (7, true, "002aff"),
            (10, true, "002aff"),
            (7, true, "eb0010"),
            (10, true, "eb0010"),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0; 16];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[..4], 0x55aau32.to_be_bytes());
            assert_eq!(header[8..12], cmd.to_be_bytes());
            let size = u32::from_be_bytes(header[12..].try_into().unwrap()) as usize;
            assert!(size < 1024);
            let mut body = vec![0; size];
            stream.read_exact(&mut body).await.unwrap();
            let covered = [&header[..], &body[..size - 8]].concat();
            assert_eq!(
                body[size - 8..size - 4],
                crc32fast::hash(&covered).to_be_bytes()
            );
            let skip = if cmd == 7 { 15 } else { 0 };
            let clear = aes
                .clone()
                .decrypt_padded_vec_mut::<Pkcs7>(&body[skip..size - 8])
                .unwrap();
            let request: Value = serde_json::from_slice(&clear).unwrap();
            assert_eq!(request["devId"], "test");
            if cmd == 7 {
                let expected = if rgb == "ffffff" {
                    json!({"5":true})
                } else {
                    json!({"7":rgb})
                };
                assert_eq!(request["dps"], expected);
            }
            let payload = json!({"data":{"dps":{"5":on,"6":101,"7":rgb}}}).to_string();
            let encrypted = aes
                .clone()
                .encrypt_padded_vec_mut::<Pkcs7>(payload.as_bytes());
            header[12..].copy_from_slice(&(encrypted.len() as u32 + 12).to_be_bytes());
            let mut frame = [&header[..], &[0; 4], &encrypted].concat();
            frame.extend(crc32fast::hash(&frame).to_be_bytes());
            frame.extend(0xaa55u32.to_be_bytes());
            stream.write_all(&frame).await.unwrap();
        }
    });
    let source = script_source("tuya").replace("port: 6668", &format!("port: {port}"));
    let hub = mount_script(&source, vault_broker("tuya",&[("local_key",key)]),
        json!({"devices":[{"name":"Plug","host":"127.0.0.1","device_id":"test","dp_map":r#"{"bindings":[{"dp":6,"surface":"brightness"},{"dp":5,"surface":"switch"},{"dp":7,"surface":"color"}]}"#}]})).await;
    let path = "/tuya/plug-channel0";
    assert_eq!(first_fact(&hub, path, "switch@1").await["on"], false);
    let answer = hub
        .request(path, hub::schema("switch@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload["on"], true);
    for (payload, red) in [
        (json!({"r":0,"g":42,"b":255}), 0),
        (json!({"hex":"#EB0010"}), 235),
    ] {
        let answer = hub
            .request(path, hub::schema("color@1"), payload)
            .await
            .unwrap();
        assert_eq!(answer.payload["r"], red, "{answer:?}");
    }
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_tuya_negotiates_a_fresh_authenticated_session_before_querying() {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyInit};
    use aes_gcm::{
        aead::{Aead, Payload},
        Aes128Gcm,
    };
    use hmac::{Hmac, Mac};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn mac(key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut h = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap();
        h.update(value);
        h.finalize().into_bytes().to_vec()
    }
    for modern in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = "0123456789abcdef";
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut key = local.as_bytes().to_vec();
            let mut session = Vec::new();
            let peer = [72; 16];
            for cmd in [3u8, 5, 10] {
                let mut head = vec![0; if modern { 18 } else { 16 }];
                stream.read_exact(&mut head).await.unwrap();
                let len = head.len();
                assert_eq!(head[len - 5], cmd);
                let n = u32::from_be_bytes(head[len - 4..].try_into().unwrap()) as usize;
                assert!(n < 1024);
                let mut body = vec![0; n + if modern { 4 } else { 0 }];
                stream.read_exact(&mut body).await.unwrap();
                let aes = aes::Aes128::new_from_slice(&key).unwrap();
                let gcm = Aes128Gcm::new_from_slice(&key).unwrap();
                let clear = if modern {
                    assert_eq!(head[..6], [0, 0, 0x66, 0x99, 0, 0]);
                    assert_eq!(body[n..], [0, 0, 0x99, 0x66]);
                    gcm.decrypt(
                        (&body[..12]).into(),
                        Payload {
                            msg: &body[12..n],
                            aad: &head[4..],
                        },
                    )
                    .unwrap()
                } else {
                    let end = n - if cmd == 10 { 36 } else { 8 };
                    let signed = [&head[..], &body[..end]].concat();
                    if cmd == 10 {
                        assert_eq!(body[end..n - 4], mac(&key, &signed));
                    } else {
                        assert_eq!(body[end..n - 4], crc32fast::hash(&signed).to_be_bytes());
                    }
                    aes.clone()
                        .decrypt_padded_vec_mut::<Pkcs7>(&body[..end])
                        .unwrap()
                };
                let reply = match cmd {
                    3 => {
                        assert_eq!(clear.len(), 16);
                        let mixed = clear
                            .iter()
                            .zip(peer)
                            .map(|(a, b)| a ^ b)
                            .collect::<Vec<_>>();
                        session = if modern {
                            gcm.encrypt((&clear[..12]).into(), mixed.as_slice())
                                .unwrap()
                        } else {
                            aes.clone().encrypt_padded_vec_mut::<Pkcs7>(&mixed)
                        };
                        head[len - 5] = 4;
                        [&peer[..], &mac(&key, &clear)].concat()
                    }
                    5 => {
                        assert_eq!(clear, mac(&key, &peer));
                        key = session[..16].to_vec();
                        continue;
                    }
                    _ => {
                        assert!(serde_json::from_slice::<Value>(&clear).unwrap()["t"].is_number());
                        br#"{"dps":{"1":true,"2":500,"3":1234}}"#.to_vec()
                    }
                };
                if modern {
                    let iv = [cmd; 12];
                    head[len - 4..].copy_from_slice(&(reply.len() as u32 + 28).to_be_bytes());
                    let sealed = gcm
                        .encrypt(
                            (&iv).into(),
                            Payload {
                                msg: &reply,
                                aad: &head[4..],
                            },
                        )
                        .unwrap();
                    head.extend(iv);
                    head.extend(sealed);
                    head.extend(0x9966u32.to_be_bytes());
                } else {
                    let cipher = aes.encrypt_padded_vec_mut::<Pkcs7>(&reply);
                    let extra = if cmd == 10 { 40 } else { 12 };
                    head[len - 4..].copy_from_slice(&(cipher.len() as u32 + extra).to_be_bytes());
                    head.extend([0; 4]);
                    head.extend(cipher);
                    if cmd == 10 {
                        head.extend(mac(&key, &head));
                    } else {
                        head.extend(crc32fast::hash(&head).to_be_bytes());
                    }
                    head.extend(0xaa55u32.to_be_bytes());
                }
                stream.write_all(&head).await.unwrap();
            }
        });
        let source = script_source("tuya").replace("port: 6668", &format!("port: {port}"));
        let map = json!({"bindings":[{"dp":1,"surface":"switch"},{"dp":2,"surface":"brightness","scale":{"kind":"percent","min":0,"max":1000}},{"dp":3,"surface":"power","scale":{"kind":"scaled","divisor":10}}]});
        let version = if modern { "3.5" } else { "3.4" };
        let hub=mount_script(&source,vault_broker("tuya",&[("local_key",local)]),
            json!({"devices":[{"name":"Lamp","host":"127.0.0.1","device_id":"fixture","version":version,"dp_map":map.to_string()}]})).await;
        assert_eq!(
            first_fact(&hub, "/tuya/lamp-channel0", "brightness@1").await["level"],
            0.5
        );
        assert_eq!(
            first_fact(&hub, "/tuya/lamp-power0", "power@1").await["watts"],
            123.4
        );
        server.await.unwrap();
        hub.shutdown();
    }
}

fn signed_dsmr(body: &[u8]) -> Vec<u8> {
    let mut crc = 0u16;
    for byte in body {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    [body, format!("{crc:04X}\r\n").as_bytes()].concat()
}

#[tokio::test]
async fn lan_solar_reads_a_complete_meter_telegram_from_the_receive_only_broker() {
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let frame = signed_dsmr(b"/METER\r\n\r\n1-0:1.7.0(001.230*kW)\r\n1-0:1.8.1(002.345*kWh)\r\n!");
    let source = script_source("solar").replace(
        "const transport = \"https\";",
        "const transport = \"dsmr\";",
    );
    let package = ScriptPackage::compile(&source, None).unwrap();
    let settings = json!({"devices":[{"name":"Home","dialect":"dsmr","transport":"mqtt","topic":"meter/Raw"}]});
    let adapter = ScriptAdapter::new(
        package,
        vault_broker("solar", &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_tcp_input(move || {
        let frame = frame.clone();
        async move { Some(frame) }
    });
    let hub = hub::hub();
    hub.mount_adapter(Arc::new(adapter)).await.unwrap();
    assert_eq!(
        first_fact(&hub, "/solar/home-grid-import", "power@1").await["watts"],
        1230
    );
    assert_eq!(
        first_fact(&hub, "/solar/home-grid-import", "energy@1").await["kwh"],
        2.345
    );
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_reads_mqtt_telegrams_continuously_without_poll_lag() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let frames = Arc::new(vec![
        b"/METER\r\n1-0:1.7.0(9.999*kW)\r\n!0000\r\n".to_vec(),
        signed_dsmr(b"/METER\r\n1-0:1.7.0(001.000*kW)\r\n!"),
        signed_dsmr(b"/METER\r\n1-0:1.7.0(002.500*kW)\r\n1-0:2.7.0(000.400*kW)\r\n!"),
        signed_dsmr(b"/METER\r\n1-0:1.7.0(003.200*kW)\r\n!"),
    ]);
    let index = Arc::new(AtomicUsize::new(0));
    let source = script_source("solar").replace(
        "const transport = \"https\";",
        "const transport = \"dsmr\";",
    );
    let package = ScriptPackage::compile(&source, None).unwrap();
    let settings = json!({"devices":[{"name":"Home","dialect":"dsmr","transport":"mqtt","topic":"meter/Raw"}]});
    let adapter = ScriptAdapter::new(
        package,
        vault_broker("solar", &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_tcp_input(move || {
        let frames = frames.clone();
        let i = index.fetch_add(1, Ordering::Relaxed);
        async move {
            match frames.get(i) {
                Some(frame) => Some(frame.clone()),
                None => std::future::pending().await,
            }
        }
    });
    let hub = hub::hub();
    hub.mount_adapter(Arc::new(adapter)).await.unwrap();
    let (imports, export) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut imports = Vec::new();
        let mut export = None;
        while imports.len() < 3 || export.is_none() {
            let ev = hub
                .next_fact_matching("/solar/**", hub::schema("power@1"), WAIT)
                .await
                .expect("solar power fact");
            if ev.path.as_str() == "/solar/home-grid-import" {
                imports.push(ev.payload["watts"].as_f64().unwrap());
            } else if ev.path.as_str() == "/solar/home-grid-export" {
                export = ev.payload["watts"].as_f64();
            }
        }
        (imports, export)
    })
    .await
    .expect("timed out waiting for queued MQTT frames");
    assert_eq!(imports, vec![1000.0, 2500.0, 3200.0]);
    assert_eq!(export, Some(400.0));
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_mqtt_marks_down_after_bad_frames_and_recovers_per_channel() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let bad = b"/METER\r\n1-0:1.7.0(9.999*kW)\r\n!0000\r\n".to_vec();
    let frames = Arc::new(vec![
        signed_dsmr(b"/METER\r\n1-0:1.7.0(001.000*kW)\r\n1-0:2.7.0(000.200*kW)\r\n!"),
        bad.clone(),
        bad.clone(),
        bad.clone(),
        bad,
        signed_dsmr(b"/METER\r\n1-0:1.7.0(001.500*kW)\r\n!"),
        signed_dsmr(b"/METER\r\n1-0:2.7.0(000.300*kW)\r\n!"),
    ]);
    let index = Arc::new(AtomicUsize::new(0));
    let source = script_source("solar").replace(
        "const transport = \"https\";",
        "const transport = \"dsmr\";",
    );
    let package = ScriptPackage::compile(&source, None).unwrap();
    let settings = json!({"devices":[{"name":"Home","dialect":"dsmr","transport":"mqtt","topic":"meter/Raw"}]});
    let adapter = ScriptAdapter::new(
        package,
        vault_broker("solar", &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_tcp_input(move || {
        let frames = frames.clone();
        let i = index.fetch_add(1, Ordering::Relaxed);
        async move {
            match frames.get(i) {
                Some(frame) => Some(frame.clone()),
                None => std::future::pending().await,
            }
        }
    });
    let hub = hub::hub();
    hub.mount_adapter(Arc::new(adapter)).await.unwrap();
    let (import_states, export_states) =
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut import_states = Vec::new();
            let mut export_states = Vec::new();
            while import_states.len() < 3 || export_states.len() < 3 {
                let ev = hub
                    .next_fact_matching("/solar/**", hub::schema("availability@1"), WAIT)
                    .await
                    .expect("availability fact");
                let status = ev.payload["status"].as_str().unwrap().to_owned();
                if ev.path.as_str() == "/solar/home-grid-import" {
                    import_states.push(status);
                } else if ev.path.as_str() == "/solar/home-grid-export" {
                    export_states.push(status);
                }
            }
            (import_states, export_states)
        })
        .await
        .expect("timed out waiting for MQTT availability transitions");
    assert_eq!(import_states, vec!["up", "down", "up"]);
    assert_eq!(export_states, vec!["up", "down", "up"]);
    hub.shutdown();
}

#[tokio::test]
async fn lan_wled_segments_write_only_the_selected_segment() {
    let source = format!(
        r#"{}
        let bri = 51, pending;
        ctx.clock.sleep = async () => {{ bri = pending; }};
        ctx.http.fetch = async req => {{
            if (req.path !== "/json/state") throw Error("wrong path");
            if (req.method === "POST") {{
                if (JSON.stringify(req.body) !== '{{"seg":[{{"id":2,"bri":204}}]}}') throw Error("wrong patch");
                if (pending !== undefined) throw Error("repeated write");
                pending = req.body.seg[0].bri;
            }}
            return {{ok:true, json:() => ({{on:true, mainseg:2, seg:[
                {{id:1, on:false}}, {{id:2, bri, cct:255, col:[[51,85,255]]}}
            ]}})}};
        }};
    "#,
        script_source("wled")
    );
    let hub = mount_script(
        &source,
        vault_broker("wled", &[]),
        json!({"devices":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let color = first_fact(&hub, "/wled/desk-strip0", "color@1").await;
    assert_eq!(
        color,
        json!({"hue":230,"saturation":0.8,"r":51,"g":85,"b":255})
    );
    let path = "/wled/desk-seg2";
    assert_eq!(
        first_fact(&hub, path, "brightness@1").await,
        json!({"level":0.2})
    );
    let answer = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.8}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"level":0.8}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_lifx_matches_the_mac_and_sequence_and_preserves_color_on_dim() {
    let mut brightness = 65535_u16;
    let mut zone_kelvin = 3500_u16;
    let port = serve_udp(move |b| {
        let kind = u16::from_le_bytes([b[32], b[33]]);
        assert_eq!(b.len(), usize::from(u16::from_le_bytes([b[0], b[1]])));
        assert_eq!(
            b[2..8],
            [
                0,
                if kind == 2 { 0x34 } else { 0x14 },
                0x4d,
                0x54,
                0x4f,
                0x54
            ]
        );
        let mut reply = b[..36].to_vec();
        let target = [1, 2, 3, 4, 5, 6];
        if kind != 2 {
            assert_eq!(b[8..14], target);
        }
        reply[8..14].copy_from_slice(&target);
        let response: u16 = match kind {
            2 => {
                reply.extend([1, 124, 221, 0, 0]);
                3
            }
            501 | 502 => {
                assert_eq!(b[36..38], [0, 0]);
                if kind == 501 {
                    assert_eq!(b[38..], [0, 0, 0, 0, 255, 255, 160, 15, 250, 0, 0, 0, 1]);
                    zone_kelvin = u16::from_le_bytes([b[44], b[45]]);
                }
                reply.extend([1, 0, 0, 0, 0, 0, 255, 255]);
                reply.extend(zone_kelvin.to_le_bytes());
                503
            }
            101 | 102 => {
                if kind == 102 {
                    assert_eq!(
                        b[36..],
                        [0, 0, 128, 255, 255, 0, 128, 172, 13, 250, 0, 0, 0]
                    );
                    brightness = u16::from_le_bytes([b[41], b[42]]);
                }
                reply.extend([0, 128, 255, 255]);
                reply.extend(brightness.to_le_bytes());
                reply.extend([172, 13, 0, 0, 255, 255]);
                107
            }
            117 => {
                assert_eq!(b[36..], [0, 0, 250, 0, 0, 0]);
                reply.extend([0, 0]);
                118
            }
            _ => panic!("unexpected type {kind}"),
        };
        reply[0] = reply.len() as u8;
        reply[32..34].copy_from_slice(&response.to_le_bytes());
        if kind == 101 {
            let mut stale = reply.clone();
            stale[23] = stale[23].wrapping_sub(1);
            stale[40..42].fill(0);
            let mut unrelated = reply.clone();
            unrelated[8] ^= 1;
            unrelated[40..42].fill(0);
            vec![stale, unrelated, reply]
        } else {
            vec![reply]
        }
    })
    .await;
    let source = script_source("lifx").replace("port: 56700", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("lifx", &[]),
        json!({"lights":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/lifx/desk";
    assert_eq!(
        first_fact(&hub, path, "brightness@1").await,
        json!({"level":1})
    );
    let answer = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.5}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"level":32768.0/65535.0}));
    let zone = "/lifx/desk-zone-0";
    assert_eq!(first_fact(&hub, zone, "color_temp@1").await, json!({"kelvin":3500,"mireds":286}));
    let answer = hub
        .request(zone, hub::schema("color_temp@1"), json!({"kelvin":4000}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"kelvin":4000,"mireds":250}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_ups_only_lists_units_and_reads_bounded_variables() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for (command, lines) in [
            ("LIST UPS", "UPS rack \"Rack \\\"A\\\"\"\r\nUPS invalid/name \"Ignore\"\n"),
            ("LIST VAR rack", "VAR rack ups.status \"OB LB DISCHRG\"\nVAR rack battery.runtime \"300\"\nVAR rack battery.charge \"12,5\"\nVAR rack ups.realpower \"41\"\nVAR rack input.voltage \"9999\"\n"),
        ] {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("{command}\n"));
            reader.get_mut().write_all(format!("BEGIN {command}\r\n{lines}END {command}\n").as_bytes()).await.unwrap();
        }
    });
    let source = script_source("ups").replace("port: 3493", &format!("port: {port}"));
    assert!(wrath_plugin_host::ScriptPackage::compile(&source, None)
        .unwrap()
        .derived()
        .accepted_schemas()
        .is_empty());
    let hub = mount_script(
        &source,
        vault_broker("ups", &[]),
        json!({"devices":[{"host":"127.0.0.1"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/ups/rack", "battery@1").await,
        json!({"level":12.5,"charging":false,"low":true,"replace":false,"runtime_secs":300})
    );
    assert_eq!(
        first_fact(&hub, "/ups/rack", "power@1").await,
        json!({"watts":41})
    );
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_meross_signs_the_header_and_reads_back_the_right_outlet() {
    use md5::{Digest, Md5};
    let on = Arc::new(AtomicUsize::new(0));
    let port = listen(Router::new().route("/config", post(move |Json(request): Json<Value>| {
        let on = on.clone();
        async move {
            let mut header = request["header"].clone();
            let id = header["messageId"].as_str().unwrap();
            assert_eq!(id.len(),32);
            let timestamp = header["timestamp"].as_u64().unwrap();
            let signature = Md5::digest(format!("{id}fixture{timestamp}"));
            assert_eq!(header["sign"], format!("{signature:x}"));
            let payload = match (header["namespace"].as_str().unwrap(), header["method"].as_str().unwrap()) {
                ("Appliance.System.All","GET") => json!({"all":{"system":{"hardware":{"type":"mss"}},"digest":{"togglex":[{"channel":1},{"channel":2}]}}}),
                ("Appliance.Control.ToggleX","GET") => json!({"togglex":[{"channel":1,"onoff":0},{"channel":2,"onoff":on.load(Ordering::Relaxed)}]}),
                ("Appliance.Control.ToggleX","SET") => {
                    assert_eq!(request["payload"],json!({"togglex":{"channel":2,"onoff":1}}));
                    on.store(1,Ordering::Relaxed);
                    json!({})
                }
                other => panic!("unexpected request {other:?}"),
            };
            header["method"] = json!(format!("{}ACK",header["method"].as_str().unwrap()));
            Json(json!({"header":header,"payload":payload}))
        }
    }))).await;
    let source = script_source("meross").replace("port: 80", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("meross", &[("key", "fixture")]),
        json!({"devices":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/meross/desk-outlet2";
    assert_eq!(
        first_fact(&hub, path, "outlet@1").await,
        json!({"on":false})
    );
    let answer = hub
        .request(path, hub::schema("outlet@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"on":true}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_sonoff_encrypts_commands_and_decodes_sealed_readings() {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use md5::{Digest, Md5};
    let level = Arc::new(AtomicUsize::new(25));
    let port = listen(Router::new().route("/zeroconf/{method}",post(move |AxumPath(method):AxumPath<String>,Json(request):Json<Value>| {
        let level = level.clone();
        async move {
            assert_eq!(request["deviceid"],"sample");
            assert_eq!(request["encrypt"],true);
            let key = Md5::digest("fixture");
            let iv = STANDARD.decode(request["iv"].as_str().unwrap()).unwrap();
            let ciphertext = STANDARD.decode(request["data"].as_str().unwrap()).unwrap();
            let plain = cbc::Decryptor::<aes::Aes128>::new_from_slices(&key,&iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>(&ciphertext).unwrap();
            let body:Value = serde_json::from_slice(&plain).unwrap();
            if method == "dimmable" {
                assert_eq!(body,json!({"switch":"on","brightness":75}));
                level.store(75,Ordering::Relaxed);
                return Json(json!({"error":0}));
            }
            assert_eq!(method,"info");
            assert_eq!(body,json!({}));
            let response = json!({"switch":"on","brightness":level.load(Ordering::Relaxed),"power":"8.5"});
            let iv = [5;16];
            let cipher = cbc::Encryptor::<aes::Aes128>::new(&key,&iv.into());
            Json(json!({"error":0,"iv":STANDARD.encode(iv),"encrypt":true,"data":STANDARD.encode(cipher.encrypt_padded_vec_mut::<Pkcs7>(response.to_string().as_bytes()))}))
        }
    }))).await;
    let source = script_source("sonoff").replace("port: 8081", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("sonoff", &[("key", "fixture")]),
        json!({"devices":[{"name":"Lamp","host":"127.0.0.1","device_id":"sample"}]}),
    )
    .await;
    let path = "/sonoff/lamp-switch0";
    assert_eq!(
        first_fact(&hub, path, "brightness@1").await,
        json!({"level":0.25})
    );
    assert_eq!(
        first_fact(&hub, path, "power@1").await,
        json!({"watts":8.5})
    );
    let answer = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.75}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"level":0.75}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_meross_door_acknowledgement_alone_does_not_confirm_a_command() {
    let source = format!(
        r#"{}
        let writes = 0;
        ctx.http.fetch = async req => {{
            const {{ header, payload }} = req.body;
            let result = {{}};
            if (header.namespace === "Appliance.System.All") {{
                result = {{all:{{system:{{hardware:{{type:"msg100",uuid:"aabbccdd"}}}}}}}};
            }} else if (header.method === "SET") {{
                if (++writes > 1 || payload.state.open !== 1 || payload.state.execute !== 1 ||
                    payload.state.uuid !== "aabbccdd") throw Error("invalid door command");
            }} else {{
                result = {{state:{{channel:0,open:0}}}};
            }}
            header.method += "ACK";
            return {{status:200, json:() => ({{header,payload:result}})}};
        }};
        ctx.clock.sleep = async () => {{}};
    "#,
        script_source("meross")
    );
    let hub = mount_script(
        &source,
        vault_broker("meross", &[("key", "fixture")]),
        json!({"devices":[{"name":"Garage","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/meross/garage-cover0";
    assert_eq!(
        first_fact(&hub, path, "cover@1").await,
        json!({"state":"closed","position":0})
    );
    let member = hub::family_member(&hub, "/meross");
    let answer = hub
        .assert_ask_required(
            &member,
            path,
            hub::schema("cover@1"),
            json!({"action":"open"}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(answer.payload["code"], "not_confirmed", "{answer:?}");
    hub.shutdown();
}

#[tokio::test]
async fn lan_sonoff_plain_diy_controls_each_outlet_separately() {
    let source = format!(
        r#"{}
        let state = "off";
        ctx.http.fetch = async req => {{
            if (req.body.deviceid !== "sample") throw Error("wrong device");
            if (req.path === "/zeroconf/switches") {{
                const change = req.body.data.switches[0];
                if (change.outlet !== 2) throw Error("wrong outlet");
                state = change.switch;
            }}
            const data = {{switches:[{{outlet:0,switch:"on"}},{{outlet:2,switch:state}}]}};
            return {{ok:true,json:() => ({{error:0,data}})}};
        }};
    "#,
        script_source("sonoff")
    );
    let hub = mount_script(
        &source,
        vault_broker("sonoff", &[]),
        json!({"devices":[{"name":"Strip","host":"127.0.0.1","device_id":"sample"}]}),
    )
    .await;
    let path = "/sonoff/strip-outlet2";
    assert_eq!(
        first_fact(&hub, path, "outlet@1").await,
        json!({"on":false})
    );
    let answer = hub
        .request(path, hub::schema("outlet@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"on":true}));
    hub.shutdown();
}

#[tokio::test]
async fn first_party_http_scripts_discover_and_publish_standard_facts() {
    let locks = json!([{"deviceId":"front","attributes":{"lockState":1}}]);
    let blinds = json!([{"deviceURL":"io://hub/1","controllableName":"RollerShutter",
        "states":[{"name":"core:ClosureState","value":25}]}]);
    let nuki = json!([{"nukiId":42,"lastKnownState":{"state":3}}]);
    let thermostat = json!({"thermostatList":[{"identifier":"main","settings":{"hvacMode":"heat"},
        "runtime":{"desiredHeat":680,"desiredCool":770,"actualTemperature":716,"actualHumidity":55}}]});
    let target = json!([{"name":"Bridge","host":"127.0.0.1"}]);
    let setup = "GET /enduser-mobile-web/1/enduserAPI/setup/devices";
    for (id, device, calls, schema, expected) in [
        (
            "august-yale",
            "front",
            vec![
                (
                    "GET /users/locks/mine",
                    json!({"front":{"LockName":"Door"}}),
                ),
                (
                    "GET /locks/front",
                    json!({"LockStatus":{"status":"locked","doorState":"closed"}}),
                ),
            ],
            "contact@1",
            json!({"open":false}),
        ),
        (
            "came-connect",
            "d-1",
            vec![
                ("GET /api/sites", json!({"Data":[{"Devices":[{"Id":1}]}]})),
                (
                    "GET /api/automations/1/commands",
                    json!({"Data":{"Commands":[
                {"Name":"OpenTotal","Id":1},{"Name":"Close","Id":2},{"Name":"Stop","Id":3}]}}),
                ),
                (
                    "GET /api/devicestatus",
                    json!({"Data":[{"Id":1,"States":[{"CommandId":1,"Data":[17,0]}]}]}),
                ),
            ],
            "cover@1",
            json!({"state":"closed","position":0}),
        ),
        (
            "ecobee",
            "main",
            vec![
                ("GET /1/thermostat", thermostat.clone()),
                ("GET /1/thermostat", thermostat),
            ],
            "temperature@1",
            json!({"celsius":22}),
        ),
        (
            "govee-cloud",
            "plug",
            vec![
                (
                    "GET /router/api/v1/user/devices",
                    json!({"data":[{"device":"plug","sku":"test",
                "capabilities":[{"instance":"powerSwitch"}]}]}),
                ),
                (
                    "POST /router/api/v1/device/state",
                    json!({"payload":{"capabilities":[
                {"instance":"powerSwitch","state":{"value":1}}]}}),
                ),
            ],
            "switch@1",
            json!({"on":true}),
        ),
        (
            "nuki",
            "nuki-42",
            vec![("GET /list", nuki.clone()), ("GET /list", nuki)],
            "lock@1",
            json!({"locked":false,"state":"unlocked"}),
        ),
        (
            "rachio",
            "zone",
            vec![
                ("GET /person/info", json!({"id":"owner"})),
                (
                    "GET /person/owner",
                    json!({"id":"owner","devices":[{"id":"garden","on":true,
                "zones":[{"id":"zone","name":"Garden","enabled":true}]}]}),
                ),
                (
                    "GET /device/garden/current_schedule",
                    json!({"zoneId":"zone"}),
                ),
            ],
            "valve@1",
            json!({"active":true,"in_use":true,"on":true,"valve_type":"irrigation","disabled":false}),
        ),
        (
            "ring",
            "d-7",
            vec![
                (
                    "GET /clients_api/ring_devices",
                    json!({"doorbots":[{"id":7}]}),
                ),
                (
                    "GET /clients_api/doorbots/7/history",
                    json!([{"id":1,"kind":"ding","created_at":"2023-11-14T22:13:19Z"}]),
                ),
            ],
            "button@1",
            json!({"action":"press"}),
        ),
        (
            "schlage",
            "front",
            vec![
                ("GET /v1/devices", locks.clone()),
                ("GET /v1/devices", locks),
            ],
            "lock@1",
            json!({"locked":true,"state":"locked"}),
        ),
        (
            "somfy-tahoma",
            "io-hub-1",
            vec![(setup, blinds.clone()), (setup, blinds)],
            "blind@1",
            json!({"position":0.75,"state":"stopped"}),
        ),
    ] {
        let harness = mock_api(id, &calls, json!({"bridges":target,"hubs":target})).await;
        let path = format!("/{id}/{device}");
        assert_eq!(first_fact(&harness, &path, schema).await, expected, "{id}");
        harness.shutdown();
    }
}

#[tokio::test]
async fn first_party_tesla_wakes_before_command_then_reads_back() {
    let path = "/tesla/d-123";
    let data = "GET /api/1/vehicles/ABCDEFGH123456789/vehicle_data";
    let command = "POST /api/1/vehicles/ABCDEFGH123456789/command/charge_start";
    for (status, asleep_at_poll) in [(408, true), (408, false), (500, true)] {
        let unavailable = json!({"error":"vehicle unavailable: vehicle is offline or asleep"});
        let mut calls = vec![(
            "GET /api/1/vehicles",
            json!({"response":[{"id_s":"123","vin":"ABCDEFGH123456789","state":"online"}]}),
            200,
        )];
        if asleep_at_poll {
            calls.push((data, unavailable, status));
        } else {
            calls.push((data, json!({"response":{"state":"online"}}), 200));
            calls.push((command, unavailable, status));
        }
        calls.extend([
            (
                "POST /api/1/vehicles/ABCDEFGH123456789/wake_up",
                json!({"response":{"state":"online"}}),
                200,
            ),
            (command, json!({"response":{"result":true}}), 200),
            (
                data,
                json!({"response":{"charge_state":{"charging_state":"Charging"}}}),
                200,
            ),
        ]);
        let harness = mock_api("tesla", &calls, json!({})).await;
        assert_eq!(
            first_fact(&harness, path, "availability@1").await["status"],
            if asleep_at_poll { "down" } else { "up" }
        );
        let answer = tokio::time::timeout(
            WAIT,
            harness.request(path, hub::schema("switch@1"), json!({"on":true})),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(answer.payload, json!({"on":true}));
        harness.shutdown();
    }
}

#[tokio::test]
async fn first_party_somfy_starts_tls_on_8443_before_sending_a_vault_token() {
    use tokio::io::AsyncReadExt;
    use wrath_adapter_vault::{DnsResolver, EgressBrokerConfig, VaultError};

    // Remap the socket only, so the broker still receives the real URL.
    struct Loopback(std::net::SocketAddr);
    #[async_trait]
    impl DnsResolver for Loopback {
        async fn resolve(
            &self,
            host: &str,
            port: u16,
        ) -> Result<Vec<std::net::SocketAddr>, VaultError> {
            assert_eq!((host, port), ("127.0.0.1", 8443));
            Ok(vec![self.0])
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id = "somfy-tahoma";
    let vault = vault_broker(id, &[("token", "test-developer-token")]);
    let broker = EgressBroker::with_components(
        vault.store().clone(),
        vault.oauth().clone(),
        Arc::new(Loopback(listener.local_addr().unwrap())),
        EgressBrokerConfig {
            max_redirects: 0,
            max_response_bytes: 512 * 1024,
            ..Default::default()
        },
    );
    let harness = mount_script(
        &script_source(id),
        Arc::new(broker),
        json!({"hubs":[{"name":"Bridge","host":"127.0.0.1"}]}),
    )
    .await;
    let (mut peer, _) = tokio::time::timeout(WAIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut header = [0; 6];
    tokio::time::timeout(WAIT, peer.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (header[0], header[1], header[5]),
        (22, 3, 1),
        "expected TLS ClientHello"
    );
    harness.shutdown();
}

#[tokio::test]
async fn first_party_shelly_answers_a_real_digest_challenge() {
    let port = listen(Router::new().route(
        "/rpc/Shelly.GetStatus",
        get(|headers: HeaderMap| async move {
            if digest_ok(&headers) {
                Json(FakeShelly::new("abcdef").status()).into_response()
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    [("www-authenticate", CHALLENGE)],
                    "",
                )
                    .into_response()
            }
        }),
    ))
    .await;
    let source = script_source("shelly").replace("port: 80,", &format!("port: {port},"));
    let harness = mount_script(
        &source,
        vault_broker("shelly", &[("password", PASSWORD)]),
        json!({"devices":[{"name":"Relay","host":"127.0.0.1"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&harness, "/shelly/abcdef-switch0", "switch@1").await,
        json!({"on":false})
    );
    harness.shutdown();
}

async fn serve_yeelight(names: &'static [&'static str]) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        // Each sighting triggers a probe followed by an initial poll.
        for name in names.iter().flat_map(|name| [name; 2]) {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(socket);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap()["method"],
                "get_prop"
            );
            let reply = json!({"id":1,"result":["off","50","","","",name]});
            stream
                .write_all(format!("{reply}\r\n").as_bytes())
                .await
                .unwrap();
        }
    });
    (port, server)
}

#[tokio::test]
async fn first_party_yeelight_keeps_the_ssdp_id_after_a_rename() {
    use wrath_core::{BusAction, PrincipalKind, Schema, SchemaPattern, SubscriberClass};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};

    let names = &["Desk", "Hall"];
    let (port, server) = serve_yeelight(names).await;
    let source = script_source("yeelight").replace("port: 55443", &format!("port: {port}"));
    let harness = hub::hub();
    let principal = "/adapters/discovery";
    let discovery = harness
        .register_principal(principal, PrincipalKind::Adapter, SubscriberClass::Standard)
        .unwrap();
    let found = hub::schema("discovery.found@1");
    harness
        .register_schema(Schema::new(found.clone(), json!({"type":"object"})))
        .unwrap();
    harness
        .register_thing(principal, vec![found.clone()], vec![])
        .unwrap();
    harness
        .allow(
            &discovery,
            BusAction::Emit,
            principal,
            SchemaPattern::Exact(found.clone()),
        )
        .unwrap();

    let script = ScriptPackage::compile(&source, Some(&["127.0.0.1/32"])).unwrap();
    let adapter = ScriptAdapter::new(
        script,
        vault_broker("yeelight", &[]),
        Arc::new(MemoryKv::new()),
        json!({}),
    );
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    let sighting = json!({
        "fingerprint":"bulb", "transport":"ssdp", "service_type":"wifi_bulb",
        "instance_name":"Lamp", "matched_adapters":[], "addresses":["127.0.0.1"],
        "properties":{"id":"0x000000000000abcd"}
    });
    for name in names {
        harness
            .emit_as(&discovery, principal, found.clone(), sighting.clone())
            .unwrap();
        assert_eq!(
            first_fact(&harness, "/yeelight/yeelight-0x000000000000abcd", "name@1").await,
            json!({"name":name})
        );
    }
    tokio::time::timeout(WAIT, server).await.unwrap().unwrap();
    harness.shutdown();
}

#[tokio::test]
async fn first_party_local_scripts_read_udp_and_framed_tcp_devices() {
    let mut plug = support::FakeKasa {
        id: "plug".into(),
        alias: "Outlet".into(),
        on: false,
        metered: true,
    };
    let mut bulb = FakeWiz::new("lamp", "ESP01_SHRGB_03");
    let kasa = serve_udp(move |d| plug.answer(d).into_iter().collect()).await;
    let mut light_on = false;
    let kasa_light = serve_udp(move |bytes| {
        let request: Value = serde_json::from_slice(&kasa_decrypt(bytes)).unwrap();
        let service = "smartlife.iot.smartbulb.lightingservice";
        let response = if let Some(state) = request[service]["transition_light_state"].as_object() {
            light_on = state["on_off"] == 1;
            json!({(service):{"transition_light_state":{"err_code":0}}})
        } else {
            json!({"system":{"get_sysinfo":{"deviceId":"bulb","type":"IOT.SMARTBULB",
                "light_state":{"on_off":u8::from(light_on),"brightness":100,
                    "hue":230,"saturation":80,"color_temp":0}}}})
        };
        vec![kasa_encrypt(response.to_string().as_bytes())]
    })
    .await;
    bulb.rgb = Some([51, 85, 255]);
    let wiz = serve_udp(move |d| bulb.answer(d).into_iter().collect()).await;
    let mut on = false;
    let govee = serve_udp(move |bytes| {
        let request: Value = serde_json::from_slice(bytes).unwrap();
        let msg = &request["msg"];
        let data = match msg["cmd"].as_str().unwrap() {
            "scan" => {
                assert_eq!(msg["data"]["account_topic"], "reserve");
                json!({"device":"AB:CD","sku":"H6008"})
            }
            "turn" => {
                on = msg["data"]["value"] == 1;
                return vec![];
            }
            "devStatus" => json!({"onOff":u8::from(on), "brightness":100, "color":{"r":51,"g":85,"b":255},"colorTemInKelvin":0}),
            other => panic!("unexpected request: {other}"),
        };
        let mut reply = Ipv4Addr::LOCALHOST.octets().to_vec();
        reply.extend(json!({"msg":{"cmd":msg["cmd"],"data":data}}).to_string().as_bytes());
        vec![reply]
    }).await;
    let (yeelight, server) = serve_yeelight(&["Desk"]).await;
    for (id, original, port, path) in [
        ("govee", 4003, govee, "/govee/h6008-ab-cd"),
        ("kasa", 9999, kasa, "/kasa/plug"),
        ("kasa", 9999, kasa_light, "/kasa/desk-bulb0"),
        ("wiz", 38899, wiz, "/wiz/light-lamp"),
        ("yeelight", 55443, yeelight, "/yeelight/yeelight-desk"),
    ] {
        let source =
            script_source(id).replace(&format!("port: {original}"), &format!("port: {port}"));
        let target = json!([{"name":"Desk","host":"127.0.0.1"}]);
        let harness = mount_script(
            &source,
            vault_broker(id, &[]),
            if port == kasa_light && id == "kasa" {
                json!({"devices":target})
            } else if id == "yeelight" {
                json!({"lights":target})
            } else {
                json!({})
            },
        )
        .await;
        assert_eq!(
            first_fact(&harness, path, "switch@1").await,
            json!({"on":false})
        );
        if id == "govee" || id == "wiz" || (id == "kasa" && port == kasa_light) {
            assert_eq!(
                first_fact(&harness, path, "color@1").await,
                json!({"hue":230, "saturation":0.8})
            );
        }
        if id != "yeelight" {
            let answer = tokio::time::timeout(
                WAIT,
                harness.request(path, hub::schema("switch@1"), json!({"on":true})),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(answer.payload, json!({"on":true}), "{id}");
        }
        harness.shutdown();
    }
    server.await.unwrap();
}

#[tokio::test]
async fn first_party_kasa_uses_length_prefixed_frames_for_a_configured_plug() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut plug = support::FakeKasa {
            id: "plug".into(),
            alias: "Desk".into(),
            on: false,
            metered: true,
        };
        // Identification, initial reading, command and confirmation.
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u32().await.unwrap() as usize;
            assert!(len < 65536);
            let mut request = vec![0; len];
            stream.read_exact(&mut request).await.unwrap();
            let response = plug.answer(&request).unwrap();
            stream.write_u32(response.len() as u32).await.unwrap();
            stream.write_all(&response).await.unwrap();
        }
    });
    let source = script_source("kasa")
        .replacen("const useTcp = false;", "const useTcp = true;", 1)
        .replace("port: 9999", &format!("port: {port}"));
    let harness = mount_script(
        &source,
        vault_broker("kasa", &[]),
        json!({"tcp":true,"devices":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/kasa/desk-plug0";
    assert_eq!(
        first_fact(&harness, path, "switch@1").await,
        json!({"on":false})
    );
    let answer = tokio::time::timeout(
        WAIT,
        harness.request(path, hub::schema("switch@1"), json!({"on":true})),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer.payload, json!({"on":true}));
    tokio::time::timeout(WAIT, server).await.unwrap().unwrap();
    harness.shutdown();
}

fn example(id: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/plugins")
        .join(id)
}

/// An example plugin copied to a scratch folder with `edit` applied to its manifest (a fake
/// device's port), loaded to reach loopback.
fn load_with(id: &str, edit: &[(&str, &str)]) -> LoadedPlugin {
    let dir = std::env::temp_dir().join(format!(
        "wrath-plugin-e2e-{id}-{}-{}",
        std::process::id(),
        COPIES.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut manifest = std::fs::read_to_string(example(id).join("plugin.toml")).unwrap();
    for (from, to) in edit {
        assert!(manifest.contains(from), "{id}'s plugin.toml has {from}");
        manifest = manifest.replace(from, to);
    }
    std::fs::write(dir.join("plugin.toml"), manifest).unwrap();
    std::fs::copy(example(id).join("codec.js"), dir.join("codec.js")).unwrap();
    let loaded = load_plugin(&dir, Some(LOOPBACK)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    loaded
}

static COPIES: AtomicUsize = AtomicUsize::new(0);

#[test]
fn every_example_is_two_small_files_that_replay_their_recorded_replies() {
    use wrath_plugin_host::{load_integration, LoadedIntegration};
    let mut packages: Vec<_> = std::fs::read_dir(example(""))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|dir| dir.is_dir())
        .collect();
    packages.sort();
    assert!(packages.len() >= 14);
    for dir in packages {
        let id = dir.file_name().unwrap().to_str().unwrap();
        let LoadedIntegration::Legacy(loaded) =
            load_integration(&dir, None).unwrap_or_else(|e| panic!("{id}: {e}"))
        else {
            panic!("{id}: expected a manifest and codec");
        };
        let codec_lines = loaded.files.codec_text.lines().count();
        let manifest_lines = loaded.files.manifest_text.lines().count();
        let (max_codec, max_manifest) = match id {
            "ecobee" => (75, 40),
            "came-connect" => (65, 55),
            "ring" => (65, 40),
            _ if loaded.derived.http.oauth.is_some() => (65, 40),
            _ => (65, 32),
        };
        assert!(
            (30..=max_codec).contains(&codec_lines),
            "{id}: codec.js has {codec_lines} lines"
        );
        assert!(
            (18..=max_manifest).contains(&manifest_lines),
            "{id}: plugin.toml has {manifest_lines} lines"
        );
        let text = std::fs::read_to_string(example(id).join("tests/replies.toml")).unwrap();
        let replies = Replies::parse(&text).unwrap();
        let problems = lint(&loaded.derived, &loaded.codec, &replies);
        assert!(problems.is_empty(), "{id}: {problems:#?}");
        let report = replay(&loaded.derived, &loaded.codec, &replies);
        assert!(report.ok(), "{id}: {:#?}", report.failures);
        assert!(report.passed >= 5, "{id}: only {} cases", report.passed);
    }
    let kasa = std::fs::read_to_string(example("kasa").join("codec.js")).unwrap();
    assert!(
        kasa.lines().count() <= 60,
        "Kasa's codec.js, XOR included, fits in 60 lines"
    );
}

// ---------------------------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------------------------

fn sample_device(profile: &str, id: &str, data: Value) -> Device {
    Device {
        id: id.into(),
        slug: id.to_ascii_lowercase(),
        profile: profile.into(),
        host: None,
        name: id.into(),
        data,
    }
}

fn outputs(loaded: &LoadedPlugin, clock: &psychoscript::TestClock, seed: u64) -> Vec<CodecRequest> {
    loaded.codec.set_test_clock(Some(clock.clone()));
    let ctx = CodecContext {
        now_ms: 0,
        random_seed: seed,
    };
    let dev = sample_device("color", "AB:CD", json!({ "sku": "H6008" }));
    let mut out = vec![loaded.codec.poll_request(&dev, &ctx).unwrap()];
    for (trait_name, payload) in [
        ("switch", json!({ "on": true })),
        ("brightness", json!({ "level": 0.42 })),
        ("color", json!({ "hue": 33.0, "saturation": 0.5 })),
    ] {
        let cmd = Command {
            current: None,
            trait_name: trait_name.into(),
            payload,
        };
        out.push(loaded.codec.encode_command(&dev, &cmd, &ctx).unwrap());
    }
    out
}

#[test]
fn the_same_clock_and_seed_give_byte_identical_requests() {
    let clock = psychoscript::TestClock::new(1_700_000_000_000);
    let first = outputs(&load_with("govee-cloud", &[]), &clock, 7);
    let second = outputs(&load_with("govee-cloud", &[]), &clock, 7);
    assert_eq!(
        first, second,
        "two codecs, one clock and one seed: the same bytes"
    );
    let other = outputs(&load_with("govee-cloud", &[]), &clock, 8);
    assert_ne!(first, other, "the seed is the only chance a codec has");

    // A codec that reads the time sees the host's clock, and only it.
    let derived = load_with("nuki", &[]).derived;
    let codec = wrath_plugin_host::PsychoScriptCodec::compile(
        r#"
function identify(reply) { return []; }
function poll(dev) { return { path: "/t", query: { now: Date.now(), r: Math.floor(Math.random() * 1e9) } }; }
function decodeState(dev, reply) { return null; }
function encodeCommand(dev, cmd) { return null; }
"#,
        &derived,
    )
    .unwrap();
    let dev = sample_device("lock", "x", Value::Null);
    let ask = |seed| {
        codec.poll_request(
            &dev,
            &CodecContext {
                now_ms: 5,
                random_seed: seed,
            },
        )
    };
    assert_eq!(ask(1), ask(1));
    let Some(CodecRequest::Http(call)) = ask(1) else {
        panic!("an HTTP poll")
    };
    assert_eq!(
        call.query[0],
        ("now".to_string(), "5".to_string()),
        "Date reads the host's time"
    );
    let test_clock = psychoscript::TestClock::new(1_000);
    codec.set_test_clock(Some(test_clock.clone()));
    let Some(CodecRequest::Http(before)) = ask(1) else {
        panic!()
    };
    test_clock.adjust(250);
    let Some(CodecRequest::Http(after)) = ask(1) else {
        panic!()
    };
    assert_eq!(before.query[0].1, "1000");
    assert_eq!(
        after.query[0].1, "1250",
        "a test clock moves only when the test moves it"
    );
    assert_eq!(
        before.query[1], after.query[1],
        "the same seed, the same random number"
    );
}

// ---------------------------------------------------------------------------------------------
// UDP: WiZ and Kasa
// ---------------------------------------------------------------------------------------------

async fn serve_udp(answer: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> u16 {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = socket.local_addr().unwrap().port();
    let answer = Arc::new(Mutex::new(answer));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let replies = (answer.lock())(&buf[..n]);
            for (i, reply) in replies.into_iter().enumerate() {
                if i == 0 {
                    let _ = socket.send_to(&reply, from).await;
                } else {
                    // A late duplicate, after the hub already has its answer.
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let _ = socket.send_to(&reply, from).await;
                    });
                }
            }
        }
    });
    port
}

async fn udp_broker(derived: &Derived) -> Arc<UdpLanBroker> {
    let policy = UdpLanPolicy::from_capabilities(&derived.capabilities).unwrap();
    Arc::new(
        UdpLanBroker::bind_on(policy, Ipv4Addr::LOCALHOST)
            .await
            .unwrap()
            .with_broadcast_address(Ipv4Addr::LOCALHOST)
            .unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wiz_is_found_read_and_changed_and_a_late_reply_is_drained() {
    let bulb = Arc::new(Mutex::new(FakeWiz::new("a8bb50000001", "ESP01_SHRGB_03")));
    let device = Arc::clone(&bulb);
    let port = serve_udp(move |datagram| {
        let mut bulb = device.lock();
        let reply = bulb.answer(datagram).into_iter().collect::<Vec<_>>();
        // Every setPilot is acknowledged twice: the second arrives late.
        if datagram.windows(8).any(|w| w == b"setPilot") {
            reply.iter().cloned().chain(reply.iter().cloned()).collect()
        } else {
            reply
        }
    })
    .await;
    let loaded = load_with("wiz", &[("port = 38899", &format!("port = {port}"))]);
    let broker = udp_broker(&loaded.derived).await;
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        Arc::new(HostTransport::udp(Arc::clone(&broker))),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_discovery_wait(Duration::from_millis(200))
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery by broadcast
    let name = harness
        .next_fact_matching("/wiz/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.path.as_str(), "/wiz/a8bb50000001");
    ticks.tick().await; // poll
    let off = harness
        .next_fact_matching("/wiz/a8bb50000001", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(off.payload, json!({ "on": false }));

    let path = "/wiz/a8bb50000001";
    let on = harness
        .request(path, hub::schema("switch@1"), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(
        on.payload,
        json!({ "on": true }),
        "the bulb's own read-back"
    );
    let dim = harness
        .request(path, hub::schema("brightness@1"), json!({ "level": 0.01 }))
        .await
        .unwrap();
    assert_eq!(
        dim.payload,
        json!({ "level": 0.1 }),
        "WiZ floors at 10%, and the answer says so"
    );
    let warm = harness
        .request(path, hub::schema("color_temp@1"), json!({ "kelvin": 2700 }))
        .await
        .unwrap();
    assert_eq!(warm.payload, json!({ "kelvin": 2700 }));
    let green = harness
        .request(
            path,
            hub::schema("color@1"),
            json!({ "hue": 120.0, "saturation": 1.0 }),
        )
        .await
        .unwrap();
    assert_eq!(green.payload, json!({ "hue": 120, "saturation": 1 }));
    assert_eq!(bulb.lock().rgb, Some([0, 255, 0]));

    // The late duplicate of the last setPilot lands on the hub's socket; the next poll drops it
    // before sending, and reads the bulb's real state.
    let drained = broker.drained();
    broker.queued().await.unwrap();
    ticks.tick().await;
    assert!(
        broker.drained() > drained,
        "the late reply was drained, not taken as an answer"
    );
    let after = harness
        .request(path, hub::schema("switch@1"), json!({ "on": false }))
        .await
        .unwrap();
    assert_eq!(after.payload, json!({ "on": false }));
}

/// A Kasa plug or power strip on loopback, speaking the XOR protocol.
#[derive(Clone)]
struct FakeKasaDevice {
    sysinfo: Value,
    relay: Arc<Mutex<Vec<u8>>>,
}

impl FakeKasaDevice {
    fn answer(&self, datagram: &[u8]) -> Vec<Vec<u8>> {
        let Ok(request) = serde_json::from_slice::<Value>(&kasa_decrypt(datagram)) else {
            return Vec::new();
        };
        let mut relay = self.relay.lock();
        if let Some(state) = request
            .pointer("/system/set_relay_state/state")
            .and_then(Value::as_u64)
        {
            let child = request
                .pointer("/context/child_ids/0")
                .and_then(Value::as_str);
            let index = match (child, self.sysinfo.get("children")) {
                (Some(id), Some(Value::Array(children))) => children
                    .iter()
                    .position(|c| c["id"] == json!(id))
                    .unwrap_or(0),
                _ => 0,
            };
            relay[index] = state as u8;
            return vec![kasa_encrypt(
                br#"{"system":{"set_relay_state":{"err_code":0}}}"#,
            )];
        }
        let mut info = self.sysinfo.clone();
        match info.get_mut("children") {
            Some(Value::Array(children)) => {
                for (child, state) in children.iter_mut().zip(relay.iter()) {
                    child["state"] = json!(state);
                }
            }
            _ => info["relay_state"] = json!(relay[0]),
        }
        let watts = if relay[0] == 1 { 12_500 } else { 0 };
        let out = json!({ "system": { "get_sysinfo": info }, "emeter": { "get_realtime": { "power_mw": watts, "total_wh": 1_500 } } });
        vec![kasa_encrypt(out.to_string().as_bytes())]
    }
}

async fn kasa_hub(
    device: FakeKasaDevice,
) -> (
    wrath_adapter_sdk::testing::TestHarness,
    wrath_plugin_host::TickHandle,
) {
    let port = serve_udp(move |d| device.answer(d)).await;
    let loaded = load_with("kasa", &[("port = 9999", &format!("port = {port}"))]);
    let broker = udp_broker(&loaded.derived).await;
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        Arc::new(HostTransport::udp(broker)),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_discovery_wait(Duration::from_millis(200))
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    (harness, ticks)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kasa_answers_its_xor_probe_and_switches_a_plug_and_one_outlet_of_a_strip() {
    // A metered plug.
    let relay = Arc::new(Mutex::new(vec![1]));
    let plug = FakeKasaDevice {
        sysinfo: json!({ "deviceId": "8006ABCD", "alias": "Kettle", "feature": "TIM:ENE" }),
        relay: Arc::clone(&relay),
    };
    let (harness, ticks) = kasa_hub(plug).await;
    ticks.tick().await;
    let name = harness
        .next_fact_matching("/kasa/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(
        (name.path.as_str(), &name.payload),
        ("/kasa/d-8006abcd", &json!({ "name": "Kettle" }))
    );
    ticks.tick().await;
    let power = harness
        .next_fact_matching("/kasa/d-8006abcd", hub::schema("power@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(power.payload, json!({ "watts": 12.5 }));
    let off = harness
        .request(
            "/kasa/d-8006abcd",
            hub::schema("switch@1"),
            json!({ "on": false }),
        )
        .await
        .unwrap();
    assert_eq!(off.payload, json!({ "on": false }));
    assert_eq!(*relay.lock(), vec![0]);

    // A power strip: each outlet is its own Thing, switched by its child id.
    let outlets = Arc::new(Mutex::new(vec![1, 0]));
    let strip = FakeKasaDevice {
        sysinfo: json!({ "deviceId": "8006STRIP", "alias": "Desk", "children": [
            { "id": "8006STRIP00", "alias": "Lamp" }, { "id": "8006STRIP01", "alias": "Fan" } ] }),
        relay: Arc::clone(&outlets),
    };
    let (harness, ticks) = kasa_hub(strip).await;
    ticks.tick().await;
    ticks.tick().await;
    let fan = harness
        .next_fact_matching("/kasa/d-8006strip01", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(fan.payload, json!({ "on": false }));
    let on = harness
        .request(
            "/kasa/d-8006strip01",
            hub::schema("switch@1"),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(on.payload, json!({ "on": true }));
    assert_eq!(*outlets.lock(), vec![1, 1], "only the Fan outlet changed");
}

// ---------------------------------------------------------------------------------------------
// HTTP: Shelly, Nuki and Govee
// ---------------------------------------------------------------------------------------------

const PASSWORD: &str = "shelly-password";
const TOKEN: &str = "nuki-bridge-token";
const API_KEY: &str = "govee-api-key-from-the-vault";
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

fn vault_broker(plugin: &str, secrets: &[(&str, &str)]) -> Arc<EgressBroker> {
    let store = Arc::new(VaultStore::in_memory());
    for &(secret, value) in secrets {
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
    }
    Arc::new(EgressBroker::new(store))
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
    AxumPath(method): AxumPath<String>,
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
    let loaded = load_with(
        "shelly",
        &[("[http]\nauth", &format!("[http]\nport = {port}\nauth"))],
    );
    let transport = Arc::new(HostTransport::http(
        vault_broker("shelly", &[("password", PASSWORD)]),
        loaded.derived.adapter_manifest("0.1.0"),
        loaded.derived.egress_options(),
    ));
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Hall", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery
    assert_eq!(server.statuses.load(Ordering::SeqCst), 1);
    assert!(
        server.unauthorised.load(Ordering::SeqCst) >= 1,
        "the first try carries no password"
    );
    let before = server.statuses.load(Ordering::SeqCst);
    ticks.tick().await; // one poll for three channels
    assert_eq!(
        server.statuses.load(Ordering::SeqCst) - before,
        1,
        "one Shelly.GetStatus per tick"
    );
    let power = harness
        .next_fact_matching("/shelly/a8032ab1-switch0", hub::schema("power@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(power.payload, json!({ "watts": 0 }));
    let on = harness
        .request(
            "/shelly/a8032ab1-switch1",
            hub::schema("switch@1"),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(on.payload, json!({ "on": true }));
    assert_eq!(server.fake.lock().outputs, [false, true]);

    // cover@1 is Critical in the hub's table, not by anything the plugin says.
    let sam = hub::family_member(&harness, "/shelly");
    let pending = harness
        .assert_ask_required(
            &sam,
            "/shelly/a8032ab1-cover0",
            hub::schema("cover@1"),
            json!({ "position": 1.0 }),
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
        json!({ "state": "opening", "position": 0 })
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
async fn nuki_gets_its_token_from_the_vault_on_a_non_80_port_and_a_lock_waits_for_a_person() {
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
    assert_ne!(port, 80);
    let loaded = load_with("nuki", &[("port = 8080", &format!("port = {port}"))]);
    assert!(
        loaded.derived.http.cleartext,
        "the token crosses the LAN as the device demands"
    );
    assert_eq!(
        loaded.derived.http.query.get("token").map(String::as_str),
        Some("secret://token")
    );
    let transport = Arc::new(HostTransport::http(
        vault_broker("nuki", &[("token", TOKEN)]),
        loaded.derived.adapter_manifest("0.1.0"),
        loaded.derived.egress_options(),
    ));
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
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
    assert_eq!(name.payload, json!({ "name": "Front" }));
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
    assert_eq!(battery.payload, json!({ "level": 55 }));

    let sam = hub::family_member(&harness, "/nuki");
    let pending = harness
        .assert_ask_required(
            &sam,
            "/nuki/nuki-11",
            hub::schema("lock@1"),
            json!({ "locked": true }),
        )
        .await;
    assert_eq!(
        bridge.fake.lock().locks[0].2,
        3,
        "still unlocked before the approval"
    );
    let locked = pending.approve().await.unwrap();
    assert_eq!(locked.payload, json!({ "locked": true, "state": "locked" }));
    assert_eq!(bridge.fake.lock().locks[0].2, 1);
    let tokens = bridge.tokens.lock().clone();
    assert!(
        !tokens.is_empty() && tokens.iter().all(|t| t == TOKEN),
        "every call carried the vault's token"
    );
}

/// The Govee cloud, faked on loopback. The real broker injects the header from the vault; only
/// the last hop is moved: `https://openapi.api.govee.com` is sent to the fake instead, because
/// the broker never lets a cloud host resolve to this machine.
struct ToFakeCloud {
    broker: Arc<EgressBroker>,
    manifest: wrath_core::AdapterManifest,
    options: EgressOptions,
    port: u16,
    seen: Arc<Mutex<Vec<Wire>>>,
}

#[async_trait]
impl Transport for ToFakeCloud {
    async fn exchange(&self, wire: &Wire, timeout: Duration) -> Result<Reply, TransportError> {
        self.seen.lock().push(wire.clone());
        let Wire::Http {
            method,
            url,
            headers,
            body,
        } = wire
        else {
            return Err(TransportError::Denied("not HTTP".into()));
        };
        let url = url.replace(
            "https://openapi.api.govee.com",
            &format!("http://127.0.0.1:{}", self.port),
        );
        let request = wrath_adapter_vault::EgressRequest {
            method: method.clone(),
            url,
            headers: headers.clone(),
            body: body.clone(),
            timeout_ms: Some(timeout.as_millis() as u64),
        };
        self.broker
            .execute_with(&self.manifest, request, &self.options)
            .await
            .map(|r| Reply::Http {
                status: r.status,
                body: r.body,
            })
            .map_err(|e| TransportError::Unreachable(e.to_string()))
    }

    async fn broadcast(
        &self,
        _: u16,
        _: &[u8],
        _: Duration,
    ) -> Result<Vec<(String, Vec<u8>)>, TransportError> {
        Err(TransportError::Denied(
            "a cloud plugin does not broadcast".into(),
        ))
    }
}

#[derive(Clone, Default)]
struct Cloud {
    keys: Arc<Mutex<Vec<String>>>,
    on: Arc<Mutex<bool>>,
    controls: Arc<Mutex<Vec<Value>>>,
}

fn key_of(cloud: &Cloud, headers: &HeaderMap) -> bool {
    let key = headers
        .get("govee-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    cloud.keys.lock().push(key.clone());
    key == API_KEY
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn govee_gets_its_api_key_header_from_the_vault_and_answers_from_the_command() {
    let cloud = Cloud::default();
    let router = Router::new()
        .route(
            "/router/api/v1/user/devices",
            get(|State(cloud): State<Cloud>, headers: HeaderMap| async move {
                if !key_of(&cloud, &headers) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(json!({ "code": 200, "data": [{ "sku": "H5080", "device": "11:22:33:44", "deviceName": "Kettle plug",
                    "capabilities": [{ "instance": "powerSwitch" }] }] })).into_response()
            }),
        )
        .route(
            "/router/api/v1/device/state",
            post(|State(cloud): State<Cloud>, headers: HeaderMap| async move {
                if !key_of(&cloud, &headers) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let on = u8::from(*cloud.on.lock());
                Json(json!({ "payload": { "capabilities": [{ "instance": "online", "state": { "value": true } },
                    { "instance": "powerSwitch", "state": { "value": on } }] } })).into_response()
            }),
        )
        .route(
            "/router/api/v1/device/control",
            post(|State(cloud): State<Cloud>, headers: HeaderMap, Json(body): Json<Value>| async move {
                if !key_of(&cloud, &headers) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                *cloud.on.lock() = body.pointer("/payload/capability/value") == Some(&json!(1));
                cloud.controls.lock().push(body);
                Json(json!({ "code": 200 })).into_response()
            }),
        )
        .with_state(cloud.clone());
    let port = listen(router).await;
    let loaded = load_with("govee-cloud", &[]);
    let mut manifest = loaded.derived.adapter_manifest("0.1.0");
    for cap in &mut manifest.sandbox {
        if matches!(cap, SandboxCapability::Egress(_)) {
            *cap = SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.0/8".into()],
            });
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(ToFakeCloud {
        broker: vault_broker("govee-cloud", &[("api_key", API_KEY)]),
        manifest,
        options: EgressOptions::plugin(None, true),
        port,
        seen: Arc::clone(&seen),
    });
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        transport,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery through the cloud
    let name = harness
        .next_fact_matching("/govee-cloud/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.payload, json!({ "name": "Kettle plug" }));
    let path = name.path.as_str().to_string();
    ticks.tick().await; // poll
    let off = harness
        .next_fact_matching(&path, hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(off.payload, json!({ "on": false }));
    let on = harness
        .request(&path, hub::schema("switch@1"), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(
        on.payload,
        json!({ "on": true }),
        "confirm = false: answered from the command"
    );
    assert!(*cloud.on.lock());
    let control = cloud.controls.lock()[0].clone();
    assert_eq!(
        control["payload"]["capability"]["instance"],
        json!("powerSwitch")
    );
    assert!(control["requestId"].as_str().unwrap().starts_with("wrath-"));

    let keys = cloud.keys.lock().clone();
    assert!(
        keys.len() >= 3 && keys.iter().all(|k| k == API_KEY),
        "every call carried the vault's key: {keys:?}"
    );
    for wire in seen.lock().iter() {
        let Wire::Http { headers, .. } = wire else {
            panic!()
        };
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "Govee-API-Key" && v == "secret://api_key"),
            "the engine and the codec only ever held the name of the key: {headers:?}"
        );
    }
}

#[path = "support/oauth.rs"]
mod oauth;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_plugins_receive_only_redacted_api_replies_and_confirm_their_commands() {
    use wrath_adapter_vault::{OAuthCredential, PkceBootstrap};
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    for (id, base, path, schema) in [
        ("ecobee", oauth::ECOBEE, "/ecobee/d-101", "thermostat@1"),
        ("came-connect", oauth::CAME, "/came-connect/d-42", "cover@1"),
    ] {
        let loaded = load_with(id, &[(base, &origin)]);
        let derived = &loaded.derived;
        let plan = derived.http.oauth.as_ref().unwrap();
        let gate = plan.bootstrap.is_some();
        let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
            VaultStore::in_memory(),
        )));
        broker
            .oauth()
            .store_credential(
                derived.principal(),
                OAUTH_ACCESS,
                OAuthCredential {
                    token_url: plan.token_url.clone(),
                    token_auth: plan.token_auth,
                    client_id: if gate { "app" } else { "test-key" }.into(),
                    client_secret: gate.then(|| SecretValue::from_utf8("private")),
                    pkce_bootstrap: plan.bootstrap.as_ref().map(|p| PkceBootstrap {
                        auth_code_url: p.auth_code_url.clone(),
                        redirect_uri: p.redirect_uri.clone(),
                        username: "tester".into(),
                        password: SecretValue::from_utf8("test-password"),
                    }),
                    refresh_token: (!gate).then(|| SecretValue::from_utf8("test-initial")),
                    access_token: SecretValue::new(Vec::new()),
                    allowed_hosts: vec!["127.0.0.1".into()],
                    expires_at: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let transport = HostTransport::http(
            broker,
            derived.adapter_manifest("0.1.0"),
            derived.egress_options(),
        );
        let (adapter, ticks) = PluginAdapter::new(
            derived.clone(),
            "0.1.0",
            loaded.codec,
            Arc::new(transport),
            Arc::new(MemoryKv::new()),
            vec![],
        )
        .unwrap()
        .with_clock(hub::clock())
        .with_manual_ticks();
        let harness = hub::hub();
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        ticks.tick().await;
        let name = harness
            .next_fact_matching(path, hub::schema("name@1"), WAIT)
            .await
            .unwrap();
        assert_eq!(name.payload["name"], "[REDACTED]");
        ticks.tick().await;
        let fact = harness
            .next_fact_matching(path, hub::schema(schema), WAIT)
            .await
            .unwrap();
        if gate {
            assert_eq!(fact.payload["state"], "closed");
            let member = hub::family_member(&harness, "/came-connect");
            // The numbers are the gate's own: this one opens on 3, which no plugin assumed.
            for (action, state, number) in [
                ("open", "opening", 3),
                ("stop", "stopped", 129),
                ("close", "closing", 5),
            ] {
                let answer = harness
                    .assert_ask_required(
                        &member,
                        path,
                        hub::schema(schema),
                        json!({"action":action}),
                    )
                    .await
                    .approve()
                    .await
                    .unwrap();
                assert_eq!(answer.payload["state"], state, "{answer:?}");
                assert_eq!(cloud.gate_command.load(Ordering::SeqCst), number);
            }
        } else {
            assert_eq!(fact.payload["current_celsius"], 21.2);
            let answer = harness
                .request(path, hub::schema(schema), json!({"target_celsius":21.5}))
                .await
                .unwrap();
            assert_eq!(answer.payload["target_celsius"], 21.5);
        }
    }
    assert_eq!(cloud.codes.load(Ordering::SeqCst), 1);
    assert_eq!(cloud.refreshes.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_arrives_while_the_grant_rotates_does_not_lose_the_new_grant() {
    use wrath_adapter_vault::OAuthCredential;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    let loaded = load_with("ecobee", &[(oauth::ECOBEE, &origin)]);
    let derived = &loaded.derived;
    let plan = derived.http.oauth.as_ref().unwrap();
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
        VaultStore::in_memory(),
    )));
    broker
        .oauth()
        .store_credential(
            derived.principal(),
            OAUTH_ACCESS,
            OAuthCredential {
                token_url: plan.token_url.clone(),
                token_auth: plan.token_auth,
                client_id: "test-key".into(),
                client_secret: None,
                pkce_bootstrap: None,
                refresh_token: Some(SecretValue::from_utf8("test-initial")),
                access_token: SecretValue::new(Vec::new()),
                allowed_hosts: vec!["127.0.0.1".into()],
                expires_at: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let transport = HostTransport::http(
        broker.clone(),
        derived.adapter_manifest("0.1.0"),
        derived.egress_options(),
    );
    let (adapter, ticks) = PluginAdapter::new(
        derived.clone(),
        "0.1.0",
        loaded.codec,
        Arc::new(transport),
        Arc::new(MemoryKv::new()),
        vec![],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    let path = "/ecobee/d-101";
    ticks.tick().await;
    harness
        .next_fact_matching(path, hub::schema("name@1"), WAIT)
        .await
        .unwrap();

    // The next poll rotates the grant: the service retires the old one at once and keeps
    // its answer back, so the new grant exists only in a reply that has not arrived.
    cloud.rotate_slowly.store(true, Ordering::SeqCst);
    let poll = ticks.start();
    tokio::time::timeout(WAIT, cloud.held.notified())
        .await
        .expect("the poll should refresh its rejected access token");
    // A request is served at once, which drops that poll. Only then does the service answer.
    let (answer, ()) = tokio::join!(
        harness.request(
            path,
            hub::schema("thermostat@1"),
            json!({"target_celsius":21.5})
        ),
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            cloud.release.notify_one();
        }
    );
    assert_eq!(answer.unwrap().payload["target_celsius"], 21.5);
    poll.await.unwrap();
    assert_eq!(
        cloud.retired_offered.load(Ordering::SeqCst),
        0,
        "the retired grant was offered again"
    );
    let sealed = broker
        .oauth()
        .load_persisted_bundle(&derived.principal(), OAUTH_ACCESS)
        .unwrap()
        .unwrap();
    assert_eq!(
        sealed.refresh_token.as_ref().unwrap().as_str().unwrap(),
        "test-final",
        "the rotated grant is sealed for the next refresh and the next start"
    );
}

/// The Ring plugin on a hub of its own, signed in to the loopback service with the token Ring
/// first issued, ticked by hand on a clock the test moves.
struct RingHub {
    harness: wrath_adapter_sdk::testing::TestHarness,
    ticks: wrath_plugin_host::engine::TickHandle,
    clock: Arc<wrath_plugin_host::engine::ManualClock>,
    store: Arc<VaultStore>,
    principal: PrincipalId,
}

async fn ring_hub(origin: &str) -> RingHub {
    use wrath_adapter_vault::OAuthCredential;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let loaded = load_with(
        "ring",
        &[(oauth::RING_API, origin), (oauth::RING_OAUTH, origin)],
    );
    let derived = &loaded.derived;
    let plan = derived.http.oauth.as_ref().unwrap();
    assert!(
        plan.bootstrap.is_none(),
        "Ring signs in with a refresh token only"
    );
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            derived.principal(),
            "hardware_id",
            vec!["127.0.0.1".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("test-hardware"),
            None,
        ))
        .unwrap();
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::clone(&store)));
    broker
        .oauth()
        .store_credential(
            derived.principal(),
            OAUTH_ACCESS,
            OAuthCredential {
                token_url: plan.token_url.clone(),
                token_auth: plan.token_auth,
                client_id: "ring_official_android".into(),
                client_secret: None,
                pkce_bootstrap: None,
                refresh_token: Some(SecretValue::from_utf8("ring-initial")),
                access_token: SecretValue::new(Vec::new()),
                allowed_hosts: vec!["127.0.0.1".into()],
                expires_at: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let transport = HostTransport::http(
        broker,
        derived.adapter_manifest("0.1.0"),
        derived.egress_options(),
    );
    let clock = hub::clock();
    let (adapter, ticks) = PluginAdapter::new(
        derived.clone(),
        "0.1.0",
        loaded.codec,
        Arc::new(transport),
        Arc::new(MemoryKv::new()),
        vec![],
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    RingHub {
        harness,
        ticks,
        clock,
        store,
        principal: derived.principal(),
    }
}

/// Ring, read from its cloud: the refresh token is replaced at first use and the newest one is
/// used next, the access token never reaches the codec, and every press is published once:
/// a press that stays in the history for several reads, and each of two that fall between
/// two reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ring_publishes_each_press_once_and_keeps_its_rotated_token() {
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    let RingHub {
        harness,
        ticks,
        store,
        principal,
        ..
    } = ring_hub(&origin).await;
    let path = "/ring/d-7001";

    ticks.tick().await;
    let name = harness
        .next_fact_matching(path, hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.payload["name"], "[REDACTED]");

    // Nobody has pressed it: the doorbell reports its battery and no motion, and no press.
    ticks.tick().await;
    let battery = harness
        .next_fact_matching(path, hub::schema("battery@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(battery.payload["level"], 87);
    let motion = harness
        .next_fact_matching(path, hub::schema("motion@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(motion.payload["detected"], false);

    // One press, read three times: one press is published, without the name the codec gave it.
    cloud.ring_presses.store(1, Ordering::SeqCst);
    let brief = Duration::from_millis(300);
    ticks.tick().await;
    let press = harness
        .next_fact_matching(path, hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(press.payload, json!({"action":"press"}));
    for _ in 0..2 {
        let reads = cloud.ring_reads.load(Ordering::SeqCst);
        ticks.tick().await;
        assert!(
            harness
                .next_fact_matching(path, hub::schema("button@1"), brief)
                .await
                .is_err(),
            "a press already published was published again"
        );
        assert!(
            cloud.ring_reads.load(Ordering::SeqCst) > reads,
            "the history was not read"
        );
    }

    // Two more presses before the next read: the history now holds three, newest first. Both
    // new ones are published, not only the newest, and the first is not published again.
    cloud.ring_presses.store(3, Ordering::SeqCst);
    ticks.tick().await;
    for nth in ["first", "second"] {
        let press = harness
            .next_fact_matching(path, hub::schema("button@1"), WAIT)
            .await
            .unwrap_or_else(|_| panic!("the {nth} of two presses in one read was lost"));
        assert_eq!(press.payload, json!({"action":"press"}));
    }
    assert!(
        harness
            .next_fact_matching(path, hub::schema("button@1"), brief)
            .await
            .is_err(),
        "two new presses were published as three"
    );
    // The same three stay in every reply that follows, and none is published again.
    for _ in 0..3 {
        let reads = cloud.ring_reads.load(Ordering::SeqCst);
        ticks.tick().await;
        assert!(
            harness
                .next_fact_matching(path, hub::schema("button@1"), brief)
                .await
                .is_err(),
            "a press already published was published again"
        );
        assert!(
            cloud.ring_reads.load(Ordering::SeqCst) > reads,
            "the history was not read"
        );
    }

    // A press after those is a new event again.
    cloud.ring_presses.store(4, Ordering::SeqCst);
    ticks.tick().await;
    let press = harness
        .next_fact_matching(path, hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(press.payload, json!({"action":"press"}));

    // The replaced refresh token was the one offered next, and what the vault holds is the
    // newest access token, under the one handle a plugin may name.
    assert_eq!(cloud.ring_refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        store
            .get(&principal, OAUTH_ACCESS)
            .unwrap()
            .unwrap()
            .value
            .as_str()
            .unwrap(),
        "ring-fresh"
    );
}

/// A CAME gate is run by the numbers its own board listed when it was found, and they are
/// remembered across restarts. The board is set up again while the hub is off, so that one
/// number both opens and closes. The hub must not go on sending what it remembers: once the
/// board has been asked, the gate is run by nothing until its list can be trusted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gate_whose_board_was_set_up_again_is_not_run_by_the_numbers_it_had() {
    use wrath_adapter_vault::{OAuthCredential, PkceBootstrap};
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    let loaded = load_with("came-connect", &[(oauth::CAME, &origin)]);
    let derived = &loaded.derived;
    let plan = derived.http.oauth.as_ref().unwrap();
    let bootstrap = plan.bootstrap.as_ref().unwrap();
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
        VaultStore::in_memory(),
    )));
    broker
        .oauth()
        .store_credential(
            derived.principal(),
            OAUTH_ACCESS,
            OAuthCredential {
                token_url: plan.token_url.clone(),
                token_auth: plan.token_auth,
                client_id: "app".into(),
                client_secret: Some(SecretValue::from_utf8("private")),
                pkce_bootstrap: Some(PkceBootstrap {
                    auth_code_url: bootstrap.auth_code_url.clone(),
                    redirect_uri: bootstrap.redirect_uri.clone(),
                    username: "tester".into(),
                    password: SecretValue::from_utf8("test-password"),
                }),
                refresh_token: None,
                access_token: SecretValue::new(Vec::new()),
                allowed_hosts: vec!["127.0.0.1".into()],
                expires_at: None,
                scopes: vec![],
            },
        )
        .unwrap();
    // One run of the hub: the plugin started on whatever it remembers in `kv`.
    let kv = MemoryKv::new();
    let start = || async {
        let transport = HostTransport::http(
            broker.clone(),
            derived.adapter_manifest("0.1.0"),
            derived.egress_options(),
        );
        let (adapter, ticks) = PluginAdapter::new(
            derived.clone(),
            "0.1.0",
            loaded.codec.clone(),
            Arc::new(transport),
            Arc::new(kv.clone()),
            vec![],
        )
        .unwrap()
        .with_clock(hub::clock())
        .with_manual_ticks();
        let harness = hub::hub();
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        (harness, ticks)
    };
    // A family member asks the gate to do `action` and the owner agrees: the state it
    // answers with, or the code it is refused with.
    async fn run(
        harness: &wrath_adapter_sdk::testing::TestHarness,
        action: &str,
    ) -> Result<Value, Value> {
        let sam = PrincipalId::new("/principals/sam").unwrap();
        let known = harness.bus().grants().list_for_principal(&sam);
        let member = if known.is_empty() {
            hub::family_member(harness, "/came-connect")
        } else {
            sam
        };
        let answer = harness
            .assert_ask_required(
                &member,
                "/came-connect/d-42",
                hub::schema("cover@1"),
                json!({"action":action}),
            )
            .await
            .approve()
            .await
            .unwrap();
        if answer.schema == hub::schema("cover@1") {
            Ok(answer.payload["state"].clone())
        } else {
            Err(answer.payload["code"].clone())
        }
    }
    let sent = || cloud.gate_command.load(Ordering::SeqCst);

    // Found and added: it opens on 3, as its board lists.
    let (harness, ticks) = start().await;
    ticks.tick().await;
    ticks.tick().await;
    assert_eq!(run(&harness, "open").await, Ok(json!("opening")));
    assert_eq!(sent(), 3);
    harness.shutdown();

    // The board is set up again while the hub is off. Started again, the hub reads the gate,
    // then looks again and asks the board for its commands.
    cloud
        .board
        .store(oauth::BOARD_SHARES_A_NUMBER, Ordering::SeqCst);
    let (harness, ticks) = start().await;
    ticks.tick().await;
    ticks.tick().await;
    for action in ["open", "close", "stop"] {
        let refused = run(&harness, action).await;
        assert_eq!(refused, Err(json!("unsupported_capability")), "{action}");
    }
    assert_eq!(
        sent(),
        3,
        "a number the gate had before was sent to its board"
    );
    harness.shutdown();

    // Nor does another restart bring those numbers back, before the board is asked anything.
    let (harness, ticks) = start().await;
    harness
        .next_fact_matching("/came-connect/d-42", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    let refused = run(&harness, "close").await;
    assert_eq!(refused, Err(json!("unsupported_capability")));
    assert_eq!(sent(), 3);

    // Set up once more with a number for each: the gate is run by the new list.
    cloud.board.store(oauth::BOARD_OPENS_ON_4, Ordering::SeqCst);
    ticks.tick().await;
    ticks.tick().await;
    assert_eq!(run(&harness, "open").await, Ok(json!("opening")));
    assert_eq!(sent(), 4);
}

/// Whether a doorbell is online comes with the device list, read every 15 minutes; its presses
/// come with its history, read every 20 seconds. A doorbell that was offline when the list was
/// read, and is pressed once it is back, is heard at the next read of its history: the press is
/// not held back, and the doorbell is not called down, until the list is read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ring_doorbell_that_came_back_is_heard_before_the_device_list_is_read_again() {
    let (origin, cloud) = oauth::start().await;
    cloud.ring_offline.store(true, Ordering::SeqCst);
    let RingHub {
        harness,
        ticks,
        clock,
        ..
    } = ring_hub(&origin).await;
    let path = "/ring/d-7001";
    let next = |name: &'static str| harness.next_fact_matching(path, hub::schema(name), WAIT);

    ticks.tick().await;
    next("name@1").await.unwrap();
    ticks.tick().await;
    assert_eq!(
        next("availability@1").await.unwrap().payload["status"],
        "down"
    );

    // Half a minute after the list said "offline" it is back and has been pressed. The list
    // itself is not read again for a quarter of an hour.
    clock.advance(30_000);
    cloud.ring_pressed_at.store(40, Ordering::SeqCst);
    cloud.ring_presses.store(1, Ordering::SeqCst);
    ticks.tick().await;
    assert_eq!(
        next("availability@1").await.unwrap().payload["status"],
        "up",
        "a doorbell that recorded a press was still called down"
    );
    let press = next("button@1")
        .await
        .expect("a press was held back by what the device list said earlier");
    assert_eq!(press.payload, json!({"action":"press"}));
    assert_eq!(next("motion@1").await.unwrap().payload["detected"], false);
}

// The test owns the next read reply. The server records what reached the wire after vault
// injection. No command can pass on its acknowledgement alone: each needs a second GET.
struct DeviceCloud {
    harness: wrath_adapter_sdk::testing::TestHarness,
    member: PrincipalId,
    ticks: wrath_plugin_host::TickHandle,
    reply: tokio::sync::watch::Sender<String>,
    calls: tokio::sync::mpsc::Receiver<(String, Value)>,
    path: &'static str,
    poll: &'static str,
}

impl DeviceCloud {
    async fn start(
        id: &'static str,
        host: &str,
        path: &'static str,
        poll: &'static str,
        discovery: Value,
    ) -> Self {
        use axum::body::Bytes;
        use axum::http::{Method, Uri};
        use wrath_adapter_vault::OAuthCredential;
        use wrath_plugin_host::manifest::OAUTH_ACCESS;

        let production = load_plugin(&example(id), None).unwrap();
        let rules: Vec<_> = production
            .derived
            .capabilities
            .iter()
            .filter_map(|cap| match cap {
                SandboxCapability::Egress(rule) => Some(rule),
                _ => None,
            })
            .collect();
        assert_eq!(
            rules,
            [&EgressRule::HostPattern {
                hosts: vec![host.into()]
            }]
        );
        let (reply, response) = tokio::sync::watch::channel(discovery.to_string());
        let (record, calls) = tokio::sync::mpsc::channel(16);
        let api = move |method: Method, uri: Uri, headers: HeaderMap, bytes: Bytes| {
            let record = record.clone();
            let response = response.clone();
            async move {
                match id {
                    "august-yale" => {
                        assert_eq!(headers["x-august-access-token"], "test-access");
                        assert_eq!(headers["x-august-api-key"], "test-key");
                        assert_eq!(headers["accept-version"], "0.0.1");
                    }
                    "rachio" => assert_eq!(headers["authorization"], "Bearer test-key"),
                    "schlage" => {
                        assert_eq!(headers["x-api-key"], "test-key");
                        assert_eq!(headers["authorization"], "Bearer test-access");
                    }
                    "tesla" => assert_eq!(headers["authorization"], "Bearer test-access"),
                    _ => unreachable!(),
                }
                let body = if bytes.is_empty() {
                    Value::Null
                } else {
                    assert_eq!(headers["content-type"], "application/json");
                    serde_json::from_slice(&bytes).unwrap()
                };
                record
                    .send((format!("{method} {uri}"), body))
                    .await
                    .unwrap();
                match (method, uri.path()) {
                    (Method::GET, "/1/public/person/info") => json!({"id":"account"}).to_string(),
                    (Method::GET, _) => response.borrow().clone(),
                    _ => "{}".into(),
                }
            }
        };
        async fn token(axum::Form(form): axum::Form<HashMap<String, String>>) -> Json<Value> {
            assert_eq!(form["grant_type"], "refresh_token");
            assert_eq!(form["client_id"], "test-client");
            assert_eq!(form["refresh_token"], "test-initial");
            Json(json!({
                "access_token":"test-access", "refresh_token":"test-rotated", "expires_in":3600
            }))
        }
        let router = Router::new()
            .fallback(api)
            .route("/oauth2/v3/token", post(token));
        let origin = format!("http://127.0.0.1:{}", listen(router).await);
        let base = format!("https://{host}");
        let mut edits = vec![(base.as_str(), origin.as_str())];
        if id == "tesla" {
            edits.push(("https://fleet-auth.prd.vn.cloud.tesla.com", &origin));
        }
        let loaded = load_with(id, &edits);
        let derived = &loaded.derived;
        let broker = if let Some(plan) = &derived.http.oauth {
            assert_eq!(plan.token_url, format!("{origin}/oauth2/v3/token"));
            let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
                VaultStore::in_memory(),
            )));
            assert_eq!(plan.refresh_token.as_deref(), Some("refresh_token"));
            broker
                .oauth()
                .store_credential(
                    derived.principal(),
                    OAUTH_ACCESS,
                    OAuthCredential {
                        token_url: plan.token_url.clone(),
                        token_auth: plan.token_auth,
                        client_id: "test-client".into(),
                        client_secret: None,
                        pkce_bootstrap: None,
                        refresh_token: Some(SecretValue::from_utf8("test-initial")),
                        access_token: SecretValue::new(Vec::new()),
                        allowed_hosts: vec!["127.0.0.1".into()],
                        expires_at: None,
                        scopes: vec![],
                    },
                )
                .unwrap();
            broker
        } else if id == "rachio" {
            vault_broker(id, &[("api_key", "test-key")])
        } else {
            vault_broker(
                id,
                &[("api_key", "test-key"), ("access_token", "test-access")],
            )
        };
        let transport = HostTransport::http(
            broker.clone(),
            derived.adapter_manifest("0.1.0"),
            derived.egress_options(),
        );
        let (adapter, ticks) = PluginAdapter::new(
            derived.clone(),
            "0.1.0",
            loaded.codec,
            Arc::new(transport),
            Arc::new(MemoryKv::new()),
            vec![],
        )
        .unwrap()
        .with_clock(hub::clock())
        .with_manual_ticks();
        let harness = hub::hub();
        harness
            .register_schema(wrath_adapter_sdk::schemas::contact_schema())
            .unwrap();
        harness
            .register_schema(wrath_adapter_sdk::schemas::valve_schema())
            .unwrap();
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        ticks.tick().await;
        if id == "tesla" {
            let stored = broker
                .oauth()
                .load_persisted_bundle(&derived.principal(), OAUTH_ACCESS)
                .unwrap()
                .unwrap();
            assert_eq!(
                stored.refresh_token.as_ref().unwrap().as_str().unwrap(),
                "test-rotated"
            );
        }
        let member = hub::family_member(&harness, &format!("/{id}"));
        Self {
            harness,
            member,
            ticks,
            reply,
            calls,
            path,
            poll,
        }
    }

    fn expect(&mut self, request: &str, body: Value) {
        assert_eq!(self.calls.try_recv().unwrap(), (request.to_owned(), body));
    }

    async fn read(&mut self, reply: Value) {
        self.reply.send_replace(reply.to_string());
        self.ticks.tick().await;
        self.expect(self.poll, Value::Null);
        assert!(self.calls.is_empty());
    }

    async fn fact(&self, schema: &str, expected: Value) {
        let event = self
            .harness
            .next_fact_matching(self.path, hub::schema(schema), WAIT)
            .await
            .unwrap();
        assert_eq!(event.payload, expected);
    }

    async fn command(
        &mut self,
        schema: &str,
        payload: Value,
        request: &str,
        body: Value,
        read_back: Value,
    ) -> Value {
        self.reply.send_replace(read_back.to_string());
        let schema = hub::schema(schema);
        let answer = if schema == hub::schema("switch@1") {
            self.harness
                .request(self.path, schema.clone(), payload)
                .await
                .unwrap()
        } else {
            let pending = self
                .harness
                .assert_ask_required(&self.member, self.path, schema.clone(), payload)
                .await;
            assert!(self.calls.is_empty(), "no write until approved");
            pending.approve().await.unwrap()
        };
        assert_eq!(answer.schema, schema, "{:?}", answer.payload);
        self.expect(request, body);
        self.expect(self.poll, Value::Null);
        assert!(self.calls.is_empty());
        answer.payload
    }

    async fn malformed_poll(&mut self) {
        self.reply.send_replace("{".into());
        self.ticks.tick().await;
        self.expect(self.poll, Value::Null);
        self.ticks.tick().await; // The host backs off for one tick after a parse error.
        self.read(json!({"error":"missing data"})).await;
    }
}

#[tokio::test]
async fn august_yale_reports_doorsense_independently_of_the_bolt() {
    let mut api = DeviceCloud::start(
        "august-yale",
        "api-production.august.com",
        "/august-yale/front",
        "GET /locks/front",
        json!({"front":{"LockName":"Front"}, "../bad":{"LockName":"Invalid"}}),
    )
    .await;
    api.expect("GET /users/locks/mine", Value::Null);
    api.malformed_poll().await;
    api.read(json!({"LockStatus":{"status":"jammed","doorState":"open"}, "battery":0.735}))
        .await;
    api.fact("lock@1", json!({"locked":false, "state":"jammed"}))
        .await;
    api.fact("contact@1", json!({"open":true})).await;
    api.fact("battery@1", json!({"level":74})).await;
    for (locked, state, action) in [(true, "locked", "lock"), (false, "unlocked", "unlock")] {
        let answer = api
            .command(
                "lock@1",
                json!({"locked":locked}),
                &format!("PUT /remoteoperate/front/{action}"),
                Value::Null,
                json!({"LockStatus":{"status":state,"doorState":"closed"}}),
            )
            .await;
        assert_eq!(answer, json!({"locked":locked,"state":state}));
    }
    api.fact("contact@1", json!({"open":false})).await;
}

#[tokio::test]
async fn schlage_updates_only_the_requested_lock() {
    let locks = |state| {
        json!([
            {"deviceId":"other","attributes":{"lockState":1}},
            {"deviceId":"door:a","name":"Door","attributes":{"lockState":state,"batteryLevel":0}}
        ])
    };
    let mut api = DeviceCloud::start(
        "schlage",
        "api.allegion.yonomi.cloud",
        "/schlage/door-a",
        "GET /v1/devices?archetype=lock",
        locks(2),
    )
    .await;
    api.expect(api.poll, Value::Null);
    api.malformed_poll().await;
    api.read(locks(2)).await;
    api.fact("lock@1", json!({"locked":false,"state":"jammed"}))
        .await;
    api.fact("battery@1", json!({"level":0})).await;
    for (locked, value) in [(true, 1), (false, 0)] {
        let answer = api
            .command(
                "lock@1",
                json!({"locked":locked}),
                "PUT /v1/devices/door%3Aa",
                json!({"attributes":{"lockState":value}}),
                locks(value),
            )
            .await;
        assert_eq!(answer["locked"], locked);
    }
}

#[tokio::test]
async fn rachio_shares_the_schedule_and_stops_the_controller() {
    let mut api = DeviceCloud::start(
        "rachio",
        "api.rach.io",
        "/rachio/lawn",
        "GET /1/public/device/garden/current_schedule",
        json!({"id":"account", "devices":[{"id":"garden","on":true,"zones":[
            {"id":"lawn","enabled":true},{"id":"beds","enabled":false}
        ]}]}),
    )
    .await;
    api.expect("GET /1/public/person/info", Value::Null);
    api.expect("GET /1/public/person/account", Value::Null);
    api.malformed_poll().await;
    api.read(json!({})).await;
    api.fact(
        "valve@1",
        json!({
            "active":false, "in_use":false, "on":false, "disabled":false, "valve_type":"irrigation"
        }),
    )
    .await;
    let disabled = api
        .harness
        .next_fact_matching("/rachio/beds", hub::schema("valve@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(disabled.payload["disabled"], true);
    let refused = api
        .harness
        .assert_ask_required(
            &api.member,
            "/rachio/beds",
            hub::schema("valve@1"),
            json!({"active":true}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(refused.payload["code"], "unsupported_capability");
    assert!(api.calls.is_empty());
    for (payload, seconds) in [
        (json!({"active":true}), 600),
        (json!({"active":true,"set_duration":45}), 45),
        (json!({"on":true,"set_duration_secs":3600}), 1800),
    ] {
        let opening = api
            .command(
                "valve@1",
                payload,
                "PUT /1/public/zone/start",
                json!({"id":"lawn","duration":seconds}),
                json!({"deviceId":"garden","zoneId":"lawn"}),
            )
            .await;
        assert_eq!(opening["in_use"], true);
        let closing = api
            .command(
                "valve@1",
                json!({"active":false}),
                "PUT /1/public/device/stop_water",
                json!({"id":"garden"}),
                json!({}),
            )
            .await;
        assert_eq!(closing["active"], false);
    }
}

#[tokio::test]
async fn tesla_uses_fleet_oauth_and_distinguishes_charging_from_door_commands() {
    let poll = concat!(
        "GET /api/1/vehicles/AAAAAAAAAAAAAAAAA/vehicle_data",
        "?endpoints=vehicle_state%3Bcharge_state%3Bclimate_state"
    );
    let mut api = DeviceCloud::start(
        "tesla",
        "fleet-api.prd.na.vn.cloud.tesla.com",
        "/tesla/d-101",
        poll,
        json!({"response":[{"id_s":"101","vin":"AAAAAAAAAAAAAAAAA","display_name":"Vehicle"}]}),
    )
    .await;
    api.expect("GET /api/1/vehicles", Value::Null);
    api.malformed_poll().await;
    let state = |locked, charging| {
        json!({"response":{
            "vehicle_state":{"locked":locked},
            "charge_state":{"charging_state":charging,"battery_level":100},
            "climate_state":{"inside_temp":19.5}
        }})
    };
    api.read(state(false, "Stopped")).await;
    api.fact("lock@1", json!({"locked":false,"state":"unlocked"}))
        .await;
    api.fact("switch@1", json!({"on":false})).await;
    api.fact("battery@1", json!({"level":100})).await;
    api.fact("temperature@1", json!({"celsius":19.5})).await;
    for (schema, key, value, action, after) in [
        (
            "lock@1",
            "locked",
            true,
            "door_lock",
            state(true, "Stopped"),
        ),
        (
            "lock@1",
            "locked",
            false,
            "door_unlock",
            state(false, "Stopped"),
        ),
        (
            "switch@1",
            "on",
            true,
            "charge_start",
            state(false, "Charging"),
        ),
        (
            "switch@1",
            "on",
            false,
            "charge_stop",
            state(false, "Stopped"),
        ),
    ] {
        let request = format!("POST /api/1/vehicles/AAAAAAAAAAAAAAAAA/command/{action}");
        let answer = api
            .command(schema, json!({key:value}), &request, json!({}), after)
            .await;
        assert_eq!(answer[key], value);
    }
}

#[test]
fn incomplete_readings_and_invalid_commands_never_imply_an_action() {
    use wrath_plugin_host::codec::CodecError;

    let ctx = CodecContext {
        now_ms: 0,
        random_seed: 0,
    };
    for (id, dev, reply, name, bad) in [
        (
            "august-yale",
            sample_device("lock", "front", Value::Null),
            json!({"LockStatus":{"status":"unknown","doorState":"ajar"},"battery":-1}),
            "lock",
            json!({"locked":"false"}),
        ),
        (
            "schlage",
            sample_device("lock", "front", Value::Null),
            json!([null, {"deviceId":"front","attributes":{"lockState":3,"batteryLevel":101}}]),
            "lock",
            json!({}),
        ),
        (
            "rachio",
            sample_device(
                "zone",
                "lawn",
                json!({"controller":"garden","enabled":true}),
            ),
            json!({"deviceId":"other","zoneId":"lawn"}),
            "valve",
            json!({"active":true,"set_duration_secs":0}),
        ),
        (
            "tesla",
            sample_device("vehicle", "101", json!({"vin":"AAAAAAAAAAAAAAAAA"})),
            json!({"response":{"charge_state":{"charging_state":"Unknown","battery_level":-1},
                "vehicle_state":{"locked":0},"climate_state":{"inside_temp":null}}}),
            "switch",
            json!({"on":1}),
        ),
    ] {
        let codec = load_plugin(&example(id), None).unwrap().codec;
        assert!(codec.identify(b"null", &ctx).unwrap().is_empty(), "{id}");
        let facts = codec
            .decode_state(&dev, reply.to_string().as_bytes(), &ctx)
            .unwrap();
        assert!(facts.is_empty(), "{id}: {facts:?}");
        let command = Command {
            current: None,
            trait_name: name.into(),
            payload: bad,
        };
        assert!(
            matches!(
                codec.encode_command(&dev, &command, &ctx),
                Err(CodecError::Unsupported)
            ),
            "{id}"
        );
    }
}

#[tokio::test]
async fn bundled_media_server_normalizes_players_and_posts_checked_commands() {
    let source = script_source("media")
        + r#"
        let volume = 35;
        ctx.http.fetch = async r => {
            const row = () => ({id:"tv.1",dialect:"tv",volume,mute:true,power:"paused"});
            if (r.path === "/api/players") return {ok:true,json:()=>[row(), {id:".."}]};
            if (r.path !== "/api/players/tv.1/command" || r.method !== "POST" ||
                r.body.action !== "set_volume" || r.body.volume !== 0.48) throw Error("unexpected write");
            volume = 48;
            return {ok:true,json:row};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("media", &[]),
        json!({"host":"127.0.0.1","path":"/api"}),
    )
    .await;
    let path = "/media/players/tv.1";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await,
        json!({"state":"paused","volume":0.35,"muted":true})
    );
    assert_eq!(
        first_fact(&hub, "/media/status", "media.status@1").await["skipped_players"],
        1
    );
    let reply = hub
        .request(
            path,
            hub::schema("media_player@1"),
            json!({"action":"set_volume","volume":0.48}),
        )
        .await
        .unwrap();
    assert_eq!(reply.payload["volume"], 0.48);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_calendar_unfolds_text_and_keeps_nested_alarms_out() {
    let source = script_source("calendar")
        + r#"
        ctx.http.fetch = async r => {
            if (r.path !== "/feed.ics" || r.headers.Accept !== "text/calendar") throw Error("bad request");
            return { ok:true, text:'BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:holiday\r\nDTSTART;VALUE=DATE:20261225\r\nSUMMARY:One\\, tw\r\n o\r\nBEGIN:VALARM\r\nDESCRIPTION:alarm\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n' };
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("calendar", &[]),
        json!({"host":"127.0.0.1","feed_path":"/feed.ics"}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/calendar/events/holiday", "calendar.event@1").await,
        json!({"uid":"holiday","summary":"One, two","start":"2026-12-25","all_day":true})
    );
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "calendar.feed@1").await["events"],
        1
    );
    hub.shutdown();
}

#[tokio::test]
async fn calendar_fingerprints_unsafe_ids_and_keeps_the_first_duplicate() {
    let source = script_source("calendar")
        + r#"
        const event = summary => "BEGIN:VEVENT\r\nUID:party@example.org\r\nSUMMARY:" + summary +
            "\r\nDTSTART;TZID=\"America/New_York\":20261225T000000\r\nEND:VEVENT\r\n";
        ctx.http.fetch = async () => ({ok:true, text:
            "BEGIN:VCALENDAR\r\n" + event("First") + event("Second") + "END:VCALENDAR\r\n"});
    "#;
    let hub = mount_script(
        &source,
        vault_broker("calendar", &[]),
        json!({"host":"127.0.0.1","feed_path":"/events.ics"}),
    )
    .await;
    let event = first_fact(
        &hub,
        "/calendar/events/partyexample.org-89a1f6286af77561",
        "calendar.event@1",
    )
    .await;
    assert_eq!(event["summary"], "First");
    assert_eq!(event["start_tzid"], "America/New_York");
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "calendar.feed@1").await["events"],
        1
    );
    hub.shutdown();
}

#[tokio::test]
async fn declared_media_players_stay_mounted_when_the_first_snapshot_fails() {
    let source = script_source("media")
        + r#"
        ctx.http.fetch = async () => ({ok:false,status:503});
    "#;
    let hub = mount_script(
        &source,
        vault_broker("media", &[]),
        json!({"host":"127.0.0.1","initial_players":"TV.1, speakers"}),
    )
    .await;
    for id in ["TV.1", "speakers"] {
        let path = format!("/media/players/{id}");
        assert_eq!(
            first_fact(&hub, &path, "availability@1").await["status"],
            "down"
        );
    }
    assert_eq!(
        first_fact(&hub, "/media/status", "media.status@1").await["lifetime_players"],
        2
    );
    hub.shutdown();
}

#[tokio::test]
async fn wiz_bounds_light_readings_and_confirms_the_wire_level() {
    let source = script_source("wiz")
        + r#"
        let state = true, dimming = 150, pending;
        ctx.udp.broadcast = async () => { pending = { result: { mac: "abc", moduleName: "RGB" } }; };
        ctx.udp.send = async ({ bytes }) => {
            const cmd = JSON.parse(bytes);
            if (cmd.method === "setPilot") {
                state = cmd.params.state;
                if (state) dimming = cmd.params.dimming;
                else if ("dimming" in cmd.params) throw Error("expected off");
            } else if (cmd.method === "getPilot") {
                pending = { method:"getPilot", result:{ state, dimming, temp:25000, r:500, g:-1, b:0 } };
            }
        };
        ctx.udp.recv = async () => {
            if (!pending) throw Error("timeout");
            const bytes = new TextEncoder().encode(JSON.stringify(pending));
            pending = null;
            return { host:"127.0.0.1", bytes };
        };
    "#;
    let hub = mount_script(&source, vault_broker("wiz", &[]), json!({})).await;
    let path = "/wiz/light-abc";
    assert_eq!(first_fact(&hub, path, "switch@1").await["on"], true);
    assert_eq!(first_fact(&hub, path, "brightness@1").await["level"], 1);
    assert_eq!(
        first_fact(&hub, path, "color_temp@1").await["kelvin"],
        20000
    );
    assert_eq!(
        first_fact(&hub, path, "color@1").await,
        json!({"hue":0,"saturation":1})
    );
    for (level, expected) in [(0.01, json!(0.1)), (0.0, json!(0))] {
        let reply = hub
            .request(path, hub::schema("brightness@1"), json!({"level":level}))
            .await
            .unwrap();
        assert_eq!(reply.payload, json!({"level":expected}));
    }
    assert_eq!(first_fact(&hub, path, "switch@1").await["on"], false);
    hub.shutdown();
}

#[tokio::test]
async fn shelly_skips_invalid_components_without_losing_valid_measurements() {
    let hub = mock_api("shelly", &[("GET /rpc/Shelly.GetStatus", json!({
        "sys":{"mac":"abc"}, "light:0":{"output":1, "brightness":130, "apower":"err", "aenergy":{"total":4200}},
        "cover:1":{"state":"stopped","current_pos":-1,"apower":1,"aenergy":{"total":-100}},
        "cover:2":{"state":false,"current_pos":45},
    }))], json!({"devices":[{"host":"127.0.0.1","name":"Lights"}]})).await;
    assert_eq!(
        first_fact(&hub, "/shelly/abc-light0", "brightness@1").await["level"],
        1
    );
    assert_eq!(
        first_fact(&hub, "/shelly/abc-light0", "energy@1").await["kwh"],
        4.2
    );
    assert_eq!(
        first_fact(&hub, "/shelly/abc-cover1", "cover@1").await,
        json!({"state":"stopped"})
    );
    assert_eq!(
        first_fact(&hub, "/shelly/abc-cover2", "cover@1").await,
        json!({"position":0.45})
    );
    hub.shutdown();
}

#[tokio::test]
async fn govee_probes_the_sighted_host_without_broadcast_and_bounds_each_reading() {
    let source = script_source("govee")
        + r#"
        let pending, seen = false, on = 0;
        const next = ctx.bus.nextCommand;
        ctx.bus.nextCommand = async wait => {
            if (seen) return next(wait);
            seen = true;
            return {schema:"discovery.found@1", payload:{fingerprint:"device",addresses:["::1","127.0.0.1"]}};
        };
        ctx.udp.broadcast = async () => { throw Error("blocked"); };
        ctx.udp.send = async ({host, bytes}) => {
            if (host !== "127.0.0.1") throw Error("wrong target");
            const {cmd,data} = JSON.parse(bytes).msg;
            if (cmd === "turn") { on = data.value; return; }
            pending = {msg:{cmd,data:cmd === "scan" ? {device:"abc",sku:"lamp"} :
                {onOff:on, brightness:150, colorTemInKelvin:on ? 24000 : 0, color:{r:-1,g:300,b:0}}}};
        };
        ctx.udp.recv = async () => {
            if (!pending) throw Error("timeout");
            const bytes = new TextEncoder().encode(JSON.stringify(pending));
            pending = null;
            return {host:"127.0.0.1", bytes};
        };
    "#;
    let hub = mount_script(&source, vault_broker("govee", &[]), json!({})).await;
    let path = "/govee/lamp-abc";
    assert_eq!(first_fact(&hub, path, "brightness@1").await["level"], 1);
    assert_eq!(
        first_fact(&hub, path, "color@1").await,
        json!({"hue":120,"saturation":1})
    );
    let answer = hub
        .request(path, hub::schema("switch@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload["on"], true);
    assert_eq!(
        first_fact(&hub, path, "color_temp@1").await["kelvin"],
        20000
    );
    hub.shutdown();
}

#[tokio::test]
async fn govee_cloud_mounts_tunable_white_without_rgb() {
    let hub = mock_api("govee-cloud", &[
        ("GET /router/api/v1/user/devices", json!({"data":[{"device":"lamp","sku":"light",
            "capabilities":[{"instance":"brightness"},{"instance":"colorTemperatureK"}]}]})),
        ("POST /router/api/v1/device/state", json!({"payload":{"capabilities":[
            {"instance":"brightness","state":{"value":50}},{"instance":"colorTemperatureK","state":{"value":3000}}]}})),
    ], json!({})).await;
    assert_eq!(
        first_fact(&hub, "/govee-cloud/lamp", "color_temp@1").await["kelvin"],
        3000
    );
    hub.shutdown();
}

#[tokio::test]
async fn notification_paths_are_stable_and_keep_the_display_name() {
    let long = "a".repeat(200);
    let names = [format!("{long} !"), format!("{long} ?")];
    let mut paths = Vec::new();
    for order in [[0, 1], [1, 0]] {
        let source = script_source("notify")
            + r#"
            const mount = ctx.bus.mount;
            ctx.bus.mount = async record => {
                if (record.name === "bad") throw Error("failed mount");
                return mount(record);
            };
        "#;
        let hub = mount_script(
            &source,
            vault_broker("notify", &[]),
            json!({"channels":[
                {"name":"bad","kind":"mock"},
                {"name":names[order[0]],"kind":"mock"}, {"name":names[order[1]],"kind":"mock"}
            ]}),
        )
        .await;
        for index in order {
            let fact = hub
                .next_fact_matching("/notify/channels/**", hub::schema("name@1"), WAIT)
                .await
                .unwrap();
            assert_eq!(fact.payload["name"], names[index]);
            let path = fact.path.as_str();
            assert!(path.rsplit('/').next().unwrap().len() <= 64);
            paths.push(path.to_owned());
        }
        hub.shutdown();
    }
    assert_ne!(paths[0], paths[1]);
    assert_eq!(paths[0], paths[3]);
    assert_eq!(paths[1], paths[2]);
}

#[tokio::test]
async fn tv_media_commands_require_matching_readback_on_both_protocols() {
    let source = script_source("tv")
        + r#"
        let volume = 24, mute = false, title = "One", state = "playing", inputId = "";
        const remote = ["Play", "Pause", "Stop", "Next", "Prev"];
        ctx.http.fetch = async r => {
            const text = value => ({ok:true,text:value});
            const reply = value => ({ok:true,json:()=>({result:[value]})});
            switch (r.path) {
                case "/query/device-info": return text("<device-info><power-mode>PowerOn</power-mode></device-info>");
                case "/query/apps": return text("");
                case "/query/active-app": return text('<app id="'+inputId+'">Source</app>');
                case "/launch/tvinput.hdmi1": inputId = "tvinput.hdmi1"; break;
                case "/query/audio-device": return text("<volume>"+volume+"</volume><mute>"+mute+"</mute>");
                case "/query/media-player":
                    return text('<player state="'+(state==="playing"?"play":state==="paused"?"pause":"stop")+'"><title>'+title+'</title></player>');
                case "/keypress/VolumeUp": volume++; break;
                case "/keypress/VolumeDown": volume--; break;
                case "/keypress/VolumeMute": mute = !mute; break;
                case "/keypress/Back": state = "idle"; break;
                case "/keypress/Play": state = state === "playing" ? "paused" : "playing"; break;
                case "/keypress/Fwd": title = "Two"; break;
                case "/keypress/Rev": title = "One"; break;
                case "/sony/IRCC": {
                    const n = remote.findIndex((_, i) => r.body.includes("<IRCCCode>AAA"+i+"</IRCCCode>"));
                    if (n < 0 || !r.headers.SOAPAction) throw Error("invalid code");
                    if (n < 3) state = ["playing","paused","idle"][n];
                    else title = n === 3 ? "Two" : "One";
                    break;
                }
                default:
                    switch (r.body.method) {
                        case "getPowerStatus": return reply({status:"active"});
                        case "getRemoteControllerInfo": return {ok:true,json:()=>({result:[{},remote.map((name,i)=>({name,value:"AAA"+i}))]})};
                        case "getVolumeInformation": return reply([{target:"speaker",volume,mute}]);
                        case "setAudioVolume": volume = Number(r.body.params[0].volume); return reply({});
                        case "setAudioMute": mute = r.body.params[0].status; return reply({});
                        case "getPlayingContentInfo": return reply({title,state,uri:inputId});
                        case "setPlayContent": inputId = r.body.params[0].uri; return reply({});
                        case "getContentList": return reply([]);
                        default: throw Error("unexpected request");
                    }
            }
            if (r.method !== "POST") throw Error("expected POST");
            return text("");
        };
    "#;
    for brand in ["roku", "bravia"] {
        let hub = mount_script(
            &source,
            vault_broker("tv", &[]),
            json!({"devices":[{"name":"Screen","host":"127.0.0.1","brand":brand}]}),
        )
        .await;
        let path = "/tv/tvs/screen";
        assert_eq!(
            first_fact(&hub, path, "media_player@1").await["volume"],
            0.24
        );
        for payload in [
            json!({"action":"set_volume","volume":0.58}),
            json!({"action":"select_source","source":if brand == "roku" { "tvinput.hdmi1" } else { "extInput:hdmi?port=1" }}),
            json!({"action":"set_volume","volume":0.24}),
            json!({"action":"mute"}),
            json!({"action":"mute"}),
            json!({"action":"unmute"}),
            json!({"action":"next"}),
            json!({"action":"previous"}),
            json!({"action":"pause"}),
            json!({"action":"play"}),
            json!({"action":"stop"}),
        ] {
            let reply = hub
                .request(path, hub::schema("media_player@1"), payload.clone())
                .await
                .unwrap();
            assert_eq!(
                reply.schema,
                hub::schema("media_player@1"),
                "{brand} {payload}: {}",
                reply.payload
            );
        }
        hub.shutdown();
    }
}

#[tokio::test]
async fn bundled_tv_encodes_roku_keypress_and_reports_the_new_app() {
    let source = script_source("tv")
        + r#"
        let app = "Home";
        ctx.http.fetch = async r => {
            if (r.path === "/launch/42" && r.method === "POST") app = "Films";
            const text = {
                "/query/device-info":"<device-info><power-mode>PowerOn</power-mode></device-info>",
                "/query/apps":'<apps><app id="tvinput.hdmi1">HDMI</app></apps>',
                "/query/active-app":'<active-app><app id="42">'+app+'</app></active-app>',
                "/query/media-player":'<player state="pause"/>',
            }[r.path];
            return {ok:!!text || app==="Films",text};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("tv", &[]),
        json!({"devices":[{"name":"Den","brand":"roku","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/tv/tvs/den";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await["app"],
        "Home"
    );
    let state = first_fact(&hub, path, "tv@1").await;
    assert_eq!(state["inputs"][0]["input_name"], "HDMI");
    let unsupported = hub
        .request(
            path,
            hub::schema("media_player@1"),
            json!({"action":"mute"}),
        )
        .await
        .unwrap();
    assert_eq!(unsupported.schema, hub::schema("adapter.error@1"));
    assert_eq!(unsupported.payload["code"], "unsupported_capability");
    let reply = hub
        .request(
            path,
            hub::schema("tv.request@1"),
            json!({"action":"launch_app","app":"42"}),
        )
        .await
        .unwrap();
    assert_eq!(reply.schema, hub::schema("tv@1"));
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await["app"],
        "Films"
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_notify_posts_to_the_default_channel_and_deduplicates_success() {
    let source = script_source("notify")
        + r#"
        let calls = 0;
        ctx.http.fetch = async r => {
            if (++calls !== 1 || r.host!=="127.0.0.1" || r.path!=="/send" || r.method!=="POST" ||
                r.body.topic!=="house" || r.body.message!=="Ready" || r.body.priority!==4) throw Error("bad delivery");
            return {ok:true,status:200,json:()=>({id:"first"})};
        };
    "#;
    let hub = mount_script(&source,vault_broker("notify",&[]),json!({"channels":[{"name":"alerts","kind":"ntfy","topic":"house","url":"http://127.0.0.1/send"}]})).await;
    let path = "/notify/send";
    first_fact(&hub, path, "name@1").await;
    let body = json!({"body":"Ready","priority":"high","dedup_key":"once"});
    for duplicate in [false, true] {
        let result = hub
            .request(path, hub::schema("notify.send.request@1"), body.clone())
            .await
            .unwrap();
        assert_eq!(
            result.schema,
            hub::schema("notify.delivery@1"),
            "{:?}",
            result.payload
        );
        assert_eq!(result.payload["delivered"], true);
        assert_eq!(result.payload["deduplicated"], duplicate);
    }
    hub.shutdown();
}

#[tokio::test]
async fn signed_notification_authenticates_exactly_the_posted_bytes() {
    const KEY: &str = "test signing key";
    async fn receive(headers: HeaderMap, body: axum::body::Bytes) -> StatusCode {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(KEY.as_bytes()).unwrap();
        mac.update(headers["x-wrath-timestamp"].as_bytes());
        mac.update(b".");
        mac.update(&body);
        let expected = format!("sha256={:x}", mac.finalize().into_bytes());
        assert_eq!(headers["x-wrath-signature"], expected);
        assert_eq!(headers["x-wrath-channel"], "door");
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["body"], "Open");
        assert!(!event.to_string().contains(KEY));
        StatusCode::NO_CONTENT
    }
    let port = listen(Router::new().route("/event", post(receive))).await;
    let source = script_source("notify").replacen("port: 80", &format!("port: {port}"), 1);
    let broker = vault_broker("notify", &[]);
    broker
        .store()
        .put(SecretEntry::new(
            PrincipalId::new("/adapters/notify").unwrap(),
            "secret",
            vec!["127.0.0.1".to_owned()],
            SecretKind::HmacSigningKey,
            SecretValue::from_utf8(KEY),
            None,
        ))
        .unwrap();
    let hub = mount_script(&source,broker,json!({"channels":[{"name":"door","kind":"webhook","url":format!("http://127.0.0.1:{port}/event")}]})).await;
    first_fact(&hub, "/notify/send", "name@1").await;
    let result = hub
        .request(
            "/notify/channels/door",
            hub::schema("notify.send.request@1"),
            json!({"body":"Open"}),
        )
        .await
        .unwrap();
    assert_eq!(result.payload["status_code"], 204, "{:?}", result.payload);
    hub.shutdown();
}

#[tokio::test]
async fn sony_tv_reports_speaker_volume_and_refuses_ambiguous_writes() {
    let source = script_source("tv")
        + r#"
        let volume = 24;
        ctx.http.fetch = async r => {
            if (r.method !== "POST" || r.body.version !== "1.0") throw Error("bad protocol");
            const reply = value => ({ok:true,json:()=>({result:[value]})});
            switch (r.path + "/" + r.body.method) {
                case "/sony/system/getPowerStatus": return reply({status:"active"});
                case "/sony/audio/getVolumeInformation": return reply([{target:"speaker", volume, mute:false}]);
                case "/sony/avContent/getContentList": return reply([]);
                case "/sony/audio/setAudioVolume":
                    if (r.body.params[0].volume !== "58") throw Error("wrong volume");
                    volume = 58;
                    return reply({});
                default: throw Error("unexpected request");
            }
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("tv", &[]),
        json!({"devices":[{"name":"Office","id":"Office.TV_1","host":"127.0.0.1","brand":"bravia"}]}),
    )
    .await;
    let path = "/tv/tvs/Office.TV_1";
    assert_eq!(first_fact(&hub, path, "tv@1").await["level"], 0.24);
    let reply = hub
        .request(
            path,
            hub::schema("tv.request@1"),
            json!({"action":"set_volume","level":0.58,"on":false}),
        )
        .await
        .unwrap();
    assert_eq!(reply.schema, hub::schema("adapter.error@1"));
    let reply = hub
        .request(path, hub::schema("tv.request@1"), json!({"level":0.58}))
        .await
        .unwrap();
    assert_eq!(reply.payload["level"], 0.58);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_frigate_publishes_only_the_camera_locator() {
    let source = script_source("frigate")
        + r#"
    ctx.http.fetch = async r => {
        if (r.path === "/api/config") return {ok:true,json:()=>({cameras:{porch:{friendly_name:"Front Door"},side:{friendly_name:"Front Door"}}})};
        if (r.path === "/api/stats") return {ok:true,json:()=>({cameras:{porch:{detection_fps:2}}})};
        if (!r.path.startsWith("/api/events?after=")) throw Error("bad path");
        return {ok:true,json:()=>[]};
    };"#;
    let hub = mount_script(
        &source,
        vault_broker("frigate", &[]),
        json!({"devices":[{"host":"127.0.0.1","backend":"frigate"}]}),
    )
    .await;
    let fact = first_fact(&hub, "/frigate/cameras/front-door", "camera.snapshot@1").await;
    assert_eq!(fact["path"], "/api/porch/latest.jpg");
    assert_eq!(fact["detecting"], true);
    let side = first_fact(&hub, "/frigate/cameras/front-door-side-1", "camera.snapshot@1").await;
    assert_eq!(side["path"], "/api/side/latest.jpg");
    assert_eq!(
        first_fact(&hub, "/frigate/source", "availability@1").await["status"],
        "up"
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_unifi_reads_clients_and_protect() {
    let source = script_source("unifi")
        + r#"
    ctx.http.fetch=async r=>{
        if (r.path==="/proxy/network/api/s/default/stat/sta") return {ok:true,json:()=>({meta:{rc:"ok"},data:[{mac:"AA-BB-CC-DD-EE-FF"}]})};
        if (r.path!=="/proxy/protect/api/bootstrap") throw Error("unexpected request");
        return {ok:true,json:()=>({cameras:[{id:"abc",name:"Path",state:1,isMotionDetected:true}]})};
    };"#;
    let hub=mount_script(&source,vault_broker("unifi",&[]),json!({"host":"127.0.0.1","integration_api":false,"join_confirm_ms":0,"tracked_clients":[{"person":"resident","mac":"aa:bb:cc:dd:ee:ff"}]})).await;
    assert_eq!(
        first_fact(&hub, "/unifi/presence/resident", "presence@1").await["state"],
        "home"
    );
    assert_eq!(
        first_fact(&hub, "/unifi/cameras/path", "camera.status@1").await["online"],
        true
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_sonos_encodes_soap_and_reads_back_volume() {
    let source = script_source("sonos")
        + r#"
    let volume=35;
    ctx.http.fetch=async r=>{
        if(r.method!=="POST" || !r.body.includes("<InstanceID>0</InstanceID>")) throw Error("bad SOAP");
        if(r.headers.SOAPACTION.endsWith('#SetVolume"') && r.path==="/MediaRenderer/RenderingControl/Control" &&
          r.body.includes("<DesiredVolume>48</DesiredVolume>")) volume=48;
        return {ok:true,text:"<CurrentTransportState>PAUSED_PLAYBACK</CurrentTransportState><CurrentVolume>"+volume+"</CurrentVolume><CurrentMute>0</CurrentMute>"};
    };"#;
    let hub = mount_script(
        &source,
        vault_broker("sonos", &[]),
        json!({"devices":[{"host":"127.0.0.1","speaker_id":"RINCON_1"}]}),
    )
    .await;
    let path = "/sonos/speakers/RINCON_1";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await,
        json!({"state":"paused","volume":0.35,"muted":false})
    );
    let reply = hub
        .request(
            path,
            hub::schema("media_player@1"),
            json!({"action":"set_volume","volume":0.48}),
        )
        .await
        .unwrap();
    assert_eq!(reply.payload["volume"], 0.48);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_bambu_requests_full_report_and_merges_deltas() {
    let source = script_source("bambu")
        + r#"
    let step=0;
    ctx.stream={ open:async()=>{},write:async p=>{if(p.pushing.command==="pushall" && p.pushing.sequence_id==="1") step=1;},
      read:async()=>{if(step===1){step++;return {print:{gcode_state:"RUNNING",mc_percent:12}};}
        if(step===2){step++;return {print:{bed_temper:41,layer_num:7}};}
        await ctx.clock.sleep(1000);return null;}};
    "#;
    let hub = mount_script(
        &source,
        vault_broker("bambu", &[]),
        json!({"devices":[{"host":"127.0.0.1","serial":"01SN","name":"Printer"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/bambu/01sn/bed-temperature", "temperature@1").await["celsius"],
        41
    );
    let job = first_fact(&hub, "/bambu/01sn/printer", "printer3d@1").await;
    assert_eq!(job["state"], "printing");
    assert_eq!(job["progress_percent"], 12);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_ev_checks_limits_and_normalizes_meter_units() {
    let source = script_source("ev")
        + r#"
    ctx.http.fetch=async r=>{
        if(r.path!=="/status") throw Error("unexpected path");
        return {ok:true,json:()=>({state:3,amp:12500,voltage:230,session_energy:1530,total_energy:70})};
    };
    const limit=amps=>command({trait:"ev_charger",payload:{max_amps:amps}},{max_amps:32});
    let refused=false;
    try{limit(33);}catch{refused=true;}
    if(!refused || limit(16).amps!==16) throw Error("limit");
    "#;
    let hub = mount_script(
        &source,
        vault_broker("ev", &[]),
        json!({"devices":[{"host":"127.0.0.1","name":"Charger"}]}),
    )
    .await;
    let state = first_fact(&hub, "/ev/charger/1", "ev_charger@1").await;
    assert_eq!(state["session_kwh"], 1.53);
    assert_eq!(state["current_amps"], 12.5);
    assert_eq!(
        first_fact(&hub, "/ev/charger/1/power", "power@1").await["watts"],
        2875
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_ocpp_replies_to_calls_and_keeps_connector_state() {
    let source = script_source("ev")
        + r#"
        const frames=[
           [2,"boot","BootNotification",{}],
           [2,"tx","StartTransaction",{connectorId:2}],
           [2,"meter","MeterValues",{connectorId:2,meterValue:[{sampledValue:[
                {measurand:"Power.Active.Import",value:"7.2",unit:"kW"},
                {value:"12500",unit:"Wh"}
           ]}]}]
        ];
        let index=0;
        ctx.stream={open:async()=>{}, read:async()=>{
            if(index<frames.length)return frames[index];
            await ctx.clock.sleep(2000);
        }, write:async msg=>{
            if(msg[0]!==3 || msg[1]!==frames[index][1])throw Error("invalid response");
            if(index===0 && msg[2].interval!==45)throw Error("heartbeat");
            if(index===1 && msg[2].transactionId!==1)throw Error("transaction");
            index++;
        }};
    "#;
    let hub = mount_script(
        &source,
        vault_broker("ev", &[]),
        json!({"devices":[{"transport":"ocpp","heartbeat_interval_secs":45}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/ev/charger/2", "ev_charger@1").await["transaction_active"],
        true
    );
    assert_eq!(
        first_fact(&hub, "/ev/charger/2/power", "power@1").await["watts"],
        7200
    );
    assert_eq!(
        first_fact(&hub, "/ev/charger/2/energy", "energy@1").await["kwh"],
        12.5
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_reolink_binds_stills_to_the_configured_channel() {
    let source = script_source("frigate")
        + r#"
        ctx.http.fetch=async r=>{
            if(r.method!=="POST" || r.path!=="/cgi-bin/api.cgi?cmd=GetDevInfo&channel=2" ||
                r.body[1].param.channel!==2)throw Error("unexpected poll");
            return {ok:true,json:()=>[
                {cmd:"GetDevInfo",code:0,value:{DevInfo:{name:"Porch"}}},
                {cmd:"GetEvents",code:0,value:{visitor:{alarm_state:1},ai:{people:{alarm_state:1}}}}
            ]};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("frigate", &[]),
        json!({"devices":[{"backend":"reolink","channel":2,"authenticated":true}]}),
    )
    .await;
    let path = "/frigate/cameras/porch";
    let ring = first_fact(&hub, path, "doorbell.ring@1").await;
    assert!(ring["ring_id"].is_string());
    assert_eq!(
        first_fact(&hub, path, "detection@1").await["kind"],
        "person"
    );
    let still = first_fact(&hub, path, "camera.snapshot@1").await;
    assert_eq!(still["requires_auth"], true);
    assert_eq!(still["query"], json!(["cmd=Snap", "channel=2"]));
    hub.shutdown();
}
