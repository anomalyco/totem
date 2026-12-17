//! Apple Home setup, discovery and control through a paired HAP controller.
//! The controller reads the actual accessory database and writes to the IDs
//! it received. Device codecs handle the requests that pass the hub's policy.
//!
//! The bridge's port is chosen in the form. When another program already holds it, the add
//! answers at once that the integration is not working and why, instead of "running" followed
//! by a quiet switch to retrying a few seconds later.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use wrath_adapter_aladdin::codec::door_status_to_cover;
use wrath_adapter_homekit::{
    hap_uuid as hap, server::DEFAULT_UNMAPPED_REFRESH_COOLDOWN, ControllerIdentity, HapControllerClient,
    HomeKitBridgeAdapter, HomeKitBridgeConfig, InMemoryAdvertiser, InMemoryPairingStore, PairingStore,
};
use wrath_adapter_hue::{
    clip,
    pure_codec::{HueEffect, HueFact, HueInput, HueReducer},
};
use wrath_adapter_insteon::{brightness_to_insteon, insteon_to_brightness, DeviceCategory, InsteonAddress};
use wrath_adapter_lutron::leap::LeapMessage;
use wrath_adapter_lutron::pure_codec::{LutronEffect, LutronFact, LutronInput, LutronReducer};
use wrath_adapter_nest::{
    codec::slot_key, DeviceKind, NestCodec, NestEffect, NestInput, NestState, SdmCommand, ThermostatMode,
};
use wrath_adapter_sdk::{
    names,
    pure::SchemaTag,
    schemas::{self, BrightnessState, ColorTempState, SwitchState},
};
use wrath_core::{
    safety::{ActionGate, PolicyRefusal},
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantApprovalPayload, GrantAskPayload,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter,
    SchemaName, SchemaPattern, SubscriberClass, Subscription, Supervisor, ThingId,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_apple_home_0123456789";
const VAULT_PASSPHRASE: &str = "wrath-e2e-apple-home-vault";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-apple-home-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env(name: &str) -> Option<String> {
    match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    }
}

/// A hub with its own parts only.
fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "apple-home-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, env).expect("fixture config")
}

#[tokio::test]
async fn managed_bridge_creates_and_migrates_the_same_pairing_file() {
    let dir = TempDir::new();
    let path = dir.0.join("integrations/homekit.toml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, r#"
        [homekit]
        enabled = true
        bind_addr = "127.0.0.1:0"
        advertise_mdns = false
    "#).unwrap();
    let mut plain = config(&dir.0);
    plain.vault = None;
    let hub = DaemonRuntime::start(plain).await.unwrap();
    let file = dir.0.join("homekit-pairings.json");
    assert!(file.is_file(), "{:?}", hub.integrations());
    hub.shutdown().await.unwrap();
    let original: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let pairing_id = original["pairing_id"].as_str().unwrap();

    let hub = DaemonRuntime::start(config(&dir.0)).await.unwrap();
    assert!(!file.exists(), "{:?}", hub.integrations());
    let vault = hub.vault_store().unwrap();
    let entry = vault.get(&homekit(), wrath_adapter_homekit::BRIDGE_PAIRINGS_SECRET_NAME)
        .unwrap().expect("pairings migrated");
    let migrated: Value = serde_json::from_slice(entry.value.as_bytes()).unwrap();
    assert_eq!(migrated["pairing_id"], pairing_id);
    hub.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_apple_home_on_a_port_in_use_says_so_at_once() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(config(&dir.0)).await.expect("hub starts");
    // Another program holds the port the form asks for.
    let holder = std::net::TcpListener::bind("127.0.0.1:0").expect("hold a port");
    let port = holder.local_addr().expect("held port").port();

    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/integrations/homekit", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "values": { "port": port, "listen_address": "127.0.0.1" } }))
        .send()
        .await
        .expect("add request");
    let status = response.status();
    let body: Value = response.json().await.expect("JSON body");
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let integration = &body["integration"];
    assert_eq!(integration["state"], json!("retrying"), "{body}");
    let message = integration["message"].as_str().unwrap_or_default();
    assert!(message.contains("already in use"), "{body}");

    // Nothing was paired or created for a bridge that never listened.
    assert!(
        !dir.0.join("homekit-pairings.json").exists(),
        "no pairing file for a bridge that could not listen"
    );
    drop(holder);
    daemon.shutdown().await.expect("hub stops");
}

const SINK: &str = "/home/lutron/kitchen/sink_light";
const DIMMER: &str = "/home/lutron/kitchen/pendant";
const LAMP: &str = "/home/hue/rooms/bedroom/lamp";
const NEST: &str = "/home/nest/thermostat/0";
const GARAGE: &str = "/home/aladdin/doors/bay-1";

fn homekit() -> PrincipalId {
    PrincipalId::new("/adapters/homekit").unwrap()
}

// Keep the protocol codecs in this task. Only the device transports are
// simulated; the bridge uses its normal principal, grants and paired session.
fn owner(path: &str) -> PrincipalId {
    let integration = path.strip_prefix("/home/").unwrap().split('/').next().unwrap();
    PrincipalId::new(format!("/adapters/{integration}")).unwrap()
}

struct Bridge {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    store: Arc<InMemoryPairingStore>,
    home: HapControllerClient,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

impl Bridge {
    async fn start() -> Self {
        let code = wrath_daemon::homekit_setup::generate_setup_code().unwrap();
        let store = Arc::new(InMemoryPairingStore::with_random_id(code).unwrap());
        Self::boot(store, ControllerIdentity::generate(b"controller")).await
    }

    async fn boot(store: Arc<InMemoryPairingStore>, identity: ControllerIdentity) -> Self {
        let bus = EventBus::new("apple-home");
        // The daemon's policy and the SDK's canonical wrath-traits descriptors.
        schemas::install_home_safety(&bus);
        bus.grants().set_policy_active(true);
        for schema in schemas::common_schemas()
            .into_iter()
            .chain([names::name_schema()])
        {
            bus.schemas().register(schema).unwrap();
        }
        let supervisor = Supervisor::new(bus.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = HomeKitBridgeConfig {
            // Two discovery batches must fit comfortably inside the cooldown test.
            discovery_quiet_window: Duration::from_millis(25),
            scope: PathGlob::new("/home/**").unwrap(),
            ..Default::default()
        };
        assert!(!config.allow_critical_control);
        let adapter = HomeKitBridgeAdapter::with_listener(
            listener,
            config,
            store.clone(),
            Arc::new(InMemoryAdvertiser::new()),
        )
        .unwrap();
        supervisor.start_root_adapter(Arc::new(adapter)).unwrap();

        let mut home = HapControllerClient::connect(addr, identity).await.unwrap();
        if !store.is_paired() {
            home.pair_setup(&store.setup_code()).await.unwrap();
        }
        home.pair_verify().await.unwrap();
        Self { bus, supervisor, store, home }
    }

    fn grant(&self, who: PrincipalId, action: BusAction, target: GrantTarget) {
        self.bus
            .grants()
            .add_grant(Grant::new(
                who,
                action,
                target,
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }

    fn mount(&self, path: &str, emitted: Vec<SchemaName>, accepted: Vec<SchemaName>) -> ThingId {
        let adapter = owner(path);
        self.bus.grants().register_principal(
            adapter.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );
        let id = self
            .bus
            .paths()
            .register_owned(Path::new(path).unwrap(), emitted, accepted, adapter.clone())
            .unwrap();
        for action in [BusAction::Emit, BusAction::Receive] {
            self.grant(adapter.clone(), action, GrantTarget::Thing(id));
        }
        id
    }

    fn id(&self, path: &str) -> ThingId {
        self.bus.paths().resolve(&Path::new(path).unwrap()).unwrap()
    }

    fn fact(&self, path: &str, schema: SchemaName, payload: Value) {
        self.bus
            .emit(Event::fact(
                self.id(path),
                Path::new(path).unwrap(),
                schema,
                payload,
                owner(path),
                Origin::Adapter,
            ))
            .unwrap();
    }

    async fn wait_for_change(&self, generation: u32) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while self.store.bridge_identity().config_number == generation {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("bridge did not publish the topology change");
    }

    async fn accessories(&mut self) -> Value {
        let (status, body) = self.home.get_accessories().await.unwrap();
        assert_eq!(status, 200, "{body}");
        body
    }

    fn accessory<'a>(&self, db: &'a Value, path: &str) -> &'a Value {
        let aid = self.store.load_aid_assignments()[&self.id(path)];
        db["accessories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["aid"] == aid)
            .unwrap_or_else(|| panic!("missing {path} in {db}"))
    }

    fn subscribe(&self, who: PrincipalId, target: GrantTarget, schema: SchemaPattern) -> Subscription {
        self.bus.subscribe(Route::new(
            who,
            SubscriberClass::Standard,
            RouteFilter::new(target, schema).with_retained(false),
            DeliveryClass::Latest { capacity: 16 },
        ))
    }

    // Answer only after the real device codec accepts the request. Each PUT must
    // produce exactly one correlated bus request per characteristic.
    async fn put(
        &mut self,
        db: &Value,
        path: &str,
        writes: &[(&str, Value)],
        mut handle: impl FnMut(&Event) -> Value,
    ) {
        let requests = self.subscribe(owner(path), GrantTarget::Thing(self.id(path)), SchemaPattern::Any);
        let body = write_body(self.accessory(db, path), writes);
        let send = async {
            let (status, response) = self.home.put_characteristics(&body).await.unwrap();
            assert_eq!(status, 204, "{path} {body}: {response:?}");
        };
        let receive = async {
            for _ in writes {
                let request = loop {
                    let event = requests.recv().await.unwrap().event;
                    if matches!(event.kind, EventKind::Request { .. }) {
                        break event;
                    }
                };
                assert_eq!(request.emitter, homekit());
                assert_eq!(request.provenance().origin, Origin::Adapter);
                assert_eq!(request.path.as_str(), path);
                let reply = handle(&request);
                self.bus
                    .emit(Event::response_to(
                        &request,
                        request.schema.clone(),
                        reply,
                        owner(path),
                        Origin::Adapter,
                    ))
                    .unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(send, receive) })
            .await
            .unwrap_or_else(|_| panic!("missing request or reply for {path} {body}"));
    }
}

fn characteristic<'a>(accessory: &'a Value, kind: &str) -> &'a Value {
    let uuid = hap::full_uuid(kind);
    accessory["services"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["characteristics"].as_array().unwrap())
        .find(|c| c["type"] == uuid)
        .unwrap_or_else(|| panic!("missing {kind} on {accessory}"))
}

fn write_body(accessory: &Value, writes: &[(&str, Value)]) -> Value {
    let items: Vec<_> = writes.iter().map(|(kind, value)| {
        json!({"aid":accessory["aid"], "iid":characteristic(accessory, kind)["iid"], "value":value})
    }).collect();
    json!({"characteristics":items})
}

fn mount_sink(bridge: &Bridge) -> LutronReducer {
    let mut lutron = LutronReducer::new("/home/lutron/kitchen", true);
    lutron.reduce(LutronInput::Topology {
        areas: Default::default(),
        devices: Default::default(),
        occupancy_groups: Default::default(),
        zones: serde_json::from_value(json!({"Zones":[
            {"href":"/zone/1","Name":"Sink Light","ControlType":"Switched"},
            {"href":"/zone/2","Name":"Pendant","ControlType":"Dimmed"}
        ]}))
        .unwrap(),
    });
    let effects = lutron.reduce(LutronInput::ZoneStatusBody {
        body: Some(json!({"ZoneStatus":{"Zone":{"href":"/zone/1"},"Level":0}})),
    });
    let [LutronEffect::EmitFact {
        path,
        fact: LutronFact::Switch(state),
    }] = effects.as_slice()
    else {
        panic!("expected a switch-only zone: {effects:?}");
    };
    assert_eq!(path, SINK);
    bridge.mount(
        path,
        vec![schemas::switch(), names::name()],
        vec![schemas::switch()],
    );
    bridge.fact(path, schemas::switch(), json!(state));
    lutron
}

fn mount_lamp(bridge: &Bridge) -> HueReducer {
    let mut hue = HueReducer::new("/home/hue");
    let effects = hue.reduce(HueInput::Discovered {
        devices: serde_json::from_value(json!([{"id":"bulb","metadata":{"name":"Lamp"},
            "services":[{"rid":"lamp","rtype":"light"}]}]))
        .unwrap(),
        rooms: serde_json::from_value(json!([{"id":"room","metadata":{"name":"Bedroom"},
            "children":[{"rid":"bulb","rtype":"device"}]}]))
        .unwrap(),
        lights: serde_json::from_value(json!([{"id":"lamp","owner":{"rid":"bulb","rtype":"device"},
            "metadata":{"name":"Lamp"},"on":{"on":true},"dimming":{"brightness":10.0},
            "color_temperature":{"mirek":455,"mirek_valid":true}}]))
        .unwrap(),
    });
    assert_eq!(hue.state().light_path("lamp"), Some(LAMP));
    let traits = vec![schemas::switch(), schemas::brightness(), schemas::color_temp()];
    bridge.mount(LAMP, traits.iter().cloned().chain([names::name()]).collect(), traits);
    for effect in effects {
        let HueEffect::EmitFact { path, fact } = effect else {
            continue;
        };
        if path != LAMP {
            continue;
        }
        match fact {
            HueFact::Switch(s) => bridge.fact(LAMP, schemas::switch(), json!(s)),
            HueFact::Brightness(b) => bridge.fact(LAMP, schemas::brightness(), json!(b)),
            HueFact::ColorTemp(c) => {
                // A report in kelvin only must round to the same CLIP mirek.
                let report = ColorTempState {
                    kelvin: 2200,
                    mireds: None,
                };
                let (mirek, _) = clip::color_temp_to_mirek(&report, Default::default()).unwrap();
                assert_eq!(Some(mirek), c.mireds);
                bridge.fact(LAMP, schemas::color_temp(), json!(report));
            }
            _ => {}
        }
    }
    hue
}

fn mount_nest(bridge: &Bridge, codec: &NestCodec) -> (NestState, Value) {
    let body = serde_json::to_vec(&json!({"devices":[{
        "name":"enterprises/example-project/devices/thermostat",
        "type":"sdm.devices.types.THERMOSTAT",
        "traits":{
            "sdm.devices.traits.Info":{"customName":"Hallway Thermostat"},
            "sdm.devices.traits.ThermostatHvac":{"status":"COOLING"},
            "sdm.devices.traits.ThermostatMode":{"mode":"COOL"},
            "sdm.devices.traits.ThermostatTemperatureSetpoint":{"heatCelsius":19.0,"coolCelsius":22.8},
            "sdm.devices.traits.Temperature":{"ambientTemperatureCelsius":20.16},
            "sdm.devices.traits.Humidity":{"ambientHumidityPercent":51}
        }
    }]}))
    .unwrap();
    let (state, effects) = codec.reduce(&NestState::default(), NestInput::Devices { body });
    let mut name = None;
    let schemas = |tags: Vec<SchemaTag>| {
        tags.into_iter()
            .map(|tag| SchemaName::parse(tag.as_str()).unwrap())
            .collect()
    };
    for effect in effects {
        match effect {
            NestEffect::MountThing {
                key,
                emitted,
                accepted,
            } => {
                assert_eq!(format!("/home/nest/{}", key.as_str()), NEST);
                bridge.mount(NEST, schemas(emitted), schemas(accepted));
            }
            NestEffect::EmitFact { schema, payload, .. } if schema.as_str() == names::NAME_SCHEMA => {
                // Deliver the label separately so it cannot trigger early discovery.
                name = Some(payload);
            }
            NestEffect::EmitFact { schema, payload, .. } => {
                bridge.fact(NEST, SchemaName::parse(schema.as_str()).unwrap(), payload);
            }
            other => panic!("unexpected Nest discovery effect: {other:?}"),
        }
    }
    (state, name.expect("Nest name fact"))
}

fn assert_thermostat(accessory: &Value, name: &str) {
    for (kind, expected) in [
        (hap::NAME, json!(name)),
        (hap::TARGET_HEATING_COOLING_STATE, json!(2)),
        (hap::CURRENT_HEATING_COOLING_STATE, json!(2)),
        (hap::CURRENT_TEMPERATURE, json!(20.16)),
        (hap::TARGET_TEMPERATURE, json!(22.8)),
        (hap::CURRENT_RELATIVE_HUMIDITY, json!(51.0)),
    ] {
        assert_eq!(characteristic(accessory, kind)["value"], expected, "{kind}");
    }
}

#[tokio::test]
async fn first_accessories_read_hydrates_devices_mounted_during_discovery_cooldown() {
    let mut bridge = Bridge::start().await;
    assert!(bridge.store.load_aid_assignments().is_empty());
    let start = tokio::time::Instant::now();
    let generation = bridge.store.bridge_identity().config_number;
    mount_sink(&bridge);
    // Only the switch observer can have triggered discovery. Apply the name
    // before mounting anything else: a label change also forces a refresh.
    bridge.wait_for_change(generation).await;
    let generation = bridge.store.bridge_identity().config_number;
    bridge.fact(SINK, names::name(), names::name_payload("Kitchen Sink Light"));
    bridge.wait_for_change(generation).await;

    let (_, name) = mount_nest(&bridge, &NestCodec::new("example-project").unwrap());
    mount_lamp(&bridge);
    assert!(start.elapsed() < DEFAULT_UNMAPPED_REFRESH_COOLDOWN / 2);
    // Drain the observers during the cooldown. The GET must hydrate both
    // accessories from events delivered before they had an accessory ID.
    tokio::time::pause();
    tokio::time::sleep(Duration::from_millis(10)).await;
    tokio::time::resume();
    assert!(start.elapsed() < DEFAULT_UNMAPPED_REFRESH_COOLDOWN);
    let assignments = bridge.store.load_aid_assignments();
    assert_eq!(assignments.len(), 1);
    assert!(assignments.contains_key(&bridge.id(SINK)));
    let db = bridge.accessories().await;
    assert_thermostat(bridge.accessory(&db, NEST), "Thermostat");
    let lamp = bridge.accessory(&db, LAMP);
    assert_eq!(characteristic(lamp, hap::ON)["value"], true);
    assert_eq!(characteristic(lamp, hap::BRIGHTNESS)["value"], 10);
    let color = characteristic(lamp, hap::COLOR_TEMPERATURE);
    assert_eq!(color["format"], "int");
    assert_eq!(color["value"], 455);

    // A second read after the retained Nest name arrives must keep the live values.
    let generation = bridge.store.bridge_identity().config_number;
    bridge.fact(NEST, names::name(), name);
    bridge.wait_for_change(generation).await;
    let db = bridge.accessories().await;
    assert_thermostat(bridge.accessory(&db, NEST), "Hallway Thermostat");
    let sink = bridge.accessory(&db, SINK);
    assert_eq!(characteristic(sink, hap::NAME)["value"], "Kitchen Sink Light");
    let services = sink["services"].as_array().unwrap();
    assert!(services.iter().any(|s| s["type"] == hap::full_uuid("43")));
    assert!(!services.iter().any(|s| s["type"] == hap::full_uuid("49")));
}

// Keep the wire schema (including all AIDs, primary services and IIDs) and labels.
fn accessory_schema(mut db: Value) -> Value {
    for accessory in db["accessories"].as_array_mut().unwrap() {
        for service in accessory["services"].as_array_mut().unwrap() {
            if service["type"] != hap::full_uuid(hap::ACCESSORY_INFORMATION) {
                for ch in service["characteristics"].as_array_mut().unwrap() {
                    ch.as_object_mut().unwrap().remove("value");
                }
            }
        }
    }
    db
}

#[tokio::test]
async fn staggered_restart_keeps_the_paired_accessory_database() {
    let codec = NestCodec::new("example-project").unwrap();
    let mount = |bridge: &Bridge, path: &str| match path {
        SINK => { mount_sink(bridge); names::name_payload("Kitchen Sink Light") }
        LAMP => { mount_lamp(bridge); names::name_payload("Reading Lamp") }
        NEST => mount_nest(bridge, &codec).1,
        _ => unreachable!(),
    };
    let mut first = Bridge::start().await;
    let store = first.store.clone();
    let before = store.bridge_identity().config_number;
    for path in [SINK, LAMP, NEST] {
        let label = mount(&first, path);
        first.fact(path, names::name(), label);
    }
    first.wait_for_change(before).await;
    let db = first.accessories().await;
    assert_eq!(db["accessories"].as_array().unwrap().len(), 4);
    let lamp = first.accessory(&db, LAMP);
    assert_eq!(characteristic(lamp, hap::NAME)["value"], "Reading Lamp");
    let id = format!("{}.{}", lamp["aid"], characteristic(lamp, hap::ON)["iid"]);
    let write = write_body(lamp, &[(hap::ON, json!(false))]);
    let schema = accessory_schema(db);
    let generation = store.bridge_identity().config_number;
    let identity = first.home.identity().clone();
    let known = first.bus.paths().known_identities();
    drop(first);

    let mut bridge = Bridge::boot(store.clone(), identity).await;
    // Replay the daemon's identity journal without mounting anything.
    for (path, known) in known {
        bridge.bus.paths().remember(path, known);
    }
    assert_eq!(accessory_schema(bridge.accessories().await), schema);
    assert_eq!(store.bridge_identity().config_number, generation);
    let (status, body) = bridge.home.get_characteristics(&id).await.unwrap();
    assert_eq!(status, 207);
    assert_eq!(body["characteristics"][0]["status"], -70402);
    let put = bridge.home.put_characteristics(&write);
    let (status, body) = tokio::time::timeout(Duration::from_secs(1), put).await.unwrap().unwrap();
    assert_eq!(status, 207);
    assert_eq!(body.unwrap()["characteristics"][0]["status"], -70402);

    for path in [LAMP, NEST, SINK] {
        let label = mount(&bridge, path);
        assert_eq!(accessory_schema(bridge.accessories().await), schema);
        bridge.fact(path, names::name(), label);
        assert_eq!(accessory_schema(bridge.accessories().await), schema);
        assert_eq!(store.bridge_identity().config_number, generation);
    }
    let (status, body) = bridge.home.get_characteristics(&id).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body["characteristics"][0]["value"], true);
    bridge.put(&schema, LAMP, &[(hap::ON, json!(false))], |req| req.payload.clone()).await;
    let (_, body) = bridge.home.get_characteristics(&id).await.unwrap();
    assert_eq!(body["characteristics"][0]["value"], false);
    assert_eq!(store.bridge_identity().config_number, generation);
}

fn hue_reply(hue: &mut HueReducer, input: HueInput, expected: clip::ClipLightUpdate) -> Value {
    let effects = hue.reduce(input);
    let [HueEffect::PutClip {
        resource_id, update, ..
    }, HueEffect::Confirmed { fact }] = effects.as_slice()
    else {
        panic!("Hue did not accept the write: {effects:?}");
    };
    assert_eq!(resource_id, "lamp");
    assert_eq!(*update, expected);
    match fact {
        HueFact::Brightness(b) => json!(b),
        HueFact::ColorTemp(c) => json!(c),
        _ => panic!("unexpected confirmation: {fact:?}"),
    }
}

fn lutron_reply(lutron: &mut LutronReducer, input: LutronInput, zone: &str, level: u8) -> Value {
    let effects = lutron.reduce(input);
    let [LutronEffect::SendLeap { message, command }] = effects.as_slice() else {
        panic!("Lutron did not accept the write: {effects:?}");
    };
    assert_eq!(*message, LeapMessage::go_to_level(zone, level));
    let effects = lutron.reduce(LutronInput::CommandReply {
        command: command.clone(),
        reply: serde_json::from_value(json!({
            "CommuniqueType":"CreateResponse","Header":{"Url":message.header.url,"StatusCode":"201 Created"}
        }))
        .unwrap(),
    });
    match effects.as_slice() {
        [LutronEffect::Respond {
            fact: LutronFact::Switch(s),
            ..
        }] => json!(s),
        [LutronEffect::Respond {
            fact: LutronFact::Brightness(b),
            ..
        }] => json!(b),
        _ => panic!("unexpected confirmation: {effects:?}"),
    }
}

async fn thermostat_writes(bridge: &mut Bridge, db: &Value, codec: NestCodec, mut state: NestState) {
    use SdmCommand::{SetCool, SetMode, SetRange};
    use ThermostatMode::{Cool, HeatCool, Off};

    let key = slot_key(DeviceKind::Thermostat, 0).unwrap();
    let mode = hap::TARGET_HEATING_COOLING_STATE;
    let target = hap::TARGET_TEMPERATURE;
    for (writes, commands) in [
        (vec![(target, json!(23.0))], vec![SetCool(23.0)]),
        (vec![(mode, json!(3))], vec![SetMode(HeatCool)]),
        (
            vec![(hap::HEATING_THRESHOLD_TEMPERATURE, json!(18.5))],
            vec![SetRange {
                heat: 18.5,
                cool: 23.0,
            }],
        ),
        (
            vec![(hap::COOLING_THRESHOLD_TEMPERATURE, json!(25.0))],
            vec![SetRange {
                heat: 18.5,
                cool: 25.0,
            }],
        ),
        (vec![(hap::TEMPERATURE_DISPLAY_UNITS, json!(1))], vec![]),
        (vec![(mode, json!(0))], vec![SetMode(Off)]),
        // Home sends temperature first. SDM rejects that command while off.
        (
            vec![(target, json!(24.0)), (mode, json!(2))],
            vec![SetMode(Cool), SetCool(24.0)],
        ),
    ] {
        if writes.len() == 2 {
            assert_eq!(state.slots[0].thermostat.mode, Some(Off));
        }
        let mut sent = Vec::new();
        bridge
            .put(db, NEST, &writes, |request| {
                let schema = SchemaTag::new(request.schema.as_str()).unwrap();
                let plans = codec
                    .plan_command(&state, &key, &schema, &request.payload)
                    .unwrap();
                if plans.is_empty() {
                    assert_eq!(request.payload, json!({"display_units":"fahrenheit"}));
                }
                for plan in plans {
                    sent.push(plan.command);
                    state = codec
                        .reduce(
                            &state,
                            NestInput::CommandReply {
                                plan,
                                body: b"{}".to_vec(),
                            },
                        )
                        .0;
                }
                codec.command_response(&state, &key).unwrap()
            })
            .await;
        assert_eq!(sent, commands, "{writes:?}");
    }
}

async fn refuse_garage_write(bridge: &mut Bridge, db: &Value) {
    let door = GrantTarget::Thing(bridge.id(GARAGE));
    bridge.grant(PrincipalId::root(), BusAction::Approve, door.clone());
    let system = GrantTarget::Thing(bridge.bus.system_thing_id());
    bridge.grant(PrincipalId::root(), BusAction::Receive, system.clone());
    let asks = bridge.subscribe(
        PrincipalId::root(),
        system,
        SchemaPattern::Exact(SchemaName::grant_ask()),
    );
    let commands = bridge.subscribe(owner(GARAGE), door, SchemaPattern::Exact(schemas::cover()));
    let body = write_body(
        bridge.accessory(db, GARAGE),
        &[(hap::TARGET_DOOR_STATE, json!(0))],
    );
    let deny = async {
        let delivery = asks.recv().await.unwrap();
        let ask: GrantAskPayload = serde_json::from_value(delivery.event.payload).unwrap();
        assert_eq!(ask.principal, homekit());
        assert_eq!(ask.path.as_str(), GARAGE);
        assert_eq!(ask.schema, schemas::cover());
        assert!(commands.try_recv().is_none());
        bridge
            .bus
            .submit_approval(
                &PrincipalId::root(),
                GrantApprovalPayload {
                    approval_id: ask.approval_id,
                    correlation_id: ask.correlation_id,
                    payload_hash: ask.payload_hash,
                    expires_at: ask.expires_at,
                    approved: false,
                    reason: None,
                },
            )
            .unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(bridge.home.put_characteristics(&body), deny)
    })
    .await
    .expect("a protected write must ask for approval");
    let (status, response) = result.unwrap();
    assert_eq!(status, 207);
    assert_eq!(response.unwrap()["characteristics"][0]["status"], -70401);
    assert!(commands.try_recv().is_none(), "a refused write reached the door");
}

#[tokio::test]
async fn paired_writes_reach_device_codecs_in_native_units_and_protected_writes_wait() {
    let mut bridge = Bridge::start().await;
    let mut lutron = mount_sink(&bridge);
    let mut hue = mount_lamp(&bridge);
    let codec = NestCodec::new("example-project").unwrap();
    let (state, name) = mount_nest(&bridge, &codec);
    bridge.fact(NEST, names::name(), name);
    let lights = vec![schemas::switch(), schemas::brightness()];
    bridge.mount(DIMMER, lights.clone(), lights);
    let insteon = DeviceCategory::Dimmer;
    let path = insteon.thing_path("/home/insteon", InsteonAddress([1, 2, 3]));
    bridge.mount(&path, insteon.schemas_emitted(), insteon.schemas_accepted());

    let door = bridge.mount(GARAGE, vec![schemas::cover()], vec![schemas::cover()]);
    bridge.grant(homekit(), BusAction::Receive, GrantTarget::Thing(door));
    bridge.fact(GARAGE, schemas::cover(), json!(door_status_to_cover("closed")));
    let db = bridge.accessories().await;

    // A raw percentage on brightness@1 must still fail the hub's policy.
    let probe = Event::request(
        bridge.id(LAMP),
        Path::new(LAMP).unwrap(),
        schemas::brightness(),
        json!({"level":10}),
        1000,
        homekit(),
        Origin::Adapter,
    );
    assert_eq!(
        bridge.bus.preview(probe).unwrap().gate,
        ActionGate::Refuse {
            refusal: PolicyRefusal::ValueOutOfRange
        }
    );

    for (percent, fraction, byte) in [(10, 0.1, 26), (50, 0.5, 128), (100, 1.0, 255)] {
        for light in [LAMP, DIMMER, &path] {
            bridge
                .put(&db, light, &[(hap::BRIGHTNESS, json!(percent))], |request| {
                    assert_eq!(request.schema, schemas::brightness());
                    let BrightnessState { level } = serde_json::from_value(request.payload.clone()).unwrap();
                    assert_eq!(level, fraction, "{light}");
                    let path = request.path.to_string();
                    match light {
                        LAMP => hue_reply(
                            &mut hue,
                            HueInput::BrightnessRequest { path, level },
                            clip::ClipLightUpdate::brightness(f64::from(percent)),
                        ),
                        DIMMER => lutron_reply(
                            &mut lutron,
                            LutronInput::BrightnessRequest { path, level },
                            "2",
                            percent,
                        ),
                        _ => {
                            let raw = brightness_to_insteon(level);
                            assert_eq!(raw, byte);
                            json!(BrightnessState {
                                level: insteon_to_brightness(raw)
                            })
                        }
                    }
                })
                .await;
        }
    }
    bridge
        .put(&db, LAMP, &[(hap::COLOR_TEMPERATURE, json!(454))], |request| {
            assert_eq!(request.schema, schemas::color_temp());
            let ColorTempState { kelvin, mireds } = serde_json::from_value(request.payload.clone()).unwrap();
            assert_eq!((kelvin, mireds), (2203, Some(454)));
            hue_reply(
                &mut hue,
                HueInput::ColorTempRequest {
                    path: request.path.to_string(),
                    kelvin,
                    mireds,
                },
                clip::ClipLightUpdate::color_temp(454),
            )
        })
        .await;
    bridge
        .put(&db, SINK, &[(hap::ON, json!(true))], |request| {
            assert_eq!(request.schema, schemas::switch());
            let SwitchState { on } = serde_json::from_value(request.payload.clone()).unwrap();
            assert!(on);
            lutron_reply(
                &mut lutron,
                LutronInput::SwitchRequest {
                    path: request.path.to_string(),
                    on,
                },
                "1",
                100,
            )
        })
        .await;
    thermostat_writes(&mut bridge, &db, codec, state).await;
    refuse_garage_write(&mut bridge, &db).await;

    let confirmed = bridge.accessories().await;
    for light in [LAMP, DIMMER, &path] {
        let lamp = bridge.accessory(&confirmed, light);
        assert_eq!(characteristic(lamp, hap::BRIGHTNESS)["value"], 100, "{light}");
    }
    for (path, kind, value) in [
        (LAMP, hap::COLOR_TEMPERATURE, json!(454)),
        (SINK, hap::ON, json!(true)),
        (NEST, hap::TARGET_HEATING_COOLING_STATE, json!(2)),
        (NEST, hap::TARGET_TEMPERATURE, json!(24.0)),
        (GARAGE, hap::CURRENT_DOOR_STATE, json!(1)),
    ] {
        assert_eq!(
            characteristic(bridge.accessory(&confirmed, path), kind)["value"],
            value,
            "{path} {kind}"
        );
    }
}

#[test]
fn adaptive_lighting_color_temp_commands_match_hue_codec() {
    use wrath_adapter_adaptive_lighting::{
        kelvin_to_mireds, ActuationSchema, AdaptiveLightingConfig, AdaptiveLightingEffect,
        AdaptiveLightingInput, AdaptiveLightingReducer, AdaptiveLightingState, Capability,
        CircadianCurve, LightConfig, SunReading, ZoneConfig,
    };
    use wrath_adapter_sdk::traits::{ColorTempCommand, Kelvin};

    for raw in Kelvin::MIN..=Kelvin::MAX {
        let payload = json!({ "kelvin": raw, "mireds": kelvin_to_mireds(u32::from(raw)) });
        let parsed = ColorTempCommand::from_value(&payload)
            .unwrap_or_else(|| panic!("adaptive lighting mireds mismatch at {raw} K: {payload}"));
        assert_eq!(parsed.to_value(), payload, "kelvin={raw}");
    }
    assert_eq!(kelvin_to_mireds(2_200), 455);
    assert_eq!(kelvin_to_mireds(5_500), 182);
    assert!(clip::color_temp_to_mirek(
        &ColorTempState {
            kelvin: 2_200,
            mireds: Some(454),
        },
        clip::ClipMirekSchema::default(),
    )
    .is_err());

    let mut hue = HueReducer::new("/home/hue");
    hue.reduce(HueInput::Discovered {
        devices: serde_json::from_value(json!([{"id":"bulb","metadata":{"name":"Lamp"},
            "services":[{"rid":"lamp","rtype":"light"}]}]))
        .unwrap(),
        rooms: serde_json::from_value(json!([{"id":"room","metadata":{"name":"Bedroom"},
            "children":[{"rid":"bulb","rtype":"device"}]}]))
        .unwrap(),
        lights: serde_json::from_value(json!([{"id":"lamp","owner":{"rid":"bulb","rtype":"device"},
            "metadata":{"name":"Lamp"},"on":{"on":true},"dimming":{"brightness":100.0},
            "color_temperature":{"mirek":370,"mirek_valid":true}}]))
        .unwrap(),
    });

    for (min_k, max_k, elevation, expected_mirek) in [
        (2_200, 4_000, -45.0, 455),
        (2_200, 5_500, 45.0, 182),
        (2_700, 4_000, -45.0, 370),
    ] {
        let config = AdaptiveLightingConfig::new("/adaptive_lighting")
            .with_curve(CircadianCurve {
                min_kelvin: min_k,
                max_kelvin: max_k,
                ..CircadianCurve::default()
            })
            .with_zone(ZoneConfig::new(
                "bedroom",
                vec![LightConfig {
                    color_temp: Capability::Yes,
                    brightness: Capability::No,
                    ..LightConfig::new(LAMP)
                }],
            ));
        let reducer = AdaptiveLightingReducer::try_new(config).expect("valid config");
        let (state, _) =
            reducer.step(&AdaptiveLightingState::default(), AdaptiveLightingInput::Init);
        let (state, _) = reducer.step(
            &state,
            AdaptiveLightingInput::Switch { path: LAMP.to_string(), on: true },
        );
        let (_, effects) = reducer.step(
            &state,
            AdaptiveLightingInput::Sun(SunReading {
                elevation,
                above_horizon: elevation > 0.0,
                ascending: None,
            }),
        );
        let ct_payload = effects
            .into_iter()
            .find_map(|effect| match effect {
                AdaptiveLightingEffect::Request {
                    path, schema: ActuationSchema::ColorTemp, payload, ..
                } if path == LAMP => Some(payload),
                _ => None,
            })
            .expect("expected color_temp@1 request");
        let ColorTempState { kelvin, mireds } = serde_json::from_value(ct_payload).unwrap();
        hue_reply(
            &mut hue,
            HueInput::ColorTempRequest { path: LAMP.to_string(), kelvin, mireds },
            clip::ClipLightUpdate::color_temp(expected_mirek),
        );
    }
}
