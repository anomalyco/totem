//! Simulated end-to-end tests for `totem-adapter-sonoff`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an
//! in-process eWeLink DIY device that speaks the local HTTP protocol byte for byte:
//!
//! 1. a plain **single-relay POW/TH** device that answers `/zeroconf/info` with power, voltage,
//!    current, temperature and humidity, and
//! 2. a **sealed dimmer** whose request and response payloads are AES-128-CBC encrypted with
//!    `MD5(devicekey)`, exercising the vault, key derivation and IV path.
//!
//! The tests assert the whole path: the Totem Things that get mounted, the Facts that get
//! emitted, the wire documents a Totem Request produces, and the correlated Response a caller
//! receives. Nothing here reaches the network beyond loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{EventKind, PrincipalId, SchemaName};
use totem_adapter_sdk::TestHarness;
use totem_adapter_sonoff::{
    aes, http, SonoffConfig, SonoffKey, BRIGHTNESS_SCHEMA_TAG, MIN_POLL_INTERVAL,
    OUTLET_SCHEMA_TAG, POWER_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG,
};
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};

/// A fixed fixture device key. It is not a real credential.
const TEST_DEVICE_KEY: &str = "fixture-device-key";
const TEST_DEVICE_ID: &str = "1000fixture";

struct FakeState {
    /// `Some(key)` when the device seals payloads.
    key: Option<[u8; aes::KEY_LEN]>,
    relay: Vec<bool>,
    brightness: u8,
    power: bool,
    th: bool,
    commands: Vec<Value>,
}

impl FakeState {
    fn new(key: Option<[u8; aes::KEY_LEN]>, gangs: usize) -> Self {
        Self {
            key,
            relay: (0..gangs).map(|index| index % 2 == 0).collect(),
            brightness: 40,
            power: true,
            th: true,
            commands: Vec::new(),
        }
    }

    fn open(&self, envelope: &Value) -> Value {
        let data = envelope.get("data").cloned().unwrap_or(Value::Null);
        let Some(key) = self.key.as_ref() else {
            return data;
        };
        let Some(sealed) = data.as_str() else {
            return data;
        };
        let iv = envelope
            .get("iv")
            .and_then(Value::as_str)
            .expect("sealed fixture envelope carries an iv");
        let iv = base64::engine::general_purpose::STANDARD
            .decode(iv)
            .expect("fixture iv is base64");
        let mut iv_bytes = [0u8; aes::BLOCK_LEN];
        iv_bytes.copy_from_slice(&iv);
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(sealed)
            .expect("fixture ciphertext is base64");
        let plaintext = aes::cbc_decrypt(key, &iv_bytes, &ciphertext)
            .expect("the fixture device can open the request");
        serde_json::from_slice(&plaintext).expect("fixture request data is JSON")
    }

    fn seal(&self, data: Value) -> Value {
        let Some(key) = self.key.as_ref() else {
            return json!({ "seq": 1, "error": 0, "data": data });
        };
        let iv = [0x5au8; aes::BLOCK_LEN];
        let ciphertext = aes::cbc_encrypt(key, &iv, data.to_string().as_bytes());
        json!({
            "seq": 1,
            "error": 0,
            "data": base64::engine::general_purpose::STANDARD.encode(ciphertext),
            "iv": base64::engine::general_purpose::STANDARD.encode(iv),
            "encrypt": true,
        })
    }

    fn info(&self) -> Value {
        let mut data = if self.relay.len() > 1 {
            let switches: Vec<Value> = self
                .relay
                .iter()
                .enumerate()
                .map(|(outlet, on)| {
                    json!({ "outlet": outlet, "switch": if *on { "on" } else { "off" } })
                })
                .collect();
            json!({
                "switches": switches,
                "sledOnline": "on",
                "fwVersion": "3.5.0",
                "model": "SONOFF-4CH",
            })
        } else {
            json!({
                "switch": if self.relay[0] { "on" } else { "off" },
                "brightness": self.brightness,
                "sledOnline": "on",
                "fwVersion": "3.5.0",
                "model": "SONOFF-DIY",
            })
        };
        if self.power {
            data["power"] = json!("12.5");
            data["voltage"] = json!("230.1");
            data["current"] = json!("0.05");
        }
        if self.th {
            data["temperature"] = json!(23.5);
            data["humidity"] = json!(48);
        }
        data
    }

    fn apply(&mut self, target: &str, data: &Value) {
        match target {
            "/zeroconf/switch" => {
                if let Some(on) = data.get("switch").and_then(Value::as_str) {
                    self.relay[0] = on == "on";
                }
                if let Some(brightness) = data.get("brightness").and_then(Value::as_u64) {
                    self.brightness = u8::try_from(brightness).unwrap_or(100);
                }
            }
            "/zeroconf/switches" => {
                if let Some(switches) = data.get("switches").and_then(Value::as_array) {
                    for entry in switches {
                        let outlet = entry
                            .get("outlet")
                            .and_then(Value::as_u64)
                            .and_then(|raw| usize::try_from(raw).ok())
                            .unwrap_or(0);
                        if let Some(switch) = entry.get("switch").and_then(Value::as_str) {
                            if let Some(state) = self.relay.get_mut(outlet) {
                                *state = switch == "on";
                            }
                        }
                    }
                }
            }
            "/zeroconf/dimmable" => {
                self.relay[0] = true;
                if let Some(brightness) = data.get("brightness").and_then(Value::as_u64) {
                    self.brightness = u8::try_from(brightness).unwrap_or(100);
                }
            }
            _ => {}
        }
    }
}

/// A fake eWeLink DIY device on loopback.
struct FakeSonoff {
    port: u16,
    state: Arc<Mutex<FakeState>>,
    hold: Arc<Hold>,
}
/// Which reply the fake device holds back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldTarget {
    /// The reply to the next status read (a poll).
    PollReply,
    /// The reply to the next command.
    CommandReply,
}

/// Where the fake device is in holding back one reply.
///
/// This is how a test forces an answer to reach the integration only after a later command was
/// confirmed: the device works out its reply when the held request arrives (so it describes the
/// device at that moment), keeps it, and writes it when the test calls [`Hold::release`].
/// Ordering is decided by the device and the test, never by a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldStage {
    /// Every request is answered at once.
    Idle,
    /// The next request of the target kind will be answered late.
    Armed(HoldTarget),
    /// A reply is held back.
    Holding,
    /// The held reply was written.
    Released,
}

struct Hold {
    stage: tokio::sync::watch::Sender<HoldStage>,
    release: tokio::sync::Notify,
    /// Requests received so far, and that count when the held reply was written.
    requests: tokio::sync::watch::Sender<(usize, usize)>,
}

impl Hold {
    fn new() -> Self {
        Self {
            stage: tokio::sync::watch::channel(HoldStage::Idle).0,
            release: tokio::sync::Notify::new(),
            requests: tokio::sync::watch::channel((0, 0)).0,
        }
    }

    /// Makes the device hold back the reply to the next request of `target`.
    fn arm(&self, target: HoldTarget) {
        self.stage.send_replace(HoldStage::Armed(target));
    }

    /// Writes the held reply now.
    fn release(&self) {
        self.release.notify_one();
    }

    /// Called by the device for every request, with the kind of reply it is about to write.
    /// Returns once the reply may be written; `true` means it was held.
    async fn gate(&self, kind: Option<HoldTarget>) -> bool {
        self.requests.send_modify(|(seen, _)| *seen += 1);
        let held = match kind {
            Some(kind) => self.stage.send_if_modified(|stage| {
                let armed = *stage == HoldStage::Armed(kind);
                if armed {
                    *stage = HoldStage::Holding;
                }
                armed
            }),
            None => false,
        };
        if held {
            self.release.notified().await;
        }
        held
    }

    /// Called by the device once a held reply has been written.
    fn written(&self) {
        self.requests
            .send_modify(|(seen, at_release)| *at_release = *seen);
        self.stage.send_replace(HoldStage::Released);
    }

    /// Waits, bounded, until the hold reaches `stage`.
    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage.subscribe();
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake device never reached {stage:?}"))
            .expect("the fake device is running");
    }

    /// Waits, bounded, until the device receives a request sent after the held reply was
    /// written. The integration reads and handles one reply before it sends its next poll
    /// request, so by then the held reply has been handled.
    async fn handled(&self) {
        let mut rx = self.requests.subscribe();
        tokio::time::timeout(
            Duration::from_secs(10),
            rx.wait_for(|(seen, at_release)| seen > at_release),
        )
        .await
        .expect("the integration sends another request after the held reply")
        .expect("the fake device is running");
    }
}

impl FakeSonoff {
    async fn spawn(key: Option<[u8; aes::KEY_LEN]>, gangs: usize) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake device");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(Mutex::new(FakeState::new(key, gangs)));
        let hold = Arc::new(Hold::new());

        let task_state = Arc::clone(&state);
        let task_hold = Arc::clone(&hold);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&task_state);
                let hold = Arc::clone(&task_hold);
                tokio::spawn(async move {
                    if let Some(request) = read_request(&mut stream).await {
                        let reply = {
                            let mut guard = state.lock().expect("state lock");
                            guard
                                .commands
                                .push(serde_json::from_slice(&request.body).unwrap_or(Value::Null));
                            let envelope: Value =
                                serde_json::from_slice(&request.body).unwrap_or(Value::Null);
                            let data = guard.open(&envelope);
                            guard.apply(&request.target, &data);
                            if request.target == "/zeroconf/info" {
                                guard.seal(guard.info())
                            } else {
                                guard.seal(json!({}))
                            }
                        };
                        let kind = match request.target.as_str() {
                            "/zeroconf/info" => Some(HoldTarget::PollReply),
                            "/zeroconf/switch" => Some(HoldTarget::CommandReply),
                            _ => None,
                        };
                        let held = hold.gate(kind).await;
                        write_reply(&mut stream, &reply).await;
                        if held {
                            hold.written();
                        }
                    }
                });
            }
        });

        Self { port, state, hold }
    }

    fn relay(&self) -> Vec<bool> {
        self.state.lock().expect("state lock").relay.clone()
    }

    fn brightness(&self) -> u8 {
        self.state.lock().expect("state lock").brightness
    }

    fn commands(&self) -> Vec<Value> {
        self.state.lock().expect("state lock").commands.clone()
    }

    fn opened_command(&self, index: usize) -> Value {
        let state = self.state.lock().expect("state lock");
        state.open(&state.commands[index])
    }
}

async fn read_request(stream: &mut TcpStream) -> Option<http::ParsedRequest> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match http::parse_request(&buffer) {
            Ok(request) => return Some(request),
            Err(http::HttpError::Incomplete) => {}
            Err(_) => return None,
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return http::parse_request(&buffer).ok();
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn write_reply(stream: &mut TcpStream, body: &Value) {
    let body = body.to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.flush().await;
}

const SWITCH_PATH: &str = "/sonoff-sim/switch/0";

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name")
}

fn config(port: u16, name: &str) -> SonoffConfig {
    SonoffConfig::new("127.0.0.1")
        .expect("loopback is a LAN host")
        .with_port(port)
        .with_name(name)
        .with_owned_prefix(format!("/{name}"))
        .with_device_id(TEST_DEVICE_ID)
        .with_poll_interval(Duration::from_secs(60))
}

#[tokio::test]
async fn a_plain_pow_th_device_polls_mounts_and_switches() {
    let device = FakeSonoff::spawn(None, 1).await;
    let app = totem_adapter_sonoff::build_sonoff_adapter(config(device.port, "sonoff-sim"))
        .expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let switch = harness
        .next_fact_matching(
            "/sonoff-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact from the first poll");
    assert_eq!(switch.payload, json!({ "on": true }));

    let power = harness
        .next_fact_matching(
            "/sonoff-sim/power/0",
            schema_name(POWER_SCHEMA_TAG),
            Duration::from_secs(5),
        )
        .await
        .expect("a power fact from the first poll");
    assert_eq!(power.payload["watts"], json!(12.5));
    assert_eq!(power.payload["volts"], json!(230.1));
    assert_eq!(power.payload["amps"], json!(0.05));

    let temperature = harness
        .next_fact_matching(
            "/sonoff-sim/temperature/0",
            schema_name(TEMPERATURE_SCHEMA_TAG),
            Duration::from_secs(5),
        )
        .await
        .expect("a temperature fact from the first poll");
    assert_eq!(temperature.payload["celsius"], json!(23.5));

    let humidity = harness
        .next_fact_matching(
            "/sonoff-sim/humidity/0",
            schema_name("humidity@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a humidity fact from the first poll");
    assert_eq!(humidity.payload["percent"], json!(48.0));

    let response = harness
        .request(
            "/sonoff-sim/switch/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": false }));

    assert!(!device.relay()[0], "the fake relay must have switched off");
    assert_eq!(
        device.opened_command(1)["switch"],
        json!("off"),
        "the device must receive a plaintext /zeroconf/switch document"
    );

    let fact = harness
        .next_fact_matching(
            "/sonoff-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact caused by the command");
    assert_eq!(fact.payload, json!({ "on": false }));
    assert!(fact.causality.caused_by.is_some());
}

#[tokio::test]
async fn a_four_gang_device_mounts_one_outlet_per_channel() {
    let device = FakeSonoff::spawn(None, 4).await;
    let app = totem_adapter_sonoff::build_sonoff_adapter(config(device.port, "sonoff-4ch"))
        .expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    for index in 0..4 {
        let fact = harness
            .next_fact_matching(
                &format!("/sonoff-4ch/outlet/{index}"),
                schema_name(OUTLET_SCHEMA_TAG),
                Duration::from_secs(5),
            )
            .await
            .expect("an outlet fact from the first poll");
        assert_eq!(fact.payload["on"], json!(index % 2 == 0));
    }

    let response = harness
        .request(
            "/sonoff-4ch/outlet/2",
            schema_name(OUTLET_SCHEMA_TAG),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": false }));

    let command = device.opened_command(1);
    assert_eq!(command["switches"][0]["outlet"], json!(2));
    assert_eq!(command["switches"][0]["switch"], json!("off"));
    assert!(!device.relay()[2], "the fake gang must have switched off");
}

#[tokio::test]
async fn a_sealed_dimmer_uses_the_vault_key_end_to_end() {
    let key = *SonoffKey::from_device_key(TEST_DEVICE_KEY).as_bytes();
    let device = FakeSonoff::spawn(Some(key), 1).await;

    let vault = Arc::new(VaultStore::in_memory());
    let principal = PrincipalId::new("/adapters/sonoff-sealed").expect("principal");
    vault
        .put(SecretEntry::new(
            principal,
            "device-key",
            Vec::new(),
            SecretKind::RadioKey {
                protocol: "ewelink".to_string(),
            },
            SecretValue::from_utf8(TEST_DEVICE_KEY),
            None,
        ))
        .expect("seal the fixture key");

    let config = config(device.port, "sonoff-sealed")
        .with_sealed(true)
        .with_dimmer(true)
        .with_secret_handle("secret://device-key")
        .expect("a valid handle");
    let app = totem_adapter_sonoff::build_sonoff_adapter_with_vault(config, vault)
        .expect("build the sealed adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let switch = harness
        .next_fact_matching(
            "/sonoff-sealed/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a decrypted switch fact");
    assert_eq!(switch.payload, json!({ "on": true }));

    let brightness = harness
        .next_fact_matching(
            "/sonoff-sealed/brightness/0",
            schema_name(BRIGHTNESS_SCHEMA_TAG),
            Duration::from_secs(5),
        )
        .await
        .expect("a decrypted brightness fact");
    assert_eq!(brightness.payload, json!({ "level": 0.4 }));

    let response = harness
        .request(
            "/sonoff-sealed/brightness/0",
            schema_name(BRIGHTNESS_SCHEMA_TAG),
            json!({ "level": 0.75 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "level": 0.75 }));

    assert_eq!(
        device.brightness(),
        75,
        "the fake dimmer must receive the decrypted level"
    );
    assert_eq!(device.opened_command(1)["brightness"], json!(75));
    assert!(device
        .commands()
        .iter()
        .all(|command| { command["encrypt"] == json!(true) && command["data"].is_string() }));
}

#[tokio::test]
async fn a_plain_dimmer_accepts_a_normalized_level() {
    let device = FakeSonoff::spawn(None, 1).await;
    let config = config(device.port, "sonoff-dimmer")
        .with_dimmer(true)
        .with_secret_handle("secret://unused")
        .expect("a valid handle");
    let app = totem_adapter_sonoff::build_sonoff_adapter(config).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let brightness = harness
        .next_fact_matching(
            "/sonoff-dimmer/brightness/0",
            schema_name(BRIGHTNESS_SCHEMA_TAG),
            Duration::from_secs(5),
        )
        .await
        .expect("a brightness fact");
    assert_eq!(brightness.payload, json!({ "level": 0.4 }));

    let response = harness
        .request(
            "/sonoff-dimmer/brightness/0",
            schema_name(BRIGHTNESS_SCHEMA_TAG),
            json!({ "level": 0.25 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "level": 0.25 }));
    assert_eq!(device.brightness(), 25);
}

/// Every switch fact still queued for `path`, oldest first.
async fn queued_switch_facts(harness: &TestHarness, path: &str) -> Vec<Value> {
    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(path, schemas::switch(), Duration::ZERO)
        .await
    {
        published.push(fact.payload["on"].clone());
    }
    published
}

/// A poll's status read goes out before a command, and its reply (still `on`) reaches the
/// integration only after the command was confirmed `off`. That reply describes the relay before
/// the command; publishing it would show the relay bouncing back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let device = FakeSonoff::spawn(None, 1).await;
    let app = totem_adapter_sonoff::build_sonoff_adapter(
        config(device.port, "sonoff-sim").with_poll_interval(MIN_POLL_INTERVAL),
    )
    .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    let start_up = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(5))
        .await
        .expect("the start-up switch fact");
    assert_eq!(start_up.payload["on"], json!(true));

    device.hold.arm(HoldTarget::PollReply);
    device.hold.reached(HoldStage::Holding).await;
    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));
    device.hold.release();
    device.hold.reached(HoldStage::Released).await;
    device.hold.handled().await;

    let published = queued_switch_facts(&harness, SWITCH_PATH).await;
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|on| *on == json!(false)),
        "after the confirmed off the relay was published as {published:?}"
    );
    assert!(!device.relay()[0]);
}

/// Two switch commands race: the device answers the newer one (`on`) first and the older one
/// (`off`) last. The relay is on; publishing the older answer last would show it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let device = FakeSonoff::spawn(None, 1).await;
    let app = totem_adapter_sonoff::build_sonoff_adapter(config(device.port, "sonoff-sim"))
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(5))
        .await
        .expect("the start-up switch fact");

    device.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(SWITCH_PATH, schemas::switch(), json!({ "on": false }));
    let newer_then_release = async {
        device.hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
            .await
            .expect("the newer command is answered");
        device.hold.release();
        newer
    };
    let (older, newer) = tokio::join!(older, newer_then_release);
    assert_eq!(newer.payload["on"], json!(true));
    older.expect("the older command is answered");

    // The relay was on before both commands, so nothing needs publishing, and `off` never may.
    let published = queued_switch_facts(&harness, SWITCH_PATH).await;
    assert!(
        published.iter().all(|on| *on == json!(true)),
        "the relay is on, yet the switch facts published were {published:?}"
    );
    assert!(device.relay()[0]);
}

/// Whether a device is listed at `path` on the harness's hub.
fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

#[tokio::test]
async fn an_entered_switch_is_listed_before_it_answers_and_refuses_a_command_in_words() {
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("addr").port()
    };
    let app = totem_adapter_sonoff::build_sonoff_adapter(config(port, "sonoff-off"))
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    assert!(listed(&harness, "/sonoff-off/switch/0"), "the switch entered is listed before it answers");
    let response = harness
        .request("/sonoff-off/switch/0", schemas::switch(), json!({ "on": true }))
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("not_connected"), "{}", response.payload);
}

#[tokio::test]
async fn a_device_with_several_channels_entered_as_one_switch_says_so_in_its_status() {
    let device = FakeSonoff::spawn(None, 4).await;
    let app = totem_adapter_sonoff::build_sonoff_adapter(config(device.port, "sonoff-4ch"))
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let health = harness
        .next_fact_matching("/sonoff-4ch/connection", SchemaName::adapter_health(), Duration::from_secs(5))
        .await
        .expect("a status after the first poll");
    assert_eq!(health.payload["status"], json!("degraded"), "{}", health.payload);
    assert_eq!(
        health.payload["reason"],
        json!("It answered as a switch with 4 channels, not one switch: each channel is listed on its own")
    );
}
