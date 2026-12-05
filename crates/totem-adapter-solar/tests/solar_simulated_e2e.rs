//! Simulated end-to-end tests for `totem-adapter-solar`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an in-process
//! device that speaks one of the three local protocols byte for byte:
//!
//! 1. a fake **Enphase IQ Gateway** over HTTP, which serves `/production.json` and
//!    `/ivp/meters/readings` and records the `Authorization` header it was given;
//! 2. a fake **SunSpec Modbus TCP** device, which serves a real `SunS` signature, a common model,
//!    a three-phase inverter model and a wye meter model from a register map, answering function
//!    code `0x03` with a correct MBAP frame; and
//! 3. a fake **DSMR P1** bridge, which writes one sealed telegram per connection.
//!
//! The tests assert the whole path: the Totem Things that get mounted, the Facts that get emitted
//! and the values they carry. Nothing here reaches the network beyond loopback.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_adapter_sdk::totem_core::SchemaName;
use totem_adapter_sdk::TestHarness;
use totem_adapter_solar::{
    build_solar_adapter, dsmr, modbus, sunspec, BearerToken, SolarConfig, SolarDialect,
};

const ENVOY_PRODUCTION: &str = r#"{
    "production": [{ "type": "inverters", "activeCount": 12, "readingTime": 1699999999,
                     "wNow": 1234.5, "whLifetime": 1234567.0 }],
    "consumption": [{ "type": "eim", "measurementType": "total-consumption",
                     "readingTime": 1699999999, "wNow": 1802.3, "whLifetime": 3456789.0 }],
    "storage": [{ "type": "acb", "readingTime": 1699999999,
                  "wNow": -120.0, "whLifetime": 34567.0, "percentFull": 80 }]
}"#;

const ENVOY_METERS: &str = r#"[
    { "eid": 1, "meterType": "net", "readingTime": 1699999999, "activePower": -123.4,
      "energyImported": 1000000.0, "energyExported": 2000000.0,
      "voltage": 230.0, "current": 1.2, "frequency": 50.0, "powerFactor": 0.99 }
]"#;

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name")
}

fn sim_config(dialect: SolarDialect, port: u16) -> SolarConfig {
    SolarConfig::new(dialect, "127.0.0.1")
        .expect("loopback is a LAN host")
        .with_port(port)
        .with_name("solar-sim")
        .with_owned_prefix("/solar-sim")
        .with_poll_interval(Duration::from_secs(60))
}

// ---------------------------------------------------------------------------
// A fake Enphase IQ Gateway over HTTP.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeEnvoyState {
    authorization: Mutex<Vec<String>>,
    paths: Mutex<Vec<String>>,
}

/// A fake Enphase IQ Gateway on loopback.
struct FakeEnvoy {
    port: u16,
    state: Arc<FakeEnvoyState>,
}

impl FakeEnvoy {
    async fn spawn() -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake gateway");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(FakeEnvoyState::default());

        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&task_state);
                tokio::spawn(async move { serve_envoy(&mut stream, state).await });
            }
        });

        Self { port, state }
    }

    fn authorization_headers(&self) -> Vec<String> {
        self.state
            .authorization
            .lock()
            .expect("authorization lock")
            .clone()
    }

    fn requested_paths(&self) -> Vec<String> {
        self.state.paths.lock().expect("paths lock").clone()
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<(String, String)>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = find_header_end(&buffer) {
            let head = String::from_utf8_lossy(&buffer[..end]).to_string();
            let mut lines = head.lines();
            let target = lines
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or_default()
                .to_string();
            let headers = lines
                .filter_map(|line| {
                    line.split_once(':').map(|(name, value)| {
                        (name.trim().to_ascii_lowercase(), value.trim().to_string())
                    })
                })
                .collect();
            return Some((target, headers));
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

async fn write_http_json(stream: &mut TcpStream, body: &str) {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn serve_envoy(stream: &mut TcpStream, state: Arc<FakeEnvoyState>) {
    let Some((target, headers)) = read_http_request(stream).await else {
        return;
    };
    state.paths.lock().expect("paths lock").push(target.clone());
    for (name, value) in headers {
        if name == "authorization" {
            state
                .authorization
                .lock()
                .expect("authorization lock")
                .push(value);
        }
    }
    let body = match target.split('?').next().unwrap_or_default() {
        "/production.json" => ENVOY_PRODUCTION,
        "/ivp/meters/readings" => ENVOY_METERS,
        _ => "{}",
    };
    write_http_json(stream, body).await;
}

// ---------------------------------------------------------------------------
// A fake SunSpec Modbus TCP device.
// ---------------------------------------------------------------------------

/// The whole register space of the fake device, keyed by wire address.
fn sunspec_register_map() -> BTreeMap<u16, u16> {
    let mut map: BTreeMap<u16, u16> = BTreeMap::new();
    let mut put = |address: u16, value: u16| {
        map.insert(address, value);
    };

    // SunS signature at the default base address.
    put(40_000, sunspec::SUNSPEC_SIGNATURE_HIGH);
    put(40_001, sunspec::SUNSPEC_SIGNATURE_LOW);

    // Common model: header at 40002, 66 data registers from 40004.
    put(40_002, sunspec::MODEL_COMMON);
    put(40_003, 66);
    let common_data = 40_004;
    for (index, pair) in b"SolarEdge".chunks(2).enumerate() {
        put(
            common_data + index as u16,
            (u16::from(pair[0]) << 8) | u16::from(*pair.get(1).unwrap_or(&0)),
        );
    }
    for (index, pair) in b"SE5000H".chunks(2).enumerate() {
        put(
            common_data + 16 + index as u16,
            (u16::from(pair[0]) << 8) | u16::from(*pair.get(1).unwrap_or(&0)),
        );
    }

    // Three-phase inverter model: header at 40070, 50 data registers from 40072.
    put(40_070, sunspec::MODEL_INVERTER_THREE);
    put(40_071, sunspec::INVERTER_DATA_LEN);
    let inverter = 40_072;
    put(inverter + sunspec::INVERTER_A as u16, 1_234);
    put(inverter + sunspec::INVERTER_A_SF as u16, (-2i16) as u16);
    put(inverter + sunspec::INVERTER_PPVPH_AB as u16, 2_305);
    put(inverter + sunspec::INVERTER_V_SF as u16, (-1i16) as u16);
    put(inverter + sunspec::INVERTER_W as u16, 5_423);
    put(inverter + sunspec::INVERTER_W_SF as u16, (-1i16) as u16);
    put(inverter + sunspec::INVERTER_HZ as u16, 5_000);
    put(inverter + sunspec::INVERTER_HZ_SF as u16, (-2i16) as u16);
    put(inverter + sunspec::INVERTER_WH as u16, 0x0012);
    put(inverter + sunspec::INVERTER_WH as u16 + 1, 0xD687);
    put(inverter + sunspec::INVERTER_WH_SF as u16, 0);
    put(inverter + sunspec::INVERTER_DCW as u16, 5_600);
    put(inverter + sunspec::INVERTER_DCW_SF as u16, 0);
    put(inverter + sunspec::INVERTER_TMP_SNK as u16, 4_250);
    put(inverter + sunspec::INVERTER_TMP_SF as u16, (-2i16) as u16);
    put(inverter + sunspec::INVERTER_ST as u16, 4);

    // Wye meter model: header at 40122, 105 data registers from 40124.
    put(40_122, sunspec::MODEL_METER_WYE);
    put(40_123, sunspec::METER_DATA_LEN);
    let meter = 40_124;
    put(meter + sunspec::METER_A as u16, 1_000);
    put(meter + sunspec::METER_A_SF as u16, (-2i16) as u16);
    put(meter + sunspec::METER_PHV as u16, 2_300);
    put(meter + sunspec::METER_V_SF as u16, (-1i16) as u16);
    put(meter + sunspec::METER_HZ as u16, 5_000);
    put(meter + sunspec::METER_HZ_SF as u16, (-2i16) as u16);
    put(meter + sunspec::METER_W as u16, (-1_250i16) as u16);
    put(meter + sunspec::METER_W_SF as u16, (-1i16) as u16);
    put(meter + sunspec::METER_TOT_WH_IMP as u16, 0);
    put(meter + sunspec::METER_TOT_WH_IMP as u16 + 1, 5_000);
    put(meter + sunspec::METER_TOT_WH_EXP as u16, 0);
    put(meter + sunspec::METER_TOT_WH_EXP as u16 + 1, 2_000);
    put(meter + sunspec::METER_TOT_WH_SF as u16, 3);

    // End of chain.
    put(40_229, sunspec::MODEL_END);
    put(40_230, 0);

    map
}

struct FakeSunSpec {
    port: u16,
    requests: Arc<Mutex<Vec<(u16, u16)>>>,
}

impl FakeSunSpec {
    async fn spawn() -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake inverter");
        let port = listener.local_addr().expect("local address").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let map = Arc::new(sunspec_register_map());

        let task_requests = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let map = Arc::clone(&map);
                let requests = Arc::clone(&task_requests);
                tokio::spawn(async move { serve_modbus(&mut stream, map, requests).await });
            }
        });

        Self { port, requests }
    }

    fn reads(&self) -> Vec<(u16, u16)> {
        self.requests.lock().expect("requests lock").clone()
    }
}

async fn serve_modbus(
    stream: &mut TcpStream,
    map: Arc<BTreeMap<u16, u16>>,
    requests: Arc<Mutex<Vec<(u16, u16)>>>,
) {
    loop {
        let mut header = [0u8; modbus::MBAP_HEADER_LEN];
        if stream.read_exact(&mut header).await.is_err() {
            return;
        }
        let Ok(parsed) = modbus::parse_mbap_header(&header) else {
            return;
        };
        let pdu_len = usize::from(parsed.length) - 1;
        let mut pdu = vec![0u8; pdu_len];
        if stream.read_exact(&mut pdu).await.is_err() {
            return;
        }
        if pdu.len() < 5 || pdu[0] != modbus::FUNCTION_READ_HOLDING_REGISTERS {
            return;
        }
        let start = u16::from_be_bytes([pdu[1], pdu[2]]);
        let quantity = u16::from_be_bytes([pdu[3], pdu[4]]);
        requests
            .lock()
            .expect("requests lock")
            .push((start, quantity));

        let mut body = Vec::with_capacity(usize::from(quantity) * 2);
        for offset in 0..quantity {
            let value = map.get(&start.saturating_add(offset)).copied().unwrap_or(0);
            body.extend_from_slice(&value.to_be_bytes());
        }

        let mut reply = Vec::with_capacity(modbus::MBAP_HEADER_LEN + 2 + body.len());
        reply.extend_from_slice(&parsed.transaction_id.to_be_bytes());
        reply.extend_from_slice(&modbus::PROTOCOL_ID_MODBUS.to_be_bytes());
        // unit id (1) + function code (1) + byte count (1) + register bytes
        let length = (3 + body.len()) as u16;
        reply.extend_from_slice(&length.to_be_bytes());
        reply.push(parsed.unit_id);
        reply.push(modbus::FUNCTION_READ_HOLDING_REGISTERS);
        reply.push(body.len() as u8);
        reply.extend_from_slice(&body);

        if stream.write_all(&reply).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

// ---------------------------------------------------------------------------
// A fake DSMR P1 bridge.
// ---------------------------------------------------------------------------

fn dsmr_telegram_bytes() -> Vec<u8> {
    let body = concat!(
        "/XMX5LGBBFG1234567890\r\n",
        "\r\n",
        "1-3:0.2.8(50)\r\n",
        "0-0:1.0.0(240101120000S)\r\n",
        "0-0:96.1.1(4530303234303030303031363230393138)\r\n",
        "1-0:1.8.1(000123.456*kWh)\r\n",
        "1-0:1.8.2(000200.000*kWh)\r\n",
        "1-0:2.8.1(000010.500*kWh)\r\n",
        "1-0:2.8.2(000020.250*kWh)\r\n",
        "0-0:96.14.0(0002)\r\n",
        "1-0:1.7.0(00.123*kW)\r\n",
        "1-0:2.7.0(00.045*kW)\r\n",
        "1-0:32.7.0(231.0*V)\r\n",
        "1-0:31.7.0(0.250*A)\r\n",
    );
    let mut bytes = body.as_bytes().to_vec();
    bytes.push(b'!');
    let crc = dsmr::crc16_arc(&bytes);
    bytes.extend_from_slice(format!("{crc:04X}").as_bytes());
    bytes.extend_from_slice(b"\r\n");
    bytes
}

struct FakeDsmr {
    port: u16,
}

impl FakeDsmr {
    async fn spawn() -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake P1 bridge");
        let port = listener.local_addr().expect("local address").port();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = stream.write_all(&dsmr_telegram_bytes()).await;
                    let _ = stream.flush().await;
                    // Hold the connection open so the adapter reads a whole telegram rather than
                    // an immediate end of stream.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });

        Self { port }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_envoy_gateway_mounts_and_emits_every_channel() {
    let device = FakeEnvoy::spawn().await;
    let config = sim_config(SolarDialect::Envoy, device.port)
        .with_scheme("http")
        .with_bearer_token(BearerToken::new("sim-envoy-token"));
    let app = build_solar_adapter(config).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let production = harness
        .next_fact_matching(
            "/solar-sim/production",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a production power fact");
    assert_eq!(
        production.payload,
        json!({ "watts": 1234.5, "role": "solar" })
    );

    let energy = harness
        .next_fact_matching(
            "/solar-sim/production",
            schema_name("energy@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a production energy fact");
    assert_eq!(
        energy.payload,
        json!({ "kwh": 1234.567, "cumulative": true, "role": "solar" })
    );

    let consumption = harness
        .next_fact_matching(
            "/solar-sim/consumption",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a consumption power fact");
    assert_eq!(consumption.payload, json!({ "watts": 1802.3 }));

    let battery = harness
        .next_fact_matching(
            "/solar-sim/battery",
            schema_name("battery@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a battery fact");
    assert_eq!(battery.payload["level"], json!(80.0));
    assert_eq!(battery.payload["percent"], json!(80.0));
    assert_eq!(battery.payload["charging"], json!(false));

    let grid = harness
        .next_fact_matching(
            "/solar-sim/grid-net",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a signed grid power fact");
    assert_eq!(grid.payload, json!({ "watts": -123.4, "role": "grid_net" }));

    // The gateway was asked for exactly the two documented paths, with the bearer token.
    let paths = device.requested_paths();
    assert!(paths.iter().any(|path| path == "/production.json"));
    assert!(paths.iter().any(|path| path == "/ivp/meters/readings"));
    let headers = device.authorization_headers();
    assert!(
        headers
            .iter()
            .all(|value| value == "Bearer sim-envoy-token"),
        "every request must carry the bearer token, got {headers:?}"
    );
    assert!(!headers.is_empty());
}

#[tokio::test]
async fn a_sunspec_inverter_and_meter_mount_and_emit() {
    let device = FakeSunSpec::spawn().await;
    let config = sim_config(SolarDialect::SunSpec, device.port);
    let app = build_solar_adapter(config).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let production = harness
        .next_fact_matching(
            "/solar-sim/production",
            schema_name("power@1"),
            Duration::from_secs(10),
        )
        .await
        .expect("a production power fact");
    assert_eq!(
        production.payload,
        json!({ "watts": 542.3, "role": "solar" })
    );

    let energy = harness
        .next_fact_matching(
            "/solar-sim/production",
            schema_name("energy@1"),
            Duration::from_secs(10),
        )
        .await
        .expect("a production energy fact");
    assert_eq!(
        energy.payload,
        json!({ "kwh": 1234.567, "cumulative": true, "role": "solar" })
    );

    let grid = harness
        .next_fact_matching(
            "/solar-sim/grid-net",
            schema_name("power@1"),
            Duration::from_secs(10),
        )
        .await
        .expect("a signed grid power fact");
    assert_eq!(grid.payload, json!({ "watts": -125.0, "role": "grid_net" }));

    let imported = harness
        .next_fact_matching(
            "/solar-sim/grid-import",
            schema_name("energy@1"),
            Duration::from_secs(10),
        )
        .await
        .expect("an imported energy fact");
    assert_eq!(
        imported.payload,
        json!({ "kwh": 5000.0, "cumulative": true, "role": "grid_import" })
    );

    let exported = harness
        .next_fact_matching(
            "/solar-sim/grid-export",
            schema_name("energy@1"),
            Duration::from_secs(10),
        )
        .await
        .expect("an exported energy fact");
    assert_eq!(
        exported.payload,
        json!({ "kwh": 2000.0, "cumulative": true, "role": "grid_export" })
    );

    // The chain was walked from the base address rather than hard-coded.
    let reads = device.reads();
    assert!(
        reads.contains(&(40_000, 2)),
        "the signature must be read at the base address, got {reads:?}"
    );
    assert!(
        reads.contains(&(40_002, 2)) && reads.contains(&(40_070, 2)),
        "the chain headers must be read, got {reads:?}"
    );
    assert!(
        reads.contains(&(40_072, sunspec::INVERTER_DATA_LEN)),
        "the inverter block must be read, got {reads:?}"
    );
}

#[tokio::test]
async fn a_dsmr_bridge_mounts_and_emits_grid_channels() {
    let device = FakeDsmr::spawn().await;
    let config = sim_config(SolarDialect::Dsmr, device.port);
    let app = build_solar_adapter(config).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let imported = harness
        .next_fact_matching(
            "/solar-sim/grid-import",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("an imported power fact");
    assert_eq!(
        imported.payload,
        json!({ "watts": 123.0, "role": "grid_import" })
    );

    let exported = harness
        .next_fact_matching(
            "/solar-sim/grid-export",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("an exported power fact");
    assert_eq!(
        exported.payload,
        json!({ "watts": 45.0, "role": "grid_export" })
    );

    let net = harness
        .next_fact_matching(
            "/solar-sim/grid-net",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a signed grid power fact");
    assert_eq!(net.payload, json!({ "watts": 78.0, "role": "grid_net" }));

    let energy = harness
        .next_fact_matching(
            "/solar-sim/grid-import",
            schema_name("energy@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("an imported energy fact");
    assert_eq!(
        energy.payload,
        json!({ "kwh": 323.456, "cumulative": true, "role": "grid_import" })
    );
}

#[tokio::test]
async fn a_device_that_is_not_there_does_not_stop_the_adapter_becoming_ready() {
    // Port 1 on loopback has nothing listening; the adapter must still become ready and simply
    // report a diagnostic.
    let config =
        sim_config(SolarDialect::SunSpec, 1).with_request_timeout(Duration::from_millis(250));
    let app = build_solar_adapter(config).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness
        .mount_app(app)
        .await
        .expect("the adapter must become ready even with no device");
}

/// Whether a device is listed at `path` on the harness's hub.
fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

#[tokio::test]
async fn an_entered_device_is_listed_before_it_answers_with_the_reading_its_type_always_has() {
    for (dialect, path) in [
        (SolarDialect::Envoy, "/solar-sim/production"),
        (SolarDialect::SunSpec, "/solar-sim/production"),
        (SolarDialect::Dsmr, "/solar-sim/grid-import"),
    ] {
        let config = sim_config(dialect, 1).with_request_timeout(Duration::from_millis(250));
        let app = build_solar_adapter(config).expect("build the adapter");
        let harness = TestHarness::new();
        let _handle = harness.mount_app(app).await.expect("mount the adapter");
        assert!(listed(&harness, path), "{dialect:?}: {path} is listed before it answers");
    }
}

#[tokio::test]
async fn a_device_that_answers_as_another_type_says_so_in_its_status() {
    // Something answers at the address, but not as an Envoy: a web page.
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local address").port();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = read_http_request(&mut stream).await;
            let body = "<html>router</html>";
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    let config = sim_config(SolarDialect::Envoy, port).with_scheme("http");
    let app = build_solar_adapter(config).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let health = harness
        .next_fact_matching("/solar-sim/connection", SchemaName::adapter_health(), Duration::from_secs(5))
        .await
        .expect("a status after the first poll");
    assert_eq!(health.payload["status"], json!("degraded"), "{}", health.payload);
    assert_eq!(
        health.payload["reason"],
        json!("It answered, but not as an Enphase Envoy: check its type in the integration's settings")
    );
    server.abort();
}
