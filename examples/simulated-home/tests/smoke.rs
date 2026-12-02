//! Bounded end-to-end smoke test for the simulated home.
//!
//! Boots the real binary surface (`start_simulated_home`) on ephemeral loopback ports,
//! pairs a simulated Apple Home controller with the bridge over the real HAP-IP wire
//! protocol, and asserts the accessory database, the Critical-Thing control path and the
//! HTTP/SSE API all work.

use std::net::SocketAddr;
use std::time::Duration;

use serde_json::{json, Value};
use simulated_home::{start_simulated_home, Room, SimulatedHomeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use totem_adapter_homekit::{ControllerIdentity, HapControllerClient};

/// Deadline for the whole boot (`start_simulated_home`).
const BOOT_TIMEOUT: Duration = Duration::from_secs(20);
/// Deadline for one HAP-IP round trip (connect, Pair-Setup, Pair-Verify, any request).
const HAP_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for one HTTP/SSE round trip.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline for `RunningSimulatedHome::shutdown`, and the wall-clock budget it must beat.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

const GARAGE_DOOR_OPENER: &str = "00000041-0000-1000-8000-0026BB765291";
const OCCUPANCY_SENSOR: &str = "00000086-0000-1000-8000-0026BB765291";
const LIGHTBULB: &str = "00000043-0000-1000-8000-0026BB765291";
const FAN: &str = "000000B7-0000-1000-8000-0026BB765291";
const OUTLET: &str = "00000047-0000-1000-8000-0026BB765291";
const BATTERY_SERVICE: &str = "00000096-0000-1000-8000-0026BB765291";

const ON: &str = "00000025-0000-1000-8000-0026BB765291";
const HUE: &str = "00000013-0000-1000-8000-0026BB765291";
const SATURATION: &str = "0000002F-0000-1000-8000-0026BB765291";
const COLOR_TEMPERATURE: &str = "000000CE-0000-1000-8000-0026BB765291";
const CURRENT_DOOR_STATE: &str = "0000000E-0000-1000-8000-0026BB765291";
const TARGET_DOOR_STATE: &str = "00000032-0000-1000-8000-0026BB765291";

fn accessories(body: &Value) -> Vec<&Value> {
    body.get("accessories")
        .and_then(Value::as_array)
        .map(|list| list.iter().collect())
        .unwrap_or_default()
}

fn services(accessory: &Value) -> Vec<&Value> {
    accessory
        .get("services")
        .and_then(Value::as_array)
        .map(|list| list.iter().collect())
        .unwrap_or_default()
}

fn characteristics(service: &Value) -> Vec<&Value> {
    service
        .get("characteristics")
        .and_then(Value::as_array)
        .map(|list| list.iter().collect())
        .unwrap_or_default()
}

fn type_of(node: &Value) -> &str {
    node.get("type").and_then(Value::as_str).unwrap_or("")
}

fn find_service<'a>(body: &'a Value, service_type: &str) -> Option<(u64, &'a Value)> {
    for accessory in accessories(body) {
        let aid = accessory.get("aid").and_then(Value::as_u64).unwrap_or(0);
        for service in services(accessory) {
            if type_of(service) == service_type {
                return Some((aid, service));
            }
        }
    }
    None
}

fn find_characteristic(service: &Value, char_type: &str) -> Option<u64> {
    characteristics(service)
        .into_iter()
        .find(|ch| type_of(ch) == char_type)
        .and_then(|ch| ch.get("iid").and_then(Value::as_u64))
}

/// Finds the first service of `service_type` that carries every characteristic in `required`.
fn find_service_with<'a>(
    body: &'a Value,
    service_type: &str,
    required: &[&str],
) -> Option<(u64, &'a Value)> {
    for accessory in accessories(body) {
        let aid = accessory.get("aid").and_then(Value::as_u64).unwrap_or(0);
        for service in services(accessory) {
            if type_of(service) != service_type {
                continue;
            }
            if required
                .iter()
                .all(|wanted| find_characteristic(service, wanted).is_some())
            {
                return Some((aid, service));
            }
        }
    }
    None
}

fn is_canonical_hap_uuid(value: &str) -> bool {
    let Some((head, tail)) = value.split_once('-') else {
        return false;
    };
    head.len() == 8
        && head
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        && tail == "0000-1000-8000-0026BB765291"
}

/// Runs `fut` under an explicit deadline, failing the test with `what` on timeout.
///
/// Every blocking await in this file goes through here: `HapControllerClient` reads the
/// socket with no timeout of its own, so a bridge that never answers would otherwise wedge
/// the whole test binary forever instead of failing.
async fn bounded<F, T>(what: &str, budget: Duration, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    match tokio::time::timeout(budget, fut).await {
        Ok(value) => value,
        Err(_) => panic!("{what} did not complete within {budget:?}"),
    }
}

async fn http_get(addr: SocketAddr, path: &str, bearer: Option<&str>) -> String {
    let mut stream = bounded(
        "connect to HTTP API",
        HTTP_TIMEOUT,
        TcpStream::connect(addr),
    )
    .await
    .expect("connect to HTTP API");
    let auth = bearer
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write HTTP request");
    let mut raw = Vec::new();
    bounded("HTTP response", HTTP_TIMEOUT, stream.read_to_end(&mut raw))
        .await
        .expect("read HTTP response");
    String::from_utf8_lossy(&raw).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boots_pairs_and_serves_the_contract_over_homekit_and_http() {
    let config = SimulatedHomeConfig {
        bind: "127.0.0.1:0".parse().expect("valid bind"),
        homekit_port: 0,
        tick_ms: 150,
        ..SimulatedHomeConfig::default()
    };
    let running = bounded(
        "start_simulated_home",
        BOOT_TIMEOUT,
        start_simulated_home(config),
    )
    .await
    .expect("simulated home boots");

    // --- ephemeral loopback ports ------------------------------------------
    assert_eq!(running.http_addr.ip().to_string(), "127.0.0.1");
    assert_eq!(running.homekit_addr.ip().to_string(), "127.0.0.1");
    assert_ne!(running.http_addr.port(), 0);
    assert_ne!(running.homekit_addr.port(), 0);

    // --- the simulated house mounted the expected Things --------------------
    {
        let house = running.house.lock();
        assert_eq!(house.room_thing_count(), 18);
        assert_eq!(house.extra_thing_count(), 2);
        assert_eq!(house.thing_count(), 20);
        assert_eq!(house.rooms_present(), Room::ALL.to_vec());
        assert_eq!(house.devices_in(Room::LivingRoom), 6);
        assert_eq!(house.devices_in(Room::Kitchen), 4);
        assert_eq!(house.devices_in(Room::Bedroom), 3);
        assert_eq!(house.devices_in(Room::Garage), 3);
        assert_eq!(house.devices_in(Room::Patio), 2);
    }
    let mounted_rooms = running
        .bus
        .paths()
        .list()
        .iter()
        .filter(|rec| rec.primary_path.as_str().starts_with("/simulated/rooms/"))
        .count();
    assert_eq!(mounted_rooms, 18, "bus must hold all 18 room Things");

    // --- setup material ----------------------------------------------------
    assert!(running.setup_uri.starts_with("X-HM://"));
    assert_eq!(running.setup_uri.len(), 20);
    assert_eq!(running.setup_code.len(), 10);
    assert_eq!(running.setup_id.len(), 4);
    let banner = running.startup_banner();
    for expected in [
        running.bearer_token.as_str(),
        running.setup_code.as_str(),
        running.setup_id.as_str(),
        running.setup_uri.as_str(),
        running.device_id.as_str(),
        "totem-ui",
    ] {
        assert!(banner.contains(expected), "banner is missing '{expected}'");
    }

    // --- pair a simulated Apple Home controller and read /accessories -------
    let mut client = bounded(
        "connect to HAP-IP bridge",
        HAP_TIMEOUT,
        HapControllerClient::connect(
            running.homekit_addr,
            ControllerIdentity::generate(b"simulated-home-smoke-controller"),
        ),
    )
    .await
    .expect("connect to HAP-IP bridge");
    bounded(
        "Pair-Setup M1..M6",
        HAP_TIMEOUT,
        client.pair_setup(&running.setup_code),
    )
    .await
    .expect("Pair-Setup M1..M6");
    bounded("Pair-Verify M1..M4", HAP_TIMEOUT, client.pair_verify())
        .await
        .expect("Pair-Verify M1..M4");
    let (status, body) = bounded("GET /accessories", HAP_TIMEOUT, client.get_accessories())
        .await
        .expect("GET /accessories");
    assert_eq!(status, 200);

    // Every service and characteristic type must be a full canonical HAP UUID.
    for accessory in accessories(&body) {
        for service in services(accessory) {
            assert!(
                is_canonical_hap_uuid(type_of(service)),
                "non-canonical service type {}",
                type_of(service)
            );
            for ch in characteristics(service) {
                assert!(
                    is_canonical_hap_uuid(type_of(ch)),
                    "non-canonical characteristic type {}",
                    type_of(ch)
                );
            }
        }
    }

    for expected in [
        GARAGE_DOOR_OPENER,
        OCCUPANCY_SENSOR,
        FAN,
        OUTLET,
        BATTERY_SERVICE,
    ] {
        assert!(
            find_service(&body, expected).is_some(),
            "GET /accessories is missing service {expected}"
        );
    }

    let (bulb_aid, bulb) =
        find_service_with(&body, LIGHTBULB, &[ON, HUE, SATURATION, COLOR_TEMPERATURE])
            .expect("a Lightbulb service carrying On, Hue, Saturation and ColorTemperature");

    // --- a Critical write (cover@1) must work through the pinned grants ----
    let (garage_aid, garage) =
        find_service(&body, GARAGE_DOOR_OPENER).expect("garage door opener service");
    let target_iid =
        find_characteristic(garage, TARGET_DOOR_STATE).expect("Target Door State characteristic");
    let (put_status, put_body) = bounded(
        "PUT /characteristics (Critical garage write)",
        HAP_TIMEOUT,
        client.put_characteristics(&json!({
            "characteristics": [
                { "aid": garage_aid, "iid": target_iid, "value": 0, "r": true }
            ]
        })),
    )
    .await
    .expect("PUT /characteristics");
    assert!(
        put_status == 200 || put_status == 204,
        "critical garage write returned HTTP {put_status}: {put_body:?}"
    );
    if let Some(payload) = put_body {
        let statuses: Vec<i64> = payload
            .get("characteristics")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|c| c.get("status").and_then(Value::as_i64))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            statuses.iter().all(|s| *s == 0),
            "critical garage write failed: {statuses:?}"
        );
    }

    // The door must animate: at least one intermediate `opening` (2) then `open` (0).
    let current_iid =
        find_characteristic(garage, CURRENT_DOOR_STATE).expect("Current Door State characteristic");
    let query = format!("{garage_aid}.{current_iid}");
    let mut seen: Vec<u64> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let (_, chars) = bounded(
            "GET /characteristics",
            HAP_TIMEOUT,
            client.get_characteristics(&query),
        )
        .await
        .expect("GET /characteristics");
        if let Some(value) = chars
            .get("characteristics")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .and_then(|c| c.get("value"))
            .and_then(Value::as_u64)
        {
            if seen.last() != Some(&value) {
                seen.push(value);
            }
            if value == 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        seen.contains(&2),
        "garage door never reported the intermediate 'opening' state: {seen:?}"
    );
    assert_eq!(
        seen.last(),
        Some(&0),
        "garage door never reached 'open': {seen:?}"
    );

    // --- a Standard write (switch@1) must work too -------------------------
    let on_iid = find_characteristic(bulb, ON).expect("On characteristic");
    let (on_status, _) = bounded(
        "PUT /characteristics for On",
        HAP_TIMEOUT,
        client.put_characteristics(&json!({
            "characteristics": [
                { "aid": bulb_aid, "iid": on_iid, "value": true, "r": true }
            ]
        })),
    )
    .await
    .expect("PUT /characteristics for On");
    assert!(
        on_status == 200 || on_status == 204,
        "light write returned HTTP {on_status}"
    );

    // --- HTTP/SSE API: health is public, everything else needs the token --
    let health = http_get(running.http_addr, "/v1/health", None).await;
    assert!(
        health.starts_with("HTTP/1.1 200"),
        "expected 200 from /v1/health, got: {}",
        health.lines().next().unwrap_or("")
    );
    assert!(health.contains("\"status\":\"ok\""));

    let unauthorized = http_get(running.http_addr, "/v1/paths", None).await;
    assert!(
        unauthorized.starts_with("HTTP/1.1 401"),
        "expected 401 without a bearer token, got: {}",
        unauthorized.lines().next().unwrap_or("")
    );

    let paths = http_get(running.http_addr, "/v1/paths", Some(&running.bearer_token)).await;
    assert!(paths.starts_with("HTTP/1.1 200"));
    assert!(paths.contains("/simulated/rooms/garage/garage-door"));

    // --- shutdown must stop every adapter promptly and be idempotent -------
    shutdown_and_assert(&running).await;
}

/// Shuts the simulated home down under a hard deadline and asserts it really stopped.
///
/// `RunningSimulatedHome::shutdown` waits for every adapter's `run()` to return instead of
/// sleeping a fixed interval, so this also proves nothing is left running: the HAP-IP
/// listener must refuse new connections once the bridge adapter has returned.
async fn shutdown_and_assert(running: &simulated_home::RunningSimulatedHome) {
    assert!(!running.is_shut_down(), "shutdown must not have run yet");
    let started = std::time::Instant::now();
    bounded(
        "RunningSimulatedHome::shutdown",
        SHUTDOWN_TIMEOUT,
        running.shutdown(),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < SHUTDOWN_TIMEOUT,
        "shutdown took {elapsed:?}, budget is {SHUTDOWN_TIMEOUT:?}"
    );
    assert!(running.is_shut_down(), "shutdown flag must be set");
    assert!(
        running.all_adapters_stopped(),
        "every adapter started by start_simulated_home must have returned from run()"
    );

    // Idempotent: a second call must be a no-op and must still return promptly.
    let repeat_started = std::time::Instant::now();
    bounded(
        "second RunningSimulatedHome::shutdown",
        SHUTDOWN_TIMEOUT,
        running.shutdown(),
    )
    .await;
    assert!(
        repeat_started.elapsed() < SHUTDOWN_TIMEOUT,
        "repeat shutdown was not a prompt no-op"
    );

    // The bridge listener must be gone: a fresh connection is refused, not accepted.
    let refused = bounded(
        "post-shutdown connect to the HAP-IP bridge",
        SHUTDOWN_TIMEOUT,
        TcpStream::connect(running.homekit_addr),
    )
    .await;
    assert!(
        refused.is_err(),
        "the HAP-IP listener is still accepting connections after shutdown"
    );

    // Same for the HTTP/SSE API listener.
    let http_refused = bounded(
        "post-shutdown connect to the HTTP API",
        SHUTDOWN_TIMEOUT,
        TcpStream::connect(running.http_addr),
    )
    .await;
    assert!(
        http_refused.is_err(),
        "the HTTP/SSE listener is still accepting connections after shutdown"
    );
}

/// Shutdown on its own: boot, stop, and prove nothing survived.
///
/// Kept separate from the contract test so a shutdown regression fails fast and legibly
/// instead of hiding behind a pairing or accessory-database assertion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_stops_every_adapter_and_is_idempotent() {
    let config = SimulatedHomeConfig {
        bind: "127.0.0.1:0".parse().expect("valid bind"),
        homekit_port: 0,
        tick_ms: 150,
        ..SimulatedHomeConfig::default()
    };
    let running = bounded(
        "start_simulated_home",
        BOOT_TIMEOUT,
        start_simulated_home(config),
    )
    .await
    .expect("simulated home boots");

    shutdown_and_assert(&running).await;
}

#[test]
fn cli_defaults_and_flags_parse_without_a_dependency() {
    use simulated_home::cli::parse_args;

    let opts = parse_args(Vec::<String>::new()).expect("defaults parse");
    assert_eq!(opts.config.bind.to_string(), "127.0.0.1:7777");
    assert_eq!(opts.config.homekit_port, 51826);
    assert!(!opts.config.mdns);

    let opts = parse_args(
        ["--mdns", "--homekit-port", "0", "--tick-ms=500"]
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
    )
    .expect("flags parse");
    assert!(opts.config.mdns);
    assert_eq!(opts.config.homekit_port, 0);
    assert_eq!(opts.config.tick_ms, 500);

    assert!(parse_args(vec!["--nope".to_string()]).is_err());
}
