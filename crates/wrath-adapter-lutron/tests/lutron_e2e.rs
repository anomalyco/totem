//! End-to-end integration tests for `wrath-adapter-lutron`.
//!
//! Boots the real Lutron Caseta LEAP adapter on `wrath-adapter-sdk`'s `TestHarness`
//! against an in-memory duplex Mock LEAP SmartBridge (`DuplexConnector`), verifying:
//! 1. Area/device/zone/occupancy discovery mounts dimmer, wall switch, and occupancy Things.
//! 2. Real-time LEAP `OccupancyGroupStatus` (`Occupied`/`Unoccupied`) and `ZoneStatus`
//!    push `UpdateResponse` frames emit normalized Wrath Fact Events immediately.
//! 3. Wrath `brightness@1` and `switch@1` Requests send LEAP `CreateRequest` `GoToLevel`
//!    commands to `/zone/<id>/commandprocessor` and return correlated Responses.
//! 4. Keepalive pings (`/server/1/status/ping`) and disconnect/reconnect re-sync discovery
//!    and zone/occupancy subscriptions cleanly while preserving immutable `ThingId`s.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_lutron::{
    build_lutron_adapter, leap_tls_config, CommuniqueType, LeapHeader, LeapMessage, LutronConfig,
    ZoneKind, DEFAULT_LEAP_PORT,
};
use wrath_adapter_sdk::schemas::{self, AdapterErrorPayload};
use wrath_adapter_sdk::tcp_json::DuplexConnector;
use wrath_adapter_sdk::TestHarness;
use wrath_core::{Adapter, EventKind, Path, PrincipalKind, SubscriberClass};

/// In-memory Mock LEAP SmartBridge serving newline-delimited LEAP JSON over `DuplexConnector`.
#[derive(Clone)]
struct MockLeapBridge {
    state: Arc<MockBridgeState>,
}

struct MockBridgeState {
    connections: AtomicUsize,
    refuse_area_once: AtomicBool,
    pings: AtomicUsize,
    read_urls: Mutex<Vec<(usize, String)>>,
    subscriptions: Mutex<Vec<(usize, String)>>,
    commands: Mutex<Vec<(String, Value)>>,
    zone_levels: Mutex<HashMap<String, u8>>,
    push_tx: Mutex<Option<mpsc::UnboundedSender<Value>>>,
    drop_tx: Mutex<Option<oneshot::Sender<()>>>,
    synced_tx: watch::Sender<usize>,
    synced_rx: watch::Receiver<usize>,
    /// Frames the bridge writes right after its answer to the next command: what happens next
    /// at the zone, for example someone dimming it at a keypad.
    after_command: Mutex<std::collections::VecDeque<Value>>,
}

impl MockLeapBridge {
    fn spawn() -> (Self, DuplexConnector) {
        let (connector, mut server_rx) = DuplexConnector::new(8192);
        let (synced_tx, synced_rx) = watch::channel(0usize);
        let state = Arc::new(MockBridgeState {
            connections: AtomicUsize::new(0),
            refuse_area_once: AtomicBool::new(false),
            pings: AtomicUsize::new(0),
            read_urls: Mutex::new(Vec::new()),
            subscriptions: Mutex::new(Vec::new()),
            commands: Mutex::new(Vec::new()),
            zone_levels: Mutex::new(HashMap::from([
                ("1".to_string(), 0),
                ("2".to_string(), 0),
            ])),
            push_tx: Mutex::new(None),
            drop_tx: Mutex::new(None),
            synced_tx,
            synced_rx,
            after_command: Mutex::new(std::collections::VecDeque::new()),
        });

        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Some(stream) = server_rx.recv().await {
                let conn_id = task_state.connections.fetch_add(1, Ordering::SeqCst) + 1;
                let (push_tx, mut push_rx) = mpsc::unbounded_channel::<Value>();
                let (drop_tx, mut drop_rx) = oneshot::channel::<()>();
                *task_state.push_tx.lock() = Some(push_tx);
                *task_state.drop_tx.lock() = Some(drop_tx);

                let (read_half, mut write_half) = tokio::io::split(stream);
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                let mut saw_zone_sub = false;
                let mut saw_occ_sub = false;

                loop {
                    line.clear();
                    tokio::select! {
                        _ = &mut drop_rx => {
                            break;
                        }
                        maybe_push = push_rx.recv() => {
                            let Some(frame) = maybe_push else {
                                break;
                            };
                            let mut bytes = serde_json::to_vec(&frame).unwrap();
                            bytes.push(b'\n');
                            if write_half.write_all(&bytes).await.is_err() {
                                break;
                            }
                            let _ = write_half.flush().await;
                        }
                        read_res = reader.read_line(&mut line) => {
                            let Ok(n) = read_res else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let req: Value = serde_json::from_str(trimmed).unwrap();
                            let reply = handle_mock_leap_request(
                                &task_state,
                                conn_id,
                                &req,
                                &mut saw_zone_sub,
                                &mut saw_occ_sub,
                            );
                            let is_command = req["Header"]["Url"]
                                .as_str()
                                .is_some_and(|url| url.ends_with("/commandprocessor"));
                            if let Some(resp) = reply {
                                let mut bytes = serde_json::to_vec(&resp).unwrap();
                                bytes.push(b'\n');
                                if is_command {
                                    if let Some(next) = task_state.after_command.lock().pop_front() {
                                        bytes.extend(serde_json::to_vec(&next).unwrap());
                                        bytes.push(b'\n');
                                    }
                                }
                                if write_half.write_all(&bytes).await.is_err() {
                                    break;
                                }
                                let _ = write_half.flush().await;
                            }
                            if saw_zone_sub && saw_occ_sub {
                                let _ = task_state.synced_tx.send(conn_id);
                            }
                        }
                    }
                }
            }
        });

        (Self { state }, connector)
    }

    async fn wait_synced(&self, target_conn: usize) {
        let mut rx = self.state.synced_rx.clone();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if *rx.borrow_and_update() >= target_conn {
                    return;
                }
                rx.changed().await.expect("mock bridge task alive");
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("timed out waiting for mock bridge connection {target_conn} to sync")
        });
    }

    fn push(&self, frame: Value) {
        let tx = self
            .state
            .push_tx
            .lock()
            .clone()
            .expect("mock bridge has active connection");
        tx.send(frame).expect("active connection push channel open");
    }

    fn drop_active_connection(&self) {
        if let Some(tx) = self.state.drop_tx.lock().take() {
            let _ = tx.send(());
        }
    }

    fn read_urls_for(&self, conn_id: usize) -> Vec<String> {
        self.state
            .read_urls
            .lock()
            .iter()
            .filter(|(c, _)| *c == conn_id)
            .map(|(_, u)| u.clone())
            .collect()
    }

    fn subscriptions_for(&self, conn_id: usize) -> Vec<String> {
        self.state
            .subscriptions
            .lock()
            .iter()
            .filter(|(c, _)| *c == conn_id)
            .map(|(_, u)| u.clone())
            .collect()
    }

    fn commands(&self) -> Vec<(String, Value)> {
        self.state.commands.lock().clone()
    }

    fn ping_count(&self) -> usize {
        self.state.pings.load(Ordering::SeqCst)
    }
}

fn handle_mock_leap_request(
    state: &MockBridgeState,
    conn_id: usize,
    req: &Value,
    saw_zone_sub: &mut bool,
    saw_occ_sub: &mut bool,
) -> Option<Value> {
    let ctype = req["CommuniqueType"].as_str()?;
    let url = req["Header"]["Url"].as_str()?;
    let tag = req["Header"]["ClientTag"].as_str();

    let mut header = json!({
        "Url": url,
        "StatusCode": "200 OK"
    });
    if let Some(t) = tag {
        header["ClientTag"] = Value::String(t.to_string());
    }

    match (ctype, url) {
        ("ReadRequest", "/server/1/status/ping") => {
            state.pings.fetch_add(1, Ordering::SeqCst);
            Some(json!({
                "CommuniqueType": "ReadResponse",
                "Header": header,
                "Body": { "PingResponse": { "LEAPVersion": 1.132 } }
            }))
        }
        ("ReadRequest", "/area") => {
            state.read_urls.lock().push((conn_id, url.to_string()));
            if state.refuse_area_once.swap(false, Ordering::SeqCst) {
                header["StatusCode"] = json!("503 Service Unavailable");
                return Some(json!({ "CommuniqueType": "ExceptionResponse", "Header": header }));
            }
            Some(json!({
                "CommuniqueType": "ReadResponse",
                "Header": header,
                "Body": {
                    "Areas": [
                        {
                            "href": "/area/1",
                            "Name": "Area Alpha",
                            "AssociatedZones": [{ "href": "/zone/1" }],
                            "AssociatedOccupancyGroups": [{ "href": "/occupancygroup/1" }]
                        },
                        {
                            "href": "/area/2",
                            "Name": "Area Beta",
                            "AssociatedZones": [{ "href": "/zone/2" }]
                        }
                    ]
                }
            }))
        }
        ("ReadRequest", "/device") => {
            state.read_urls.lock().push((conn_id, url.to_string()));
            Some(json!({
                "CommuniqueType": "ReadResponse",
                "Header": header,
                "Body": {
                    "Devices": [
                        {
                            "href": "/device/1",
                            "Name": "Bridge 1",
                            "DeviceType": "SmartBridge2"
                        },
                        {
                            "href": "/device/2",
                            "Name": "Dimmer 1",
                            "DeviceType": "WallDimmer",
                            "LocalZones": [{ "href": "/zone/1" }],
                            "AssociatedArea": { "href": "/area/1" }
                        },
                        {
                            "href": "/device/3",
                            "Name": "Switch 1",
                            "DeviceType": "WallSwitch",
                            "LocalZones": [{ "href": "/zone/2" }],
                            "AssociatedArea": { "href": "/area/2" }
                        },
                        {
                            "href": "/device/4",
                            "Name": "Occupancy Sensor 1",
                            "DeviceType": "RPSOccupancySensor",
                            "AssociatedArea": { "href": "/area/1" }
                        }
                    ]
                }
            }))
        }
        ("ReadRequest", "/zone") => {
            state.read_urls.lock().push((conn_id, url.to_string()));
            Some(json!({
                "CommuniqueType": "ReadResponse",
                "Header": header,
                "Body": {
                    "Zones": [
                        {
                            "href": "/zone/1",
                            "Name": "Dimmer 1",
                            "ControlType": "Dimmed",
                            "AssociatedArea": { "href": "/area/1" }
                        },
                        {
                            "href": "/zone/2",
                            "Name": "Switch 1",
                            "ControlType": "Switched",
                            "AssociatedArea": { "href": "/area/2" }
                        }
                    ]
                }
            }))
        }
        ("ReadRequest", "/occupancygroup") => {
            state.read_urls.lock().push((conn_id, url.to_string()));
            Some(json!({
                "CommuniqueType": "ReadResponse",
                "Header": header,
                "Body": {
                    "OccupancyGroups": [
                        {
                            "href": "/occupancygroup/1",
                            "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                            "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/4" } }]
                        }
                    ]
                }
            }))
        }
        ("SubscribeRequest", "/zone/status") => {
            state.subscriptions.lock().push((conn_id, url.to_string()));
            *saw_zone_sub = true;
            Some(json!({
                "CommuniqueType": "SubscribeResponse",
                "Header": header,
                "Body": {}
            }))
        }
        ("SubscribeRequest", "/occupancygroup/status") => {
            state.subscriptions.lock().push((conn_id, url.to_string()));
            *saw_occ_sub = true;
            Some(json!({
                "CommuniqueType": "SubscribeResponse",
                "Header": header,
                "Body": {}
            }))
        }
        ("CreateRequest", path) if path.starts_with("/zone/") && path.ends_with("/commandprocessor") => {
            let zone_id = path
                .trim_start_matches("/zone/")
                .trim_end_matches("/commandprocessor");
            let body = req["Body"].clone();
            state.commands.lock().push((path.to_string(), body.clone()));
            let level = body["Command"]["Parameter"][0]["Value"]
                .as_u64()
                .unwrap_or(0) as u8;
            state.zone_levels.lock().insert(zone_id.to_string(), level);

            Some(json!({
                "CommuniqueType": "UpdateResponse",
                "Header": header,
                "Body": {
                    "ZoneStatus": {
                        "Zone": { "href": format!("/zone/{zone_id}") },
                        "Level": level
                    }
                }
            }))
        }
        _ => {
            header["StatusCode"] = Value::String("404 NotFound".to_string());
            Some(json!({
                "CommuniqueType": "ExceptionResponse",
                "Header": header,
                "Body": { "Message": "unsupported mock endpoint" }
            }))
        }
    }
}

#[tokio::test(start_paused = true)]
async fn transient_discovery_failure_retries_on_the_same_connection() {
    let harness = TestHarness::new();
    let (bridge, connector) = MockLeapBridge::spawn();
    bridge.state.refuse_area_once.store(true, Ordering::SeqCst);
    let app = build_lutron_adapter(LutronConfig::default(), connector).unwrap();
    let paths = harness.bus().paths();
    let owner = app.manifest().principal.clone();
    let stale = Path::new("/lutron/zone/99").unwrap();
    let id = paths
        .register_owned(stale.clone(), vec![], vec![], owner.clone())
        .unwrap();
    paths.clear_claims_for_owner(&owner);
    let started = tokio::time::Instant::now();
    harness.mount_app(app).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(bridge.read_urls_for(1), ["/area"]);
    assert_eq!(paths.resolve(&stale), Some(id));
    bridge.wait_synced(1).await;
    assert!(paths.resolve(&stale).is_none());

    assert!(started.elapsed() >= Duration::from_secs(2));
    assert_eq!(bridge.state.connections.load(Ordering::SeqCst), 1);
    assert_eq!(
        bridge
            .read_urls_for(1)
            .iter()
            .filter(|u| *u == "/area")
            .count(),
        2
    );
    assert_eq!(
        bridge.subscriptions_for(1),
        ["/zone/status", "/occupancygroup/status"]
    );
}

#[tokio::test]
async fn discovery_mounts_dimmer_switch_and_occupancy_things() {
    let harness = TestHarness::new();
    let (bridge, connector) = MockLeapBridge::spawn();
    let cfg = LutronConfig::default().with_keepalive_interval(Duration::from_secs(60));

    let app = build_lutron_adapter(cfg.clone(), connector).unwrap();
    harness.mount_app(app).await.unwrap();
    bridge.wait_synced(1).await;

    // Verify full LEAP discovery handshake and status subscriptions.
    let reads = bridge.read_urls_for(1);
    assert!(reads.contains(&"/area".to_string()));
    assert!(reads.contains(&"/device".to_string()));
    assert!(reads.contains(&"/zone".to_string()));
    assert!(reads.contains(&"/occupancygroup".to_string()));

    let subs = bridge.subscriptions_for(1);
    assert!(subs.contains(&"/zone/status".to_string()));
    assert!(subs.contains(&"/occupancygroup/status".to_string()));

    // Verify mounted Things and their declared schemas.
    let paths = harness.bus().paths();

    let dimmer_id = paths
        .resolve(&Path::new(cfg.zone_path("1")).unwrap())
        .expect("dimmer zone 1 must be mounted");
    let dimmer = paths.get(dimmer_id).unwrap();
    assert!(dimmer.schemas_emitted.contains(&schemas::switch()));
    assert!(dimmer.schemas_emitted.contains(&schemas::brightness()));
    assert!(dimmer.schemas_accepted.contains(&schemas::switch()));
    assert!(dimmer.schemas_accepted.contains(&schemas::brightness()));

    let switch_id = paths
        .resolve(&Path::new(cfg.zone_path("2")).unwrap())
        .expect("wall switch zone 2 must be mounted");
    let wall_switch = paths.get(switch_id).unwrap();
    assert_eq!(wall_switch.schemas_emitted, vec![schemas::switch()]);
    assert_eq!(wall_switch.schemas_accepted, vec![schemas::switch()]);

    let occ_id = paths
        .resolve(&Path::new(cfg.occupancy_path("1")).unwrap())
        .expect("occupancy group 1 must be mounted");
    let occ = paths.get(occ_id).unwrap();
    assert_eq!(occ.schemas_emitted, vec![schemas::occupancy()]);
    assert!(occ.schemas_accepted.is_empty());

    // Bridge controller device must not be mounted as a zone.
    assert!(paths.resolve(&Path::new("/lutron/zone/bridge").unwrap()).is_none());

    harness.shutdown();
}

#[tokio::test]
async fn realtime_occupancy_and_zone_push_emit_normalized_facts_immediately() {
    let harness = TestHarness::new();
    let (bridge, connector) = MockLeapBridge::spawn();
    let cfg = LutronConfig::default().with_keepalive_interval(Duration::from_secs(60));

    let app = build_lutron_adapter(cfg, connector).unwrap();
    harness.mount_app(app).await.unwrap();
    bridge.wait_synced(1).await;

    // 1. Push Occupied UpdateResponse -> occupancy@1 { occupied: true } immediately.
    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/occupancygroup/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "OccupancyGroupStatuses": [
                {
                    "OccupancyGroup": { "href": "/occupancygroup/1" },
                    "OccupancyStatus": "Occupied"
                }
            ]
        }
    }));

    let occupied_ev = harness
        .next_fact_matching(
            "/lutron/occupancy/1",
            schemas::occupancy(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(occupied_ev.kind, EventKind::Fact);
    assert_eq!(occupied_ev.payload, json!({ "occupied": true }));

    // 2. Push Unoccupied UpdateResponse -> occupancy@1 { occupied: false } immediately.
    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/occupancygroup/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "OccupancyGroupStatus": {
                "OccupancyGroup": { "href": "/occupancygroup/1" },
                "OccupancyStatus": "Unoccupied"
            }
        }
    }));

    let unoccupied_ev = harness
        .next_fact_matching(
            "/lutron/occupancy/1",
            schemas::occupancy(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(unoccupied_ev.payload, json!({ "occupied": false }));

    // 3. Push ZoneStatus UpdateResponse for dimmer (Level 45 -> brightness 0.45 + switch true).
    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/zone/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "ZoneStatus": {
                "Zone": { "href": "/zone/1" },
                "Level": 45
            }
        }
    }));

    let br_ev = harness
        .next_fact_matching(
            "/lutron/zone/1",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(br_ev.payload, json!({ "level": 0.45 }));

    let sw_ev = harness
        .next_fact_matching("/lutron/zone/1", schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(sw_ev.payload, json!({ "on": true }));

    // 4. Push ZoneStatus for wall switch using SwitchedLevel.
    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/zone/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "ZoneStatus": {
                "Zone": { "href": "/zone/2" },
                "SwitchedLevel": "On"
            }
        }
    }));

    let wall_sw_ev = harness
        .next_fact_matching("/lutron/zone/2", schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(wall_sw_ev.payload, json!({ "on": true }));

    harness.shutdown();
}

#[tokio::test]
async fn brightness_and_switch_requests_send_go_to_level_and_correlate_responses() {
    let harness = TestHarness::new();
    let (bridge, connector) = MockLeapBridge::spawn();
    let cfg = LutronConfig::default().with_keepalive_interval(Duration::from_secs(60));

    let app = build_lutron_adapter(cfg, connector).unwrap();
    harness.mount_app(app).await.unwrap();
    bridge.wait_synced(1).await;

    // 1. brightness@1 Request on dimmer -> GoToLevel 65 -> correlated Response + causal Facts.
    let resp = harness
        .request(
            "/lutron/zone/1",
            schemas::brightness(),
            json!({ "level": 0.65 }),
        )
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.schema, schemas::brightness());
    assert_eq!(resp.payload, json!({ "level": 0.65 }));
    assert!(resp.causality.caused_by.is_some());

    let cmds = bridge.commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].0, "/zone/1/commandprocessor");
    assert_eq!(cmds[0].1["Command"]["CommandType"], "GoToLevel");
    assert_eq!(cmds[0].1["Command"]["Parameter"][0]["Type"], "Level");
    assert_eq!(cmds[0].1["Command"]["Parameter"][0]["Value"], 65);

    let fact = harness
        .next_fact_matching(
            "/lutron/zone/1",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(fact.payload, json!({ "level": 0.65 }));
    assert!(fact.causality.caused_by.is_some());

    // 2. switch@1 Request on wall switch -> GoToLevel 100 then 0 -> correlated Responses.
    let on_resp = harness
        .request("/lutron/zone/2", schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert!(matches!(on_resp.kind, EventKind::Response { .. }));
    assert_eq!(on_resp.payload, json!({ "on": true }));

    let off_resp = harness
        .request("/lutron/zone/2", schemas::switch(), json!({ "on": false }))
        .await
        .unwrap();
    assert!(matches!(off_resp.kind, EventKind::Response { .. }));
    assert_eq!(off_resp.payload, json!({ "on": false }));

    let cmds = bridge.commands();
    assert_eq!(cmds.len(), 3);
    assert_eq!(cmds[1].0, "/zone/2/commandprocessor");
    assert_eq!(cmds[1].1["Command"]["Parameter"][0]["Value"], 100);
    assert_eq!(cmds[2].0, "/zone/2/commandprocessor");
    assert_eq!(cmds[2].1["Command"]["Parameter"][0]["Value"], 0);

    // 3. brightness@1 Request on switch-only zone returns structured adapter.error@1.
    let err_resp = harness
        .request(
            "/lutron/zone/2",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .unwrap();
    assert_eq!(err_resp.schema, schemas::adapter_error());
    let err_payload: AdapterErrorPayload = serde_json::from_value(err_resp.payload).unwrap();
    assert!(!err_payload.ok);
    assert_eq!(err_payload.code, "not_dimmable");

    // 4. Out-of-range brightness level rejected cleanly with adapter.error@1.
    let range_resp = harness
        .request(
            "/lutron/zone/1",
            schemas::brightness(),
            json!({ "level": 1.5 }),
        )
        .await
        .unwrap();
    assert_eq!(range_resp.schema, schemas::adapter_error());
    let range_err: AdapterErrorPayload = serde_json::from_value(range_resp.payload).unwrap();
    assert_eq!(range_err.code, "invalid_level");

    // 5. Unauthorized principal denied by wrath-core Grants.
    let stranger = harness
        .register_principal(
            "/principals/stranger",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .assert_request_denied(
            &stranger,
            "/lutron/zone/1",
            schemas::brightness(),
            json!({ "level": 0.2 }),
        )
        .await;

    harness.shutdown();
}

#[tokio::test]
async fn keepalive_ping_and_reconnect_resync_zone_and_occupancy_subscriptions() {
    let harness = TestHarness::new();
    let (bridge, connector) = MockLeapBridge::spawn();
    let cfg = LutronConfig::default()
        .with_keepalive_interval(Duration::from_millis(50))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100));

    let app = build_lutron_adapter(cfg.clone(), connector).unwrap();
    harness.mount_app(app).await.unwrap();
    bridge.wait_synced(1).await;

    // Record immutable ThingIds before reconnect.
    let paths = harness.bus().paths();
    let dimmer_id_before = paths
        .resolve(&Path::new(cfg.zone_path("1")).unwrap())
        .unwrap();
    let switch_id_before = paths
        .resolve(&Path::new(cfg.zone_path("2")).unwrap())
        .unwrap();
    let occ_id_before = paths
        .resolve(&Path::new(cfg.occupancy_path("1")).unwrap())
        .unwrap();

    // 1. Verify keepalive ping (/server/1/status/ping) reaches the bridge.
    tokio::time::timeout(Duration::from_secs(2), async {
        while bridge.ping_count() == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("expected LEAP keepalive ping on /server/1/status/ping");

    // 2. Drop connection 1 -> verify reconnect re-runs discovery and re-subscribes cleanly.
    harness.drain_events();
    bridge.drop_active_connection();
    bridge.wait_synced(2).await;

    let subs_conn2 = bridge.subscriptions_for(2);
    assert!(subs_conn2.contains(&"/zone/status".to_string()));
    assert!(subs_conn2.contains(&"/occupancygroup/status".to_string()));

    // Verify immutable ThingIds were preserved across reconnect.
    assert_eq!(
        paths.resolve(&Path::new(cfg.zone_path("1")).unwrap()),
        Some(dimmer_id_before)
    );
    assert_eq!(
        paths.resolve(&Path::new(cfg.zone_path("2")).unwrap()),
        Some(switch_id_before)
    );
    assert_eq!(
        paths.resolve(&Path::new(cfg.occupancy_path("1")).unwrap()),
        Some(occ_id_before)
    );

    // 3. Push fresh zone and occupancy updates on connection 2 -> normalized Facts arrive!
    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/zone/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "ZoneStatus": {
                "Zone": { "href": "/zone/1" },
                "Level": 80
            }
        }
    }));

    let br_after = harness
        .next_fact_matching(
            "/lutron/zone/1",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(br_after.payload, json!({ "level": 0.8 }));

    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/occupancygroup/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "OccupancyGroupStatus": {
                "OccupancyGroup": { "href": "/occupancygroup/1" },
                "OccupancyStatus": "Occupied"
            }
        }
    }));

    let occ_after = harness
        .next_fact_matching(
            "/lutron/occupancy/1",
            schemas::occupancy(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(occ_after.payload, json!({ "occupied": true }));

    harness.shutdown();
}

#[tokio::test]
async fn friendly_paths_mount_project_and_answer_requests_by_friendly_path() {
    let harness = TestHarness::new();
    let (bridge, connector) = MockLeapBridge::spawn();
    let cfg = LutronConfig::default()
        .with_friendly_paths(true)
        .with_keepalive_interval(Duration::from_secs(60));

    let app = build_lutron_adapter(cfg, connector).unwrap();
    harness.mount_app(app).await.unwrap();
    bridge.wait_synced(1).await;

    // Discovery mounts the human-readable paths derived from area and device names.
    let paths = harness.bus().paths();
    for expected in [
        "/lutron/area_alpha/dimmer_1",
        "/lutron/area_beta/switch_1",
        "/lutron/area_alpha/area_alpha_occupancy",
    ] {
        assert!(
            paths.resolve(&Path::new(expected).unwrap()).is_some(),
            "{expected} must be mounted"
        );
    }

    // A pushed ZoneStatus fact arrives on the friendly path.
    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/zone/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "ZoneStatus": {
                "Zone": { "href": "/zone/1" },
                "Level": 55
            }
        }
    }));

    let br_ev = harness
        .next_fact_matching(
            "/lutron/area_alpha/dimmer_1",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(br_ev.payload, json!({ "level": 0.55 }));

    // A pushed OccupancyGroupStatus fact arrives on the friendly path.
    bridge.push(json!({
        "CommuniqueType": "UpdateResponse",
        "Header": {
            "Url": "/occupancygroup/status",
            "StatusCode": "200 OK"
        },
        "Body": {
            "OccupancyGroupStatus": {
                "OccupancyGroup": { "href": "/occupancygroup/1" },
                "OccupancyStatus": "Occupied"
            }
        }
    }));

    let occ_ev = harness
        .next_fact_matching(
            "/lutron/area_alpha/area_alpha_occupancy",
            schemas::occupancy(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(occ_ev.payload, json!({ "occupied": true }));

    // A brightness@1 Request addressed by friendly path sends GoToLevel and correlates.
    let resp = harness
        .request(
            "/lutron/area_alpha/dimmer_1",
            schemas::brightness(),
            json!({ "level": 0.4 }),
        )
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.schema, schemas::brightness());
    assert_eq!(resp.payload, json!({ "level": 0.4 }));

    let cmds = bridge.commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].0, "/zone/1/commandprocessor");
    assert_eq!(cmds[0].1["Command"]["CommandType"], "GoToLevel");
    assert_eq!(cmds[0].1["Command"]["Parameter"][0]["Type"], "Level");
    assert_eq!(cmds[0].1["Command"]["Parameter"][0]["Value"], 40);

    harness.shutdown();
}

#[test]
fn leap_envelope_classification_and_tls_config_defaults() {
    let cmd = LeapMessage::go_to_level("7", 120).to_value().unwrap();
    assert_eq!(cmd["CommuniqueType"], "CreateRequest");
    assert_eq!(cmd["Header"]["Url"], "/zone/7/commandprocessor");
    assert_eq!(cmd["Body"]["Command"]["CommandType"], "GoToLevel");
    assert_eq!(cmd["Body"]["Command"]["Parameter"][0]["Value"], 100);

    let err_msg = LeapMessage {
        communique_type: CommuniqueType::ExceptionResponse,
        header: LeapHeader {
            url: "/zone/99/commandprocessor".to_string(),
            client_tag: Some("req-9".to_string()),
            status_code: Some("404 NotFound".to_string()),
            message_body_type: None,
        },
        body: None,
    };
    assert!(err_msg.check_status().is_err());

    assert_eq!(ZoneKind::classify(Some("Dimmed"), None), ZoneKind::Dimmer);
    assert_eq!(ZoneKind::classify(Some("Switched"), None), ZoneKind::Switch);
    assert_eq!(ZoneKind::classify(None, Some("PlugInDimmer")), ZoneKind::Dimmer);
    assert_eq!(ZoneKind::classify(None, Some("WallSwitch")), ZoneKind::Switch);
    assert_eq!(ZoneKind::classify(None, None), ZoneKind::Switch);

    let tls = leap_tls_config("192.0.2.10", "lutron-bridge.local", b"ca", b"cert", b"key");
    assert_eq!(tls.addr, format!("192.0.2.10:{DEFAULT_LEAP_PORT}"));
    assert!(!tls.use_webpki_roots);
    assert_eq!(tls.extra_ca_pems.len(), 1);
    assert!(tls.client_cert_pem.is_some());
    assert!(tls.client_key_pem.is_some());
}

/// Every brightness level still queued for `path`, oldest first.
async fn queued_levels(harness: &TestHarness, path: &str) -> Vec<Value> {
    let mut levels = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(path, schemas::brightness(), Duration::ZERO)
        .await
    {
        levels.push(fact.payload["level"].clone());
    }
    levels
}

/// The bridge answers a GoToLevel 65, and right after it someone turns the zone off at a
/// keypad: the bridge sends the answer and then the zone's new status on the same connection.
/// The status is the newer word; whichever task gets there first, the zone must end up
/// published as off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_push_after_a_command_is_never_overwritten_by_its_confirmation() {
    let harness = TestHarness::new();
    let (bridge, connector) = MockLeapBridge::spawn();
    let cfg = LutronConfig::default().with_keepalive_interval(Duration::from_secs(60));
    let app = build_lutron_adapter(cfg, connector).unwrap();
    harness.mount_app(app).await.unwrap();
    bridge.wait_synced(1).await;

    for round in 0..100 {
        harness.drain_events();
        bridge.state.after_command.lock().push_back(json!({
            "CommuniqueType": "UpdateResponse",
            "Header": { "Url": "/zone/status", "StatusCode": "200 OK" },
            "Body": { "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 0 } }
        }));
        let response = harness
            .request("/lutron/zone/1", schemas::brightness(), json!({ "level": 0.65 }))
            .await
            .unwrap();
        assert_eq!(response.payload, json!({ "level": 0.65 }), "round {round}");

        // The keypad's 0 is published at some point; nothing older may follow it.
        let mut levels = Vec::new();
        loop {
            let fact = harness
                .next_fact_matching("/lutron/zone/1", schemas::brightness(), Duration::from_secs(2))
                .await
                .unwrap_or_else(|_| panic!("round {round}: the keypad change was never published: {levels:?}"));
            levels.push(fact.payload["level"].clone());
            if fact.payload["level"] == json!(0.0) {
                break;
            }
        }
        levels.extend(queued_levels(&harness, "/lutron/zone/1").await);
        assert_eq!(
            levels.last(),
            Some(&json!(0.0)),
            "round {round}: the zone was turned off at a keypad, yet it was published as {levels:?}"
        );
    }
    harness.shutdown();
}
