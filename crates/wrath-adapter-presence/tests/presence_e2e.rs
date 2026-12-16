//! End-to-end tests for the Multi-Source Presence & Zone Fusion Adapter.
//!
//! All coordinates use public example geofences around a fictional city centre. Every test
//! injects an explicit [`TestClock`], so hysteresis dwell and staleness decay are fully
//! deterministic **without** ever letting an untrusted `observed_at` drive the clock.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use wrath_adapter_presence::{
    house_presence, presence, presence_signal, presence_signal_schema, sign_presence_webhook,
    FusionConfig, HousePresenceState, PresenceAdapter, PresenceAdapterConfig, PresenceClock,
    PresenceSignal, PresenceState, SignalPayload, ZoneConfig,
};
use wrath_adapter_sdk::schemas::{adapter_error, clock_tick, occupancy};
use wrath_adapter_sdk::TestHarness;
use wrath_core::{
    Adapter, Event, PrincipalId, PrincipalKind, SandboxCapability, SchemaPattern, SecretMode,
    SubscriberClass,
};

const HOME_LAT: f64 = 37.7749;
const HOME_LON: f64 = -122.4194;
const WORK_LAT: f64 = 37.8049;
const AWAY_LAT: f64 = 37.8749;

const ALICE_SECRET: &[u8] = b"presence-e2e-alice-secret-0123456789";
const BOB_SECRET: &[u8] = b"presence-e2e-bob-secret-9876543210";

fn base_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
        .expect("static test timestamp")
        .with_timezone(&Utc)
}

fn at(seconds: i64) -> DateTime<Utc> {
    base_time() + chrono::Duration::seconds(seconds)
}

/// Settable clock injected into the adapter; the *only* source of evaluation time.
#[derive(Clone)]
struct TestClock {
    now: Arc<Mutex<DateTime<Utc>>>,
}

impl TestClock {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(now)),
        }
    }

    fn set(&self, now: DateTime<Utc>) {
        let mut current = self.now.lock().expect("test clock mutex");
        *current = now;
    }

    fn handle(&self) -> PresenceClock {
        let now = Arc::clone(&self.now);
        Arc::new(move || *now.lock().expect("test clock mutex"))
    }
}

fn fusion_config() -> FusionConfig {
    FusionConfig {
        zones: vec![
            ZoneConfig::new("home", HOME_LAT, HOME_LON, 150.0).expect("valid home zone"),
            ZoneConfig::new("work", WORK_LAT, HOME_LON, 150.0).expect("valid work zone"),
        ],
        ..FusionConfig::default()
    }
}

fn adapter_config(people: &[&str]) -> PresenceAdapterConfig {
    PresenceAdapterConfig {
        people: people.iter().map(|person| (*person).to_string()).collect(),
        fusion: fusion_config(),
        ..PresenceAdapterConfig::default()
    }
}

fn gps(lat: f64, lon: f64, accuracy_m: f64, observed_at: DateTime<Utc>) -> Value {
    serde_json::to_value(PresenceSignal {
        source_id: "phone_gps".to_string(),
        observed_at: Some(observed_at),
        signal: SignalPayload::Gps {
            lat,
            lon,
            accuracy_m,
            zone_hint: None,
        },
    })
    .expect("serialize gps signal")
}

fn wifi(connected: bool, observed_at: DateTime<Utc>) -> Value {
    serde_json::to_value(PresenceSignal {
        source_id: "unifi_wifi".to_string(),
        observed_at: Some(observed_at),
        signal: SignalPayload::Wifi {
            connected,
            bssid: None,
            ssid: None,
        },
    })
    .expect("serialize wifi signal")
}

fn ble(room: &str, detected: bool, observed_at: DateTime<Utc>) -> Value {
    serde_json::to_value(PresenceSignal {
        source_id: "office_ble".to_string(),
        observed_at: Some(observed_at),
        signal: SignalPayload::Ble {
            detected,
            room: room.to_string(),
            rssi: Some(-58),
        },
    })
    .expect("serialize ble signal")
}

fn manual(state: &str) -> Value {
    serde_json::to_value(PresenceSignal {
        source_id: "manual".to_string(),
        observed_at: None,
        signal: SignalPayload::Manual {
            state: state.to_string(),
        },
    })
    .expect("serialize manual signal")
}

/// Serializes a GPS fix stamped with the real current time (for webhook tests).
fn gps_body(lat: f64, accuracy_m: f64) -> Vec<u8> {
    serde_json::to_vec(&PresenceSignal {
        source_id: "phone_gps".to_string(),
        observed_at: Some(Utc::now()),
        signal: SignalPayload::Gps {
            lat,
            lon: HOME_LON,
            accuracy_m,
            zone_hint: None,
        },
    })
    .expect("serialize gps body")
}

/// Submits a signal as root after moving the injected clock to `now`.
async fn send_signal(
    harness: &TestHarness,
    clock: &TestClock,
    person: &str,
    now: DateTime<Utc>,
    payload: Value,
) -> Event {
    clock.set(now);
    harness
        .request(
            format!("/presence/people/{person}"),
            presence_signal(),
            payload,
        )
        .await
        .expect("presence signal request should complete")
}

fn presence_from(event: &Event) -> PresenceState {
    serde_json::from_value(event.payload.clone()).expect("presence response payload")
}

fn error_code(event: &Event) -> String {
    assert_eq!(
        event.schema,
        adapter_error(),
        "expected an adapter.error@1 response, got {}",
        event.schema
    );
    event
        .payload
        .get("code")
        .and_then(Value::as_str)
        .expect("error payload carries a code")
        .to_string()
}

async fn next_presence(harness: &TestHarness, person: &str) -> PresenceState {
    let event = harness
        .next_fact_matching(
            format!("/presence/people/{person}"),
            presence(),
            Duration::from_secs(3),
        )
        .await
        .expect("presence fact should arrive");
    serde_json::from_value(event.payload).expect("presence fact payload")
}

async fn next_house(harness: &TestHarness) -> HousePresenceState {
    let event = harness
        .next_fact_matching("/presence/house", house_presence(), Duration::from_secs(3))
        .await
        .expect("house presence fact should arrive");
    serde_json::from_value(event.payload).expect("house presence payload")
}

fn register_clock(harness: &TestHarness) {
    harness
        .register_thing("/clock/test", vec![clock_tick()], Vec::new())
        .expect("register clock test Thing");
}

fn emit_tick(harness: &TestHarness, clock: &TestClock, tick_at: DateTime<Utc>, sequence: u64) {
    clock.set(tick_at);
    harness
        .emit(
            "/clock/test",
            clock_tick(),
            json!({
                "schedule": "test",
                "interval_ms": 0,
                "sequence": sequence,
                "emitted_at": tick_at,
            }),
        )
        .expect("emit clock tick");
}

async fn settled() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn single_gps_bounce_never_flips_home_to_away() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, handle) = PresenceAdapter::build_with_handle(
        adapter_config(&["alice", "carol"]).with_clock(clock.handle()),
    )
    .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    // Alice is home through two independent sources.
    let _ = send_signal(&harness, &clock, "alice", at(0), wifi(true, at(0))).await;
    let home = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            at(1),
            gps(HOME_LAT, HOME_LON, 15.0, at(1)),
        )
        .await,
    );
    assert_eq!(home.state, "home");
    assert_eq!(home.zone.as_deref(), Some("home"));
    assert!(home.confidence > 0.9);

    let house = next_house(&harness).await;
    assert!(house.occupied);
    assert_eq!(house.home_count, 1);

    // One far GPS fix must not flip her away: Wi-Fi still votes home and the dwell
    // timer has not expired.
    let bounced = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            at(5),
            gps(AWAY_LAT, HOME_LON, 20.0, at(5)),
        )
        .await,
    );
    assert_eq!(bounced.state, "home");
    assert!(bounced.confidence > 0.45 && bounced.confidence < 0.95);
    assert_eq!(bounced.sources.len(), 2);
    assert!(bounced
        .sources
        .iter()
        .any(|source| source.reported_state == "away"));
    assert!(handle.house().occupied);

    // GPS-only person: a single far fix also stays home during the dwell window.
    let carol_home = presence_from(
        &send_signal(
            &harness,
            &clock,
            "carol",
            at(10),
            gps(HOME_LAT, HOME_LON, 12.0, at(10)),
        )
        .await,
    );
    assert_eq!(carol_home.state, "home");
    let carol_bounce = presence_from(
        &send_signal(
            &harness,
            &clock,
            "carol",
            at(15),
            gps(AWAY_LAT, HOME_LON, 15.0, at(15)),
        )
        .await,
    );
    assert_eq!(carol_bounce.state, "home");
    assert_eq!(carol_bounce.confidence, 0.0);
    assert!(handle.house().occupied);
}

#[tokio::test]
async fn multi_source_departure_with_hysteresis_dwell_and_house_occupancy() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, _handle) = PresenceAdapter::build_with_handle(
        adapter_config(&["alice", "bob"]).with_clock(clock.handle()),
    )
    .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    send_signal(&harness, &clock, "alice", at(0), wifi(true, at(0))).await;
    send_signal(
        &harness,
        &clock,
        "alice",
        at(0),
        gps(HOME_LAT, HOME_LON, 15.0, at(0)),
    )
    .await;
    send_signal(&harness, &clock, "bob", at(0), wifi(true, at(0))).await;
    send_signal(
        &harness,
        &clock,
        "bob",
        at(0),
        gps(HOME_LAT, HOME_LON, 15.0, at(0)),
    )
    .await;

    // One house Fact per occupancy change: alice home (1), then bob home (2).
    let first = next_house(&harness).await;
    assert!(first.occupied);
    assert_eq!(first.home_count, 1);
    let house = next_house(&harness).await;
    assert!(house.occupied);
    assert_eq!(house.home_count, 2);
    assert_eq!(
        house.occupants,
        vec!["alice".to_string(), "bob".to_string()]
    );

    // Alice leaves: both of her sources go negative, but the dwell timer starts.
    let t1 = at(10);
    let early = presence_from(&send_signal(&harness, &clock, "alice", t1, wifi(false, t1)).await);
    assert_eq!(early.state, "home");
    let early = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            t1,
            gps(AWAY_LAT, HOME_LON, 20.0, t1),
        )
        .await,
    );
    assert_eq!(early.state, "home");

    // Still inside away_confirm_duration: home wins.
    harness.drain_events();
    emit_tick(&harness, &clock, at(70), 1);
    let still_home = next_presence(&harness, "alice").await;
    assert_eq!(still_home.state, "home");

    // Past away_confirm_duration: home -> away, Bob keeps the house occupied.
    harness.drain_events();
    emit_tick(&harness, &clock, at(140), 2);
    let departed = next_presence(&harness, "alice").await;
    assert_eq!(departed.state, "away");
    assert_eq!(departed.zone, None);

    let house = next_house(&harness).await;
    assert!(house.occupied);
    assert_eq!(house.home_count, 1);
    assert_eq!(house.occupants, vec!["bob".to_string()]);

    // Bob leaves too; after the dwell the house becomes unoccupied.
    let t3 = at(150);
    let bob_early = presence_from(&send_signal(&harness, &clock, "bob", t3, wifi(false, t3)).await);
    assert_eq!(bob_early.state, "home");
    let bob_early = presence_from(
        &send_signal(
            &harness,
            &clock,
            "bob",
            t3,
            gps(AWAY_LAT, HOME_LON, 20.0, t3),
        )
        .await,
    );
    assert_eq!(bob_early.state, "home");

    harness.drain_events();
    emit_tick(&harness, &clock, at(210), 3);
    let bob_home = next_presence(&harness, "bob").await;
    assert_eq!(bob_home.state, "home");

    harness.drain_events();
    emit_tick(&harness, &clock, at(280), 4);
    let bob_away = next_presence(&harness, "bob").await;
    assert_eq!(bob_away.state, "away");

    let house = next_house(&harness).await;
    assert!(!house.occupied);
    assert_eq!(house.home_count, 0);
    assert!(house.occupants.is_empty());
}

#[tokio::test]
async fn named_zone_fusion_and_ble_room_occupancy() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, _handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    let work = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            at(0),
            gps(WORK_LAT, HOME_LON, 15.0, at(0)),
        )
        .await,
    );
    assert_eq!(work.state, "zone:work");
    assert_eq!(work.zone.as_deref(), Some("work"));
    assert_eq!(work.room, None);

    let home = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            at(30),
            gps(HOME_LAT, HOME_LON, 15.0, at(30)),
        )
        .await,
    );
    assert_eq!(home.state, "home");

    let indoors = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            at(31),
            ble("office", true, at(31)),
        )
        .await,
    );
    assert_eq!(indoors.state, "home");
    assert_eq!(indoors.zone.as_deref(), Some("home"));
    assert_eq!(indoors.room.as_deref(), Some("office"));
}

#[tokio::test]
async fn staleness_decay_expires_stale_home_signals() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, _handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    let home =
        presence_from(&send_signal(&harness, &clock, "alice", at(0), wifi(true, at(0))).await);
    assert_eq!(home.state, "home");
    assert!(home.confidence > 0.9);

    // Within max_source_age the state holds but confidence has decayed.
    harness.drain_events();
    emit_tick(&harness, &clock, at(800), 1);
    let stale = next_presence(&harness, "alice").await;
    assert_eq!(stale.state, "home");
    assert!(stale.confidence < 0.2);

    // Past max_source_age + away_confirm_duration the person is away with zero confidence.
    harness.drain_events();
    emit_tick(&harness, &clock, at(1_100), 2);
    let gone = next_presence(&harness, "alice").await;
    assert_eq!(gone.state, "away");
    assert_eq!(gone.confidence, 0.0);
    assert!(gone.sources.is_empty());

    let house = next_house(&harness).await;
    assert!(!house.occupied);
    assert_eq!(house.home_count, 0);
}

#[tokio::test]
async fn backward_clock_tick_cannot_rewind_or_resurrect_readings() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    let home =
        presence_from(&send_signal(&harness, &clock, "alice", at(0), wifi(true, at(0))).await);
    assert_eq!(home.state, "home");

    // Far enough in the future: the only reading expires.
    harness.drain_events();
    emit_tick(&harness, &clock, at(1_100), 1);
    let expired = next_presence(&harness, "alice").await;
    assert_eq!(expired.state, "away");
    assert_eq!(expired.updated_at, at(1_100));

    // A rewound tick (clock jumped backwards) must not revive the expired reading and must
    // not move `updated_at` backwards.
    harness.drain_events();
    emit_tick(&harness, &clock, at(10), 2);
    let rewound = next_presence(&harness, "alice").await;
    assert_eq!(rewound.state, "away");
    assert_eq!(rewound.updated_at, at(1_100));
    assert!(rewound.sources.is_empty());
    assert_eq!(handle.last_eval_at(), Some(at(1_100)));
}

#[tokio::test]
async fn extreme_and_future_observed_at_are_rejected_without_panicking() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    // The audit vector: a signed six-digit year. chrono's serde parser accepts it (its
    // relaxed RFC 3339 form allows signed years), so it really does reach the engine.
    let far_future = json!({
        "source_id": "phone_gps",
        "observed_at": "+262142-12-31T23:59:59Z",
        "signal": {
            "kind": "gps",
            "lat": HOME_LAT,
            "lon": HOME_LON,
            "accuracy_m": 15.0
        }
    });
    let response = send_signal(&harness, &clock, "alice", at(0), far_future).await;
    assert_eq!(error_code(&response), "future_observed_at");

    // The pathological chrono maximum (year 262142) must also never panic end to end.
    let extreme = serde_json::to_value(PresenceSignal {
        source_id: "phone_gps".to_string(),
        observed_at: Some(DateTime::<Utc>::MAX_UTC),
        signal: SignalPayload::Gps {
            lat: HOME_LAT,
            lon: HOME_LON,
            accuracy_m: 15.0,
            zone_hint: None,
        },
    })
    .expect("serialize extreme signal");
    assert!(
        extreme["observed_at"]
            .as_str()
            .expect("observed_at is a string")
            .starts_with("+262142"),
        "the extreme timestamp really is on the wire"
    );
    let response = send_signal(&harness, &clock, "alice", at(0), extreme).await;
    assert_eq!(error_code(&response), "future_observed_at");

    // 120 seconds in the future is outside the 60 second tolerance.
    let future = at(120);
    let response = send_signal(
        &harness,
        &clock,
        "alice",
        at(0),
        gps(HOME_LAT, HOME_LON, 15.0, future),
    )
    .await;
    assert_eq!(error_code(&response), "future_observed_at");

    // Nothing was fused and the clock never moved because of the payload.
    assert!(handle.presence("alice").is_none());
    assert!(handle
        .last_eval_at()
        .is_some_and(|evaluated| evaluated <= at(0)));

    // A tiny skew inside the tolerance still works and is fused at the trusted time.
    let accepted = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            at(0),
            gps(HOME_LAT, HOME_LON, 15.0, at(30)),
        )
        .await,
    );
    assert_eq!(accepted.state, "home");
    assert_eq!(accepted.updated_at, at(0));
}

#[tokio::test]
async fn older_observed_at_cannot_overwrite_a_newer_reading() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    let home = presence_from(
        &send_signal(
            &harness,
            &clock,
            "alice",
            at(10),
            gps(HOME_LAT, HOME_LON, 15.0, at(10)),
        )
        .await,
    );
    assert_eq!(home.state, "home");

    // A replayed older reading for the same source is refused and cannot flip the state.
    let replay = send_signal(
        &harness,
        &clock,
        "alice",
        at(10),
        gps(AWAY_LAT, HOME_LON, 20.0, at(5)),
    )
    .await;
    assert_eq!(error_code(&replay), "out_of_order_observed_at");

    // The same timestamp for the same source is a replay too.
    let duplicate = send_signal(
        &harness,
        &clock,
        "alice",
        at(10),
        gps(AWAY_LAT, HOME_LON, 20.0, at(10)),
    )
    .await;
    assert_eq!(error_code(&duplicate), "out_of_order_observed_at");

    // The newer reading still wins and nothing was overwritten.
    let stored = handle.presence("alice").expect("presence stored");
    assert_eq!(stored.state, "home");
    assert_eq!(stored.sources.len(), 1);
}

#[tokio::test]
async fn manual_override_requires_human_origin() {
    let harness = TestHarness::new();
    let clock = TestClock::new(base_time());
    let (app, _handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    let adapter_principal = harness
        .register_principal(
            "/adapters/other",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("register adapter principal");
    let agent_principal = harness
        .register_principal(
            "/agents/planner",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .expect("register agent principal");

    for principal in [&adapter_principal, &agent_principal] {
        harness
            .allow(
                principal,
                wrath_core::BusAction::Request,
                "/presence/people/alice",
                SchemaPattern::Exact(presence_signal()),
            )
            .expect("grant request");
        harness
            .allow(
                principal,
                wrath_core::BusAction::Receive,
                "/presence/**",
                SchemaPattern::Any,
            )
            .expect("grant receive");
    }

    clock.set(at(0));
    for principal in [&adapter_principal, &agent_principal] {
        let response = harness
            .request_as(
                principal,
                "/presence/people/alice",
                presence_signal(),
                manual("home"),
                2_000,
            )
            .await
            .expect("manual override request completes");
        assert_eq!(error_code(&response), "forbidden_origin");
    }

    // A verified human (root) may still override manually.
    clock.set(at(1));
    let human = harness
        .request("/presence/people/alice", presence_signal(), manual("home"))
        .await
        .expect("human manual override");
    assert_eq!(human.schema, presence());
    let presence = presence_from(&human);
    assert_eq!(presence.state, "home");
}

#[tokio::test]
async fn agent_origin_is_never_laundered_into_a_clean_fact() {
    let harness = TestHarness::new();
    register_clock(&harness);
    let clock = TestClock::new(base_time());
    let (app, _handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    let agent = harness
        .register_principal(
            "/agents/planner",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .expect("register agent principal");
    harness
        .allow(
            &agent,
            wrath_core::BusAction::Request,
            "/presence/people/alice",
            SchemaPattern::Exact(presence_signal()),
        )
        .expect("grant request");
    harness
        .allow(
            &agent,
            wrath_core::BusAction::Receive,
            "/presence/**",
            SchemaPattern::Any,
        )
        .expect("grant receive");

    clock.set(at(0));
    let response = harness
        .request_as(
            &agent,
            "/presence/people/alice",
            presence_signal(),
            gps(HOME_LAT, HOME_LON, 15.0, at(0)),
            2_000,
        )
        .await
        .expect("agent gps request");
    assert_eq!(response.schema, presence());
    // The correlated Response is derived from the agent's Request; the Fact below must be
    // derived from that very same Request.
    let request_id = response
        .causality
        .caused_by
        .expect("a Response is causally linked to its Request");

    // The presence Fact must stay tainted and causally derived from the agent's Request.
    let fact = harness
        .next_fact_matching("/presence/people/alice", presence(), Duration::from_secs(3))
        .await
        .expect("presence fact");
    assert!(
        fact.provenance().llm_derived,
        "agent-derived presence must stay llm-tainted"
    );
    assert_eq!(fact.causality.caused_by, Some(request_id));

    // The house occupancy Fact is tainted too.
    let house = harness
        .next_fact_matching("/presence/house", occupancy(), Duration::from_secs(3))
        .await
        .expect("occupancy fact");
    assert!(house.provenance().llm_derived);

    // A later tick emits a Fact with no inbound Request, yet the stored tainted trigger
    // keeps the provenance tainted instead of laundering it down to `Origin::Adapter`.
    harness.drain_events();
    emit_tick(&harness, &clock, at(60), 1);
    let ticked = harness
        .next_fact_matching("/presence/people/alice", presence(), Duration::from_secs(3))
        .await
        .expect("ticked presence fact");
    assert!(
        ticked.provenance().llm_derived,
        "a tick must not launder the provenance of an agent-sourced reading"
    );
    assert!(ticked.causality.caused_by.is_some());
}

#[tokio::test]
async fn webhook_adapter_is_external_untrusted_and_declares_per_person_secrets() {
    // Without a webhook the adapter is a trusted local adapter and declares no secret.
    let plain = PresenceAdapter::build(
        adapter_config(&["alice"]).with_webhook_person_secret("alice", vec![3u8; 32]),
    )
    .expect("build plain adapter");
    assert_eq!(plain.manifest().principal_kind, PrincipalKind::Adapter);
    assert!(!plain
        .manifest()
        .sandbox
        .iter()
        .any(|cap| matches!(cap, SandboxCapability::Secret(_))));

    let mut config = adapter_config(&["alice"]).with_webhook_person_secret("alice", vec![7u8; 32]);
    config.webhook_bind = Some("127.0.0.1:0".parse().expect("loopback bind address"));
    let webhook = PresenceAdapter::build(config).expect("build webhook adapter");
    assert_eq!(
        webhook.manifest().principal_kind,
        PrincipalKind::ExternalUntrusted
    );

    let handles: Vec<String> = webhook
        .manifest()
        .sandbox
        .iter()
        .filter_map(|cap| match cap {
            SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle }) => {
                Some(handle.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(handles, vec!["secret://presence/webhook/alice".to_string()]);

    // M15: raw coordinates/BSSIDs are live-only.
    assert!(presence_signal_schema().ephemeral);
}

#[tokio::test]
async fn signed_gps_webhook_e2e_and_security_rejections() {
    let harness = TestHarness::new();
    let mut config = adapter_config(&["alice", "bob"])
        .with_webhook_person_secret("alice", ALICE_SECRET.to_vec())
        .with_webhook_person_secret("bob", BOB_SECRET.to_vec());
    config.webhook_bind = Some("127.0.0.1:0".parse().expect("loopback bind address"));

    let (app, handle) = PresenceAdapter::build_with_handle(config).expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    let addr = handle.wait_bound_addr().await.expect("webhook binds");

    let client = reqwest::Client::new();
    let body = gps_body(HOME_LAT, 15.0);

    let timestamp = Utc::now().timestamp();
    let signature = sign_presence_webhook(ALICE_SECRET, "alice", timestamp, &body);
    let response = client
        .post(format!("http://{addr}/webhook/presence/alice"))
        .header("X-Wrath-Timestamp", timestamp.to_string())
        .header("X-Wrath-Signature", signature.clone())
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("webhook POST");
    assert_eq!(response.status().as_u16(), 202);

    let presence = next_presence(&harness, "alice").await;
    assert_eq!(presence.state, "home");
    assert_eq!(presence.zone.as_deref(), Some("home"));

    // (a) Replaying the exact same valid request is refused.
    let replay = client
        .post(format!("http://{addr}/webhook/presence/alice"))
        .header("X-Wrath-Timestamp", timestamp.to_string())
        .header("X-Wrath-Signature", signature.clone())
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("replayed webhook POST");
    assert_eq!(replay.status().as_u16(), 401);

    // (b) Alice's signature is bound to Alice's path: it cannot be replayed at Bob.
    let cross_person = client
        .post(format!("http://{addr}/webhook/presence/bob"))
        .header("X-Wrath-Timestamp", timestamp.to_string())
        .header("X-Wrath-Signature", signature.clone())
        .body(body.clone())
        .send()
        .await
        .expect("cross-person webhook POST");
    assert_eq!(cross_person.status().as_u16(), 401);

    // (c) An unknown person slug is indistinguishable from a bad signature (no enumeration).
    let unknown = client
        .post(format!("http://{addr}/webhook/presence/mallory"))
        .header("X-Wrath-Timestamp", timestamp.to_string())
        .header("X-Wrath-Signature", signature.clone())
        .body(body.clone())
        .send()
        .await
        .expect("unknown person webhook POST");
    assert_eq!(unknown.status().as_u16(), 401);
    assert_eq!(
        unknown.status(),
        replay.status(),
        "authentication failures must be uniform"
    );

    // A forged signature is refused.
    let forged = {
        let mut forged = signature.clone().into_bytes();
        let last = forged.last_mut().expect("signature is non-empty");
        *last = if *last == b'0' { b'1' } else { b'0' };
        String::from_utf8(forged).expect("signature is utf-8")
    };
    let response = client
        .post(format!("http://{addr}/webhook/presence/alice"))
        .header("X-Wrath-Timestamp", timestamp.to_string())
        .header("X-Wrath-Signature", forged)
        .body(body.clone())
        .send()
        .await
        .expect("forged webhook POST");
    assert_eq!(response.status().as_u16(), 401);

    // Uppercase hex is the same signature (L18). A fresh fix is used so this is genuinely a
    // new reading rather than a replayed one.
    let fresh = gps_body(HOME_LAT, 15.0);
    let response = client
        .post(format!("http://{addr}/webhook/presence/alice"))
        .header("X-Wrath-Timestamp", (timestamp + 1).to_string())
        .header(
            "X-Wrath-Signature",
            sign_presence_webhook(ALICE_SECRET, "alice", timestamp + 1, &fresh).to_uppercase(),
        )
        .body(fresh)
        .send()
        .await
        .expect("uppercase signature webhook POST");
    assert_eq!(response.status().as_u16(), 202);

    // Stale timestamp outside the five-minute replay window.
    let stale_timestamp = timestamp - 1_000;
    let stale_signature = sign_presence_webhook(ALICE_SECRET, "alice", stale_timestamp, &body);
    let response = client
        .post(format!("http://{addr}/webhook/presence/alice"))
        .header("X-Wrath-Timestamp", stale_timestamp.to_string())
        .header("X-Wrath-Signature", stale_signature)
        .body(body.clone())
        .send()
        .await
        .expect("stale webhook POST");
    assert_eq!(response.status().as_u16(), 401);

    // (d) Only GPS may arrive over the GPS webhook.
    for rejected in [
        serde_json::to_vec(&PresenceSignal {
            source_id: "unifi_wifi".to_string(),
            observed_at: Some(Utc::now()),
            signal: SignalPayload::Wifi {
                connected: true,
                bssid: None,
                ssid: None,
            },
        })
        .expect("serialize wifi body"),
        serde_json::to_vec(&PresenceSignal {
            source_id: "manual".to_string(),
            observed_at: Some(Utc::now()),
            signal: SignalPayload::Manual {
                state: "home".to_string(),
            },
        })
        .expect("serialize manual body"),
    ] {
        let rejected_signature = sign_presence_webhook(ALICE_SECRET, "alice", timestamp, &rejected);
        let response = client
            .post(format!("http://{addr}/webhook/presence/alice"))
            .header("X-Wrath-Timestamp", timestamp.to_string())
            .header("X-Wrath-Signature", rejected_signature)
            .body(rejected)
            .send()
            .await
            .expect("non-gps webhook POST");
        assert_eq!(response.status().as_u16(), 400);
    }

    // Out-of-range coordinates are rejected before fusion.
    let invalid_body = serde_json::to_vec(&PresenceSignal {
        source_id: "phone_gps".to_string(),
        observed_at: Some(Utc::now()),
        signal: SignalPayload::Gps {
            lat: 95.0,
            lon: HOME_LON,
            accuracy_m: 10.0,
            zone_hint: None,
        },
    })
    .expect("serialize invalid body");
    let invalid_signature = sign_presence_webhook(ALICE_SECRET, "alice", timestamp, &invalid_body);
    let response = client
        .post(format!("http://{addr}/webhook/presence/alice"))
        .header("X-Wrath-Timestamp", timestamp.to_string())
        .header("X-Wrath-Signature", invalid_signature)
        .body(invalid_body)
        .send()
        .await
        .expect("invalid payload webhook POST");
    assert_eq!(response.status().as_u16(), 400);
}

#[tokio::test]
async fn grant_enforcement_blocks_unauthorized_signal_injection() {
    let harness = TestHarness::new();
    let clock = TestClock::new(base_time());
    let (app, _handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    let principal = harness
        .register_principal(
            "/users/tester",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("register principal");

    clock.set(at(0));
    harness
        .assert_request_denied(
            &principal,
            "/presence/people/alice",
            presence_signal(),
            gps(HOME_LAT, HOME_LON, 10.0, at(0)),
        )
        .await;
}

#[tokio::test]
async fn principal_id_root_is_the_human_override_path() {
    let harness = TestHarness::new();
    let clock = TestClock::new(base_time());
    let (app, _handle) =
        PresenceAdapter::build_with_handle(adapter_config(&["alice"]).with_clock(clock.handle()))
            .expect("build presence adapter");
    harness.mount_app(app).await.expect("mount adapter");
    settled().await;

    clock.set(at(0));
    let response = harness
        .request("/presence/people/alice", presence_signal(), manual("away"))
        .await
        .expect("root manual override");
    assert_eq!(response.schema, presence());
    let presence = presence_from(&response);
    assert_eq!(presence.state, "away");

    // Root is the canonical human principal.
    assert_eq!(
        PrincipalId::root(),
        PrincipalId::new("/principals/root").expect("root principal path")
    );
}
