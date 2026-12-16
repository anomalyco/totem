#![cfg(feature = "host")]

//! End-to-end proof that the pure media codec runs correctly under the SDK's
//! `StreamInterpreter` with every effect supplied by the host.
//!
//! The transport here is [`MockMediaTransport`]: deterministic, in-memory, no clock and no
//! network. Everything else is real — a hardened `wrath_core` [`EventBus`](wrath_core::EventBus)
//! and `Supervisor` (via [`TestHarness`]), the adapter's own manifest grants, the diff engine,
//! the command route and the correlated response path.
//!
//! What the tests pin down:
//!
//! - every seeded player becomes a `media_player@1` fact at `/media/players/<id>` and carries
//!   `provenance.tainted_by_external`, because vendor text is never local truth;
//! - the adapter's own `media.status@1` thing at `/media/status` reports the player count, the
//!   lifetime budget and the transport health, so a spent budget or a broken endpoint is a
//!   fact rather than silence;
//! - an unchanged snapshot emits no duplicate fact;
//! - a `media_player@1` request produces a correlated `adapter.ack@1` and reaches the transport
//!   exactly once;
//! - an unknown thing and an invalid command produce a correlated `adapter.error@1` with the
//!   right `code`, and never reach the transport;
//! - a player that vanishes from the transport is removed and stops accepting commands;
//! - a burst of requests arriving while snapshots are in flight still yields the state the
//!   commands caused, because `recv` is cancellation-safe;
//! - a transport that keeps failing stops the adapter, and one that fails once recovers.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use wrath_adapter_media::{
    build_media_interpreter_with_period, build_media_interpreter_with_policy,
    media_player_schema_name, media_status_schema_name, MediaCommand, MediaConfig, MediaDialect,
    MediaTransport, MediaTransportError, MockMediaTransport, PlaybackState, RawPlayer,
    DEFAULT_MIN_FAILURE_WINDOW, MAX_CONSECUTIVE_SNAPSHOT_FAILURES, MAX_KNOWN_PLAYERS,
    MAX_LIFETIME_PLAYERS,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterStatus, Event, EventKind, Origin, Path, PrincipalId, SchemaName,
};
use wrath_adapter_sdk::{adapter_ack_name, adapter_error_name, TestHarness};

/// Snapshot interval used by every fixture: fast enough to observe a change promptly, slow
/// enough that the interpreter is not busy-looping.
const SNAPSHOT_PERIOD: Duration = Duration::from_millis(50);

/// How long a test waits for a fact or a response before failing.
const AWAIT: Duration = Duration::from_secs(5);

/// The minimum span the fatal failure bound requires in the fixtures that expect a broken
/// transport to stop the adapter.
///
/// The default is [`wrath_adapter_media::DEFAULT_MIN_FAILURE_WINDOW`], one default snapshot
/// period, which would make a failure test take half a minute. The bound itself — count *and*
/// span — is exercised against the default in the crate's unit tests; here the window is only
/// shortened so the same policy can be observed end to end in well under a second.
const FAILURE_WINDOW: Duration = Duration::from_millis(200);

/// Where the adapter's own status thing lives.
const STATUS_PATH: &str = "/media/status";

/// The six seeded players, one per dialect.
const SEEDED_PLAYERS: &[&str] = &[
    "player-apple-tv",
    "player-cast",
    "player-generic",
    "player-sonos",
    "player-speaker",
    "player-tv",
];

/// A transport that can be slowed down and made to fail, so the frame transport's
/// cancellation safety and failure policy can be observed through a real interpreter.
struct ScriptedTransport {
    players: Mutex<Vec<RawPlayer>>,
    snapshot_delay: Duration,
    failures: AtomicUsize,
    snapshots: AtomicUsize,
    /// When set, every snapshot reports a fresh set of ids instead of `players`.
    rotating: AtomicBool,
    /// The ids the last rotating snapshot reported.
    last_round: Mutex<Vec<String>>,
}

impl ScriptedTransport {
    fn new(snapshot_delay: Duration, failures: usize) -> Self {
        Self {
            players: Mutex::new(vec![RawPlayer {
                id: "player-tv".to_string(),
                dialect: MediaDialect::Generic,
                raw: json!({ "state": "idle" }),
            }]),
            snapshot_delay,
            failures: AtomicUsize::new(failures),
            snapshots: AtomicUsize::new(0),
            rotating: AtomicBool::new(false),
            last_round: Mutex::new(Vec::new()),
        }
    }

    /// A transport that answers every snapshot with a brand-new set of ids: the shape that
    /// would register one permanent path per snapshot if nothing bounded it.
    fn rotating() -> Self {
        let transport = Self::new(Duration::ZERO, 0);
        transport.rotating.store(true, Ordering::SeqCst);
        transport
    }

    /// The ids the most recent rotating snapshot reported.
    fn last_round_ids(&self) -> Vec<String> {
        self.last_round
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn snapshots(&self) -> usize {
        self.snapshots.load(Ordering::SeqCst)
    }

    fn set_state(&self, state: &str) {
        let mut guard = self
            .players
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard[0].raw = json!({ "state": state });
    }
}

#[async_trait]
impl MediaTransport for ScriptedTransport {
    async fn snapshot(&self) -> Result<Vec<RawPlayer>, MediaTransportError> {
        let attempt = self.snapshots.fetch_add(1, Ordering::SeqCst) + 1;
        if !self.snapshot_delay.is_zero() {
            tokio::time::sleep(self.snapshot_delay).await;
        }
        if self.failures.load(Ordering::SeqCst) > 0 {
            self.failures.fetch_sub(1, Ordering::SeqCst);
            return Err(MediaTransportError::UnexpectedStatus { status: 503 });
        }
        if self.rotating.load(Ordering::SeqCst) {
            let ids: Vec<String> = (0..MAX_KNOWN_PLAYERS)
                .map(|index| format!("rotating-{attempt}-{index}"))
                .collect();
            let players = ids
                .iter()
                .map(|id| RawPlayer {
                    id: id.clone(),
                    dialect: MediaDialect::Generic,
                    raw: json!({ "state": "playing" }),
                })
                .collect();
            *self
                .last_round
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = ids;
            return Ok(players);
        }
        Ok(self
            .players
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone())
    }

    async fn control(
        &self,
        player: &str,
        command: &MediaCommand,
    ) -> Result<RawPlayer, MediaTransportError> {
        if player != "player-tv" {
            return Err(MediaTransportError::UnknownPlayer {
                player: player.to_string(),
            });
        }
        if let MediaCommand::Pause = command {
            self.set_state("paused");
        }
        Ok(RawPlayer {
            id: player.to_string(),
            dialect: MediaDialect::Generic,
            raw: self
                .players
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
                .raw
                .clone(),
        })
    }
}

struct Fixture {
    harness: TestHarness,
    mock: Arc<MockMediaTransport>,
}

async fn boot() -> Fixture {
    let harness = TestHarness::new();
    let mock = Arc::new(MockMediaTransport::seeded());
    let bindings = MediaConfig::new()
        .into_stream_bindings()
        .expect("media bindings are valid");
    let interpreter = Arc::new(
        build_media_interpreter_with_period(Arc::clone(&mock), bindings, SNAPSHOT_PERIOD)
            .expect("interpreter builds"),
    );

    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("interpreter mounts");
    interpreter
        .wait_ready()
        .await
        .expect("interpreter is ready");

    Fixture { harness, mock }
}

/// Mounts a scripted transport and returns the harness plus a handle on the transport.
async fn boot_scripted(transport: Arc<ScriptedTransport>) -> TestHarness {
    boot_scripted_with_window(transport, DEFAULT_MIN_FAILURE_WINDOW).await
}

/// Mounts a scripted transport with an explicit minimum failure span.
async fn boot_scripted_with_window(
    transport: Arc<ScriptedTransport>,
    min_failure_window: Duration,
) -> TestHarness {
    let harness = TestHarness::new();
    let bindings = MediaConfig::new()
        .into_stream_bindings()
        .expect("media bindings are valid");
    let interpreter = Arc::new(
        build_media_interpreter_with_policy(
            Arc::clone(&transport),
            bindings,
            SNAPSHOT_PERIOD,
            min_failure_window,
        )
        .expect("interpreter builds"),
    );
    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("interpreter mounts");
    interpreter
        .wait_ready()
        .await
        .expect("interpreter is ready");
    harness
}

fn player_path(id: &str) -> String {
    format!("/media/players/{id}")
}

/// The `media_player@1` schema name. The tag is this crate's own constant, so a parse failure
/// would be a bug in `wrath-core`'s grammar rather than in the test.
fn schema() -> SchemaName {
    media_player_schema_name().expect("media_player@1 is a valid schema tag")
}

/// The `media.status@1` schema name: the adapter's own view of its transport, not a player.
fn status_schema() -> SchemaName {
    media_status_schema_name().expect("media.status@1 is a valid schema tag")
}

async fn await_fact(fixture: &Fixture, id: &str) -> Event {
    fixture
        .harness
        .next_fact_matching(player_path(id), schema(), AWAIT)
        .await
        .unwrap_or_else(|err| panic!("a media_player@1 fact for {id} should arrive: {err}"))
}

/// Awaits the next `media.status@1` fact on a harness.
async fn await_status(harness: &TestHarness) -> Event {
    harness
        .next_fact_matching(STATUS_PATH, status_schema(), AWAIT)
        .await
        .expect("the adapter publishes its own status")
}

/// Awaits status facts until one reports that the last snapshot succeeded.
///
/// A degraded status is published first and stays buffered, so a reader that wants the
/// recovery has to keep reading rather than take the first status it sees.
async fn await_healthy_status(harness: &TestHarness) -> Event {
    let deadline = tokio::time::Instant::now() + AWAIT;
    loop {
        let status = await_status(harness).await;
        if status.payload["last_snapshot_ok"] == json!(true) {
            return status;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no healthy status arrived: {}",
            status.payload
        );
    }
}

/// Sends one request as root and returns the correlated response, asserting the correlation id
/// of the response matches the request that caused it.
async fn request(fixture: &Fixture, path: &str, payload: serde_json::Value) -> Event {
    let parsed = Path::new(path).expect("valid path");
    let thing_id = fixture
        .harness
        .bus()
        .paths()
        .resolve(&parsed)
        .unwrap_or_else(|| panic!("{path} should be mounted"));
    let event = Event::request(
        thing_id,
        parsed,
        schema(),
        payload,
        2_000,
        PrincipalId::root(),
        Origin::Human,
    );
    let correlation = match event.kind {
        EventKind::Request { correlation_id, .. } => correlation_id,
        ref other => panic!("a request event was built, got {other:?}"),
    };

    let response = fixture
        .harness
        .bus()
        .request(event)
        .await
        .expect("the bus answers the request");
    assert_eq!(
        response.kind,
        EventKind::Response {
            correlation_id: correlation
        },
        "the response must be correlated with its request"
    );
    response
}

/// Submits one request straight onto the bus and returns the correlated response.
async fn request_on(harness: &TestHarness, path: &str, payload: serde_json::Value) -> Event {
    let parsed = Path::new(path).expect("valid path");
    let thing_id = harness
        .bus()
        .paths()
        .resolve(&parsed)
        .unwrap_or_else(|| panic!("{path} should be mounted"));
    let event = Event::request(
        thing_id,
        parsed,
        schema(),
        payload,
        2_000,
        PrincipalId::root(),
        Origin::Human,
    );
    harness
        .bus()
        .request(event)
        .await
        .expect("the bus answers the request")
}

#[tokio::test]
async fn every_player_becomes_a_tainted_fact_under_the_owned_prefix() {
    let fixture = boot().await;

    let mut facts = std::collections::HashMap::new();
    for id in SEEDED_PLAYERS {
        let fact = await_fact(&fixture, id).await;
        assert_eq!(fact.path.as_str(), player_path(id));
        assert_eq!(fact.schema, schema());
        assert!(
            fact.provenance().tainted_by_external,
            "{id}: vendor text must never arrive as local, trustworthy state"
        );
        assert_eq!(fact.emitter.as_str(), "/adapters/media");
        assert!(
            fact.payload["state"].is_string(),
            "{id}: every payload carries a normalized state: {}",
            fact.payload
        );
        assert!(
            fact.payload["muted"].is_boolean(),
            "{id}: every payload carries a mute flag: {}",
            fact.payload
        );
        facts.insert(*id, fact);
    }

    // The seeded TV reports a percentage volume, a programme title, an app and an input.
    let tv = &facts["player-tv"];
    assert_eq!(tv.payload["state"], "idle");
    assert_eq!(tv.payload["volume"], 0.25);
    assert_eq!(tv.payload["title"], "Example Programme");
    assert_eq!(tv.payload["app"], "live-tv");
    assert_eq!(tv.payload["source"], "hdmi-1");

    // A Sonos-style player keeps its nested track metadata.
    let sonos = &facts["player-sonos"];
    assert_eq!(sonos.payload["state"], "playing");
    assert_eq!(sonos.payload["artist"], "Example Artist E");

    // A Cast-style player keeps its nested volume object.
    let cast = &facts["player-cast"];
    assert_eq!(cast.payload["volume"], 0.5);
    assert_eq!(cast.payload["title"], "Example Clip");

    // The adapter's own view of its transport is a thing too, under the same owned prefix.
    let status = await_status(&fixture.harness).await;
    assert_eq!(status.path.as_str(), STATUS_PATH);
    assert_eq!(status.schema, status_schema());
    assert_eq!(status.emitter.as_str(), "/adapters/media");
    assert_eq!(status.payload["snapshot_players"], SEEDED_PLAYERS.len());
    assert_eq!(status.payload["published_players"], SEEDED_PLAYERS.len());
    assert_eq!(status.payload["skipped_players"], 0);
    assert_eq!(status.payload["lifetime_players"], SEEDED_PLAYERS.len());
    assert_eq!(status.payload["lifetime_budget"], MAX_LIFETIME_PLAYERS);
    assert_eq!(status.payload["budget_exhausted"], false);
    assert_eq!(status.payload["consecutive_failures"], 0);
    assert_eq!(status.payload["last_snapshot_ok"], true);
    assert_eq!(status.payload["degraded"], false);

    fixture.harness.shutdown();
}

#[tokio::test]
async fn the_status_thing_is_not_a_command_target() {
    // The status thing is mounted under the owned prefix and accepts the command schema like
    // every other thing, so the codec must refuse it: it is not a player.
    let fixture = boot().await;
    let _first = await_fact(&fixture, "player-tv").await;

    let response = request(&fixture, STATUS_PATH, json!({ "action": "play" })).await;
    assert_eq!(response.schema, adapter_error_name());
    assert_eq!(response.payload["code"], "unknown_thing");
    assert!(
        fixture.mock.commands().is_empty(),
        "the status thing must never reach the transport"
    );

    fixture.harness.shutdown();
}

#[tokio::test]
async fn an_unchanged_snapshot_emits_no_duplicate_fact() {
    let fixture = boot().await;
    let _first = await_fact(&fixture, "player-tv").await;

    fixture.harness.drain_events();
    // Several snapshot periods pass with the mock unchanged.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        fixture
            .harness
            .next_fact_matching(
                player_path("player-tv"),
                schema(),
                Duration::from_millis(200),
            )
            .await
            .is_err(),
        "an unchanged snapshot must not re-emit a media_player@1 fact"
    );
    assert!(
        fixture
            .harness
            .next_fact_matching(STATUS_PATH, status_schema(), Duration::from_millis(200))
            .await
            .is_err(),
        "the status thing is an upsert, so an unchanged status must not re-emit every snapshot"
    );

    // A change on the player does emit exactly one new fact.
    fixture.harness.drain_events();
    assert!(fixture.mock.set_state("player-tv", PlaybackState::Playing));
    let changed = await_fact(&fixture, "player-tv").await;
    assert_eq!(changed.payload["state"], "playing");

    fixture.harness.shutdown();
}

#[tokio::test]
async fn a_command_is_acked_and_reaches_the_transport_exactly_once() {
    let fixture = boot().await;
    let _first = await_fact(&fixture, "player-tv").await;
    assert!(fixture.mock.commands().is_empty());

    let response = request(
        &fixture,
        &player_path("player-tv"),
        json!({ "action": "pause" }),
    )
    .await;

    assert_eq!(response.schema, adapter_ack_name());
    assert_eq!(response.payload["ok"], true);
    assert!(
        response.provenance().tainted_by_external,
        "an ack from an external adapter must stay tainted"
    );

    let log = fixture.mock.commands();
    assert_eq!(log.len(), 1, "exactly one command reached the transport");
    assert_eq!(log[0].player, "player-tv");
    assert_eq!(log[0].command, MediaCommand::Pause);

    // The command woke the frame transport, so the new state is published without waiting for
    // the next tick.
    let fact = await_fact(&fixture, "player-tv").await;
    assert_eq!(fact.payload["state"], "paused");

    fixture.harness.shutdown();
}

#[tokio::test]
async fn an_unknown_thing_and_invalid_commands_are_correlated_errors() {
    let fixture = boot().await;
    let _first = await_fact(&fixture, "player-tv").await;

    // A payload that is not a `media_player@1` command never reaches the codec.
    let malformed = request(
        &fixture,
        &player_path("player-tv"),
        json!({ "action": "explode" }),
    )
    .await;
    assert_eq!(malformed.schema, adapter_error_name());
    assert_eq!(malformed.payload["ok"], false);
    assert_eq!(malformed.payload["code"], "invalid_command");
    assert!(malformed.provenance().tainted_by_external);

    // A well-formed command the codec refuses (volume out of range) is reported by the pure
    // validator, still before any transport call.
    let unsupported = request(
        &fixture,
        &player_path("player-tv"),
        json!({ "action": "set_volume", "volume": 5.0 }),
    )
    .await;
    assert_eq!(unsupported.schema, adapter_error_name());
    assert_eq!(unsupported.payload["code"], "unsupported_command");

    // A thing mounted on the bus that this adapter does not own is not a command target.
    fixture
        .harness
        .register_thing(player_path("player-ghost"), vec![schema()], vec![schema()])
        .expect("ghost thing registers");
    let unknown = request(
        &fixture,
        &player_path("player-ghost"),
        json!({ "action": "play" }),
    )
    .await;
    assert_eq!(unknown.schema, adapter_error_name());
    assert_eq!(unknown.payload["code"], "unknown_thing");

    assert!(
        fixture.mock.commands().is_empty(),
        "no rejected request may reach the transport"
    );

    fixture.harness.shutdown();
}

#[tokio::test]
async fn a_vanished_player_is_removed_and_stops_accepting_commands() {
    let fixture = boot().await;
    let _first = await_fact(&fixture, "player-cast").await;
    assert!(fixture.mock.remove_player("player-cast"));

    // Removal is applied on the next snapshot; the path stays mounted but the thing becomes
    // inactive, so a command to it is answered with `unknown_thing` instead of acting.
    let mut code = String::new();
    for _ in 0..80 {
        let response = request(
            &fixture,
            &player_path("player-cast"),
            json!({ "action": "play" }),
        )
        .await;
        code = response
            .payload
            .get("code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if code == "unknown_thing" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        code, "unknown_thing",
        "a player the transport no longer reports must stop accepting commands"
    );

    // The remaining players are untouched.
    let tv = await_fact(&fixture, "player-tv").await;
    assert_eq!(tv.payload["state"], "idle");

    fixture.harness.shutdown();
}

#[tokio::test]
async fn a_burst_of_requests_during_in_flight_snapshots_still_publishes_the_result() {
    // Each snapshot takes longer than the interval, so a request almost always arrives while a
    // fetch is in flight and the interpreter drops the `recv` future. The request stream here
    // is *sustained*: without a cancellation-safe `recv`, every in-flight snapshot would be
    // cancelled by the next request and the state the commands caused would never be published.
    let transport = Arc::new(ScriptedTransport::new(Duration::from_millis(60), 0));
    let harness = Arc::new(boot_scripted(Arc::clone(&transport)).await);

    let first = harness
        .next_fact_matching(player_path("player-tv"), schema(), AWAIT)
        .await
        .expect("the first snapshot becomes a fact");
    assert_eq!(first.payload["state"], "idle");
    harness.drain_events();

    let stop = Arc::new(AtomicBool::new(true));
    let pump = {
        let harness = Arc::clone(&harness);
        let stop = Arc::clone(&stop);
        tokio::spawn(async move {
            let mut sent = 0usize;
            while stop.load(Ordering::SeqCst) {
                let response = request_on(
                    &harness,
                    &player_path("player-tv"),
                    json!({ "action": "pause" }),
                )
                .await;
                assert_eq!(response.schema, adapter_ack_name(), "{response:?}");
                sent += 1;
            }
            sent
        })
    };

    // While the request stream is still running, the state it caused must arrive.
    let paused = harness
        .next_fact_matching(player_path("player-tv"), schema(), AWAIT)
        .await
        .expect("a post-command snapshot is still delivered under a sustained request stream");
    assert_eq!(
        paused.payload["state"], "paused",
        "the final state must be current"
    );

    stop.store(false, Ordering::SeqCst);
    let sent = pump.await.expect("the request stream finishes");
    assert!(
        sent >= 3,
        "the burst really did overlap in-flight snapshots (sent {sent})"
    );
    assert!(
        transport.snapshots() >= 2,
        "snapshots were taken while requests were arriving"
    );

    harness.shutdown();
}

#[tokio::test]
async fn a_transport_that_always_fails_stops_the_adapter() {
    let transport = Arc::new(ScriptedTransport::new(Duration::ZERO, usize::MAX));
    let harness = boot_scripted_with_window(Arc::clone(&transport), FAILURE_WINDOW).await;
    let principal = PrincipalId::new("/adapters/media").expect("principal");

    // The failures are visible on the bus while they accumulate: the status thing reports the
    // count, so a broken endpoint never looks like a quiet one.
    let degraded = await_status(&harness).await;
    assert_eq!(degraded.payload["last_snapshot_ok"], false);
    assert_eq!(degraded.payload["degraded"], true);
    assert!(
        degraded.payload["consecutive_failures"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "the failure count must be published: {}",
        degraded.payload
    );
    assert_eq!(
        degraded.payload["published_players"], 0,
        "a failed attempt publishes no player"
    );

    let mut status = None;
    for _ in 0..200 {
        if let Some(current) = harness.supervisor().status(&principal) {
            if matches!(current, AdapterStatus::Failed { .. }) {
                status = Some(current);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    match status {
        Some(AdapterStatus::Failed { message }) => {
            assert!(
                message.contains("media snapshot failed"),
                "the supervisor must report why: {message}"
            );
        }
        other => panic!("a permanently broken transport must stop the adapter, got {other:?}"),
    }
    assert!(
        transport.snapshots() >= MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
        "the transport was retried before the adapter gave up"
    );
    assert!(
        harness
            .next_fact_matching(
                player_path("player-tv"),
                schema(),
                Duration::from_millis(200)
            )
            .await
            .is_err(),
        "a transport that never answered must not publish a player fact"
    );

    harness.shutdown();
}

#[tokio::test]
async fn a_burst_of_failures_inside_the_window_keeps_the_adapter_running() {
    // The count alone must not be fatal: this transport fails the documented number of times
    // within a few hundred milliseconds and then recovers, which is exactly what a one-second
    // blip under command load looks like.
    let transport = Arc::new(ScriptedTransport::new(
        Duration::ZERO,
        MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
    ));
    let harness = boot_scripted(Arc::clone(&transport)).await;
    let principal = PrincipalId::new("/adapters/media").expect("principal");

    let fact = harness
        .next_fact_matching(player_path("player-tv"), schema(), AWAIT)
        .await
        .expect("the adapter recovers once the burst of failures ends");
    assert_eq!(fact.payload["state"], "idle");
    assert!(
        transport.snapshots() > MAX_CONSECUTIVE_SNAPSHOT_FAILURES,
        "the whole burst was attempted before the success"
    );

    let recovered = await_healthy_status(&harness).await;
    assert_eq!(
        recovered.payload["last_snapshot_ok"], true,
        "the recovery is visible on the bus: {}",
        recovered.payload
    );
    assert_eq!(recovered.payload["degraded"], false);
    assert_eq!(recovered.payload["consecutive_failures"], 0);

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !matches!(
            harness.supervisor().status(&principal),
            Some(AdapterStatus::Failed { .. })
        ),
        "a burst of failures inside the window must never stop the adapter"
    );

    harness.shutdown();
}

#[tokio::test]
async fn a_transport_that_fails_once_keeps_running_and_recovers() {
    let transport = Arc::new(ScriptedTransport::new(Duration::ZERO, 1));
    let harness = boot_scripted(Arc::clone(&transport)).await;
    let principal = PrincipalId::new("/adapters/media").expect("principal");

    let fact = harness
        .next_fact_matching(player_path("player-tv"), schema(), AWAIT)
        .await
        .expect("the adapter recovers from one failed snapshot");
    assert_eq!(fact.payload["state"], "idle");

    // It is still serving: a later change is published too.
    transport.set_state("playing");
    let changed = harness
        .next_fact_matching(player_path("player-tv"), schema(), AWAIT)
        .await
        .expect("the adapter keeps serving after recovering");
    assert_eq!(changed.payload["state"], "playing");

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !matches!(
            harness.supervisor().status(&principal),
            Some(AdapterStatus::Failed { .. })
        ),
        "one transient failure must never stop the adapter"
    );

    harness.shutdown();
}

#[tokio::test]
async fn a_source_that_burns_the_lifetime_budget_says_so_on_the_bus() {
    // A peer that answers every snapshot with a fresh set of ids. Once the lifetime budget is
    // spent, the new ids are skipped — and the status thing says so, instead of the adapter
    // silently reporting fewer players than the transport offered.
    let transport = Arc::new(ScriptedTransport::rotating());
    let harness = boot_scripted(Arc::clone(&transport)).await;

    // Every round publishes a full snapshot of brand-new ids, so the budget runs out after
    // MAX_LIFETIME_PLAYERS / MAX_KNOWN_PLAYERS rounds. The round that spends the last of the
    // budget still publishes; the first round *past* it publishes nothing at all.
    let rounds = MAX_LIFETIME_PLAYERS / MAX_KNOWN_PLAYERS;
    let mut refused = None;
    for _ in 0..(rounds + 8) {
        let status = await_status(&harness).await;
        if status.payload["budget_exhausted"] == json!(true)
            && status.payload["published_players"] == json!(0)
        {
            refused = Some(status);
            break;
        }
    }
    let status = refused.expect("the exhausted budget is published, not silent");
    assert_eq!(status.payload["budget_exhausted"], true);
    assert_eq!(status.payload["lifetime_players"], MAX_LIFETIME_PLAYERS);
    assert_eq!(status.payload["lifetime_budget"], MAX_LIFETIME_PLAYERS);
    assert_eq!(status.payload["snapshot_players"], MAX_KNOWN_PLAYERS);
    assert_eq!(
        status.payload["published_players"], 0,
        "an id past the lifetime cap must never become a key"
    );
    assert_eq!(status.payload["skipped_players"], MAX_KNOWN_PLAYERS);

    // And the over-budget ids really were skipped: no thing exists for them. Any round read
    // after exhaustion is past the budget, so whichever round the transport last reported is
    // one that must never have been mounted.
    let late = transport.last_round_ids();
    assert_eq!(late.len(), MAX_KNOWN_PLAYERS);
    for id in late {
        let parsed = Path::new(player_path(&id)).expect("valid path");
        assert!(
            harness.bus().paths().resolve(&parsed).is_none(),
            "{id} must never have been mounted"
        );
    }

    harness.shutdown();
}
