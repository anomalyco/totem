#![cfg(feature = "host")]

//! End-to-end proof that the pure weather codec is run entirely by the host runtime.
//!
//! The codec in `src/codec.rs` never sees a socket, a clock or a credential. This file runs that
//! same codec against a real local HTTP service, with a real egress broker, a real clock tick
//! driving the poll and a real core bus deciding who may ask for a forecast.
//!
//! What it proves, for both providers, in order:
//!
//! 1. a clock tick triggers a poll, the response becomes a `weather@1` fact at
//!    `/weather/forecast`, and the fact stays tainted because it came from outside;
//! 2. a second, identical tick polls again but the change-only diff suppresses the duplicate;
//! 3. a changed response emits the new state;
//! 4. a `503` fails the poll without killing the interpreter, and the next good poll recovers;
//! 5. the adapter declares no accepted schema, so a request on `weather@1` is never routed here
//!    and is never answered by this adapter: the bus rejects it with `NoRoute` and the provider
//!    is never touched.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, EgressRule, EventKind, RejectionReason, SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{
    adapter_error_name, HostBindings, PollInterpreter, SchemaTag, TestHarness, ThingKey,
};
use wrath_adapter_vault::{EgressBroker, VaultStore};
use wrath_adapter_weather::{
    build_weather_interpreter, WeatherCodec, WeatherProvider, USER_AGENT, WEATHER_SCHEMA_TAG,
};

/// Where the forecast thing lives once the adapter has mounted it.
const FORECAST_PATH: &str = "/weather/forecast";

/// Where the host's clock publishes the ticks that drive the poll.
const CLOCK_PATH: &str = "/adapters/clock/weather-poll";

/// The relative path the local stand-in serves the Met.no response on.
const METNO_ROUTE: &str = "/weatherapi/locationforecast/2.0/compact";

/// The relative path the local stand-in serves the National Weather Service response on.
const NWS_ROUTE: &str = "/gridpoints/EXAMPLE/1,1/forecast";

// ---------------------------------------------------------------------------------------------
// A real local forecast service, so the wire shape is the production one.
// ---------------------------------------------------------------------------------------------

struct MockProvider {
    hits: AtomicUsize,
    body: Mutex<Option<Value>>,
    user_agent: Mutex<Option<String>>,
}

impl MockProvider {
    fn new(body: Value) -> Self {
        Self {
            hits: AtomicUsize::new(0),
            body: Mutex::new(Some(body)),
            user_agent: Mutex::new(None),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn set_body(&self, body: Option<Value>) {
        *self.body.lock().expect("mock body lock") = body;
    }

    fn next_body(&self) -> Option<Value> {
        self.body.lock().expect("mock body lock").clone()
    }

    fn user_agent(&self) -> Option<String> {
        self.user_agent.lock().expect("mock header lock").clone()
    }

    async fn wait_for_hits(&self, expected: usize, timeout: Duration) {
        let started = tokio::time::Instant::now();
        while self.hits() < expected {
            assert!(
                started.elapsed() < timeout,
                "timed out waiting for {expected} poll hits, saw {}",
                self.hits()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

async fn forecast(
    State(state): State<Arc<MockProvider>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    state.hits.fetch_add(1, Ordering::SeqCst);
    *state.user_agent.lock().expect("mock header lock") = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state
        .next_body()
        .map(Json)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

async fn spawn_provider(body: Value) -> (String, Arc<MockProvider>) {
    let state = Arc::new(MockProvider::new(body));
    let app = Router::new()
        .route(METNO_ROUTE, get(forecast))
        .route(NWS_ROUTE, get(forecast))
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the local stand-in should bind an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("the local stand-in should have a local address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (format!("http://{addr}"), state)
}

// ---------------------------------------------------------------------------------------------
// Recorded-shaped bodies, written here so no provider response is fetched over the network.
// ---------------------------------------------------------------------------------------------

fn metno_body(temperature: f64) -> Value {
    json!({
        "type": "Feature",
        "properties": {
            "meta": { "updated_at": "2026-01-01T00:00:00Z" },
            "timeseries": [
                {
                    "time": "2026-01-01T00:00:00Z",
                    "data": {
                        "instant": { "details": {
                            "air_temperature": temperature,
                            "relative_humidity": 82.0,
                            "wind_speed": 4.2
                        } },
                        "next_1_hours": {
                            "summary": { "symbol_code": "partlycloudy_day" },
                            "details": { "precipitation_amount": 0.2 }
                        }
                    }
                },
                {
                    "time": "2026-01-01T01:00:00Z",
                    "data": {
                        "instant": { "details": { "air_temperature": temperature - 0.2 } },
                        "next_1_hours": { "summary": { "symbol_code": "cloudy" } }
                    }
                }
            ]
        }
    })
}

fn nws_body(temperature_f: f64) -> Value {
    json!({
        "properties": {
            "updated": "2026-01-01T00:00:00+00:00",
            "periods": [
                {
                    "number": 1,
                    "name": "Tonight",
                    "startTime": "2026-01-01T18:00:00-05:00",
                    "endTime": "2026-01-02T06:00:00-05:00",
                    "isDaytime": false,
                    "temperature": temperature_f,
                    "temperatureUnit": "F",
                    "windSpeed": "7 mph",
                    "probabilityOfPrecipitation": { "unitCode": "wmoUnit:percent", "value": 20 },
                    "shortForecast": "Partly Cloudy"
                },
                {
                    "number": 2,
                    "name": "Friday",
                    "startTime": "2026-01-02T06:00:00-05:00",
                    "isDaytime": true,
                    "temperature": temperature_f + 7.0,
                    "temperatureUnit": "F",
                    "windSpeed": "5 to 10 mph",
                    "shortForecast": "Mostly Sunny"
                }
            ]
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Boot: a real bus, a real broker, host-owned bindings, one interpreter.
// ---------------------------------------------------------------------------------------------

struct Fixture {
    harness: TestHarness,
    interpreter: Arc<PollInterpreter<WeatherCodec>>,
    provider: Arc<MockProvider>,
}

fn weather_name() -> SchemaName {
    SchemaName::parse(WEATHER_SCHEMA_TAG).expect("weather@1 is a valid schema name")
}

async fn boot(codec: WeatherCodec, body: Value) -> Fixture {
    let (base_url, provider) = spawn_provider(body).await;

    // The bus must exist before the interpreter's manifest is stamped.
    let harness = TestHarness::new();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));

    let bindings = HostBindings::new(
        "weather",
        "/weather",
        base_url,
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        },
    )
    .expect("valid host bindings")
    .with_initial_thing(
        ThingKey::new("forecast").expect("valid initial key"),
        vec![SchemaTag::new(WEATHER_SCHEMA_TAG).expect("valid initial tag")],
    )
    // Every poll in these tests is driven by an explicit clock tick.
    .with_poll_on_start(false);

    let interpreter = Arc::new(
        build_weather_interpreter(codec, bindings, broker).expect("interpreter should build"),
    );

    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("interpreter should mount");
    interpreter
        .wait_ready()
        .await
        .expect("interpreter should become ready");

    Fixture {
        harness,
        interpreter,
        provider,
    }
}

fn metno_codec() -> WeatherCodec {
    WeatherCodec::new(WeatherProvider::MetNo {
        latitude: 12.3456,
        longitude: -45.6789,
    })
    .expect("valid met.no configuration")
}

fn nws_codec() -> WeatherCodec {
    WeatherCodec::new(WeatherProvider::Nws {
        forecast_path: NWS_ROUTE.to_string(),
    })
    .expect("valid NWS configuration")
}

// ---------------------------------------------------------------------------------------------
// The shared walk both providers take.
// ---------------------------------------------------------------------------------------------

async fn drive_provider(
    codec: WeatherCodec,
    initial: Value,
    changed: Value,
    horizon_condition: &str,
) {
    let fixture = boot(codec, initial.clone()).await;
    let harness = &fixture.harness;
    let schema = weather_name();

    assert_eq!(
        fixture.interpreter.manifest().principal.as_str(),
        "/adapters/weather"
    );

    // (a) First tick: poll -> a tainted weather@1 fact at the forecast thing.
    harness
        .emit_clock_tick(CLOCK_PATH, "weather-poll", 1)
        .expect("clock tick 1");
    let first = harness
        .next_fact_matching(FORECAST_PATH, schema.clone(), Duration::from_secs(5))
        .await
        .expect("the first poll should emit a weather fact");
    assert!(
        first.provenance().tainted_by_external,
        "forecast-derived facts must stay tainted"
    );
    assert_eq!(first.payload["condition"], "partly_cloudy");
    assert_eq!(
        first.payload["hourly_forecast"][0]["condition"],
        horizon_condition
    );
    assert_eq!(fixture.provider.hits(), 1);
    assert_eq!(
        fixture.provider.user_agent().as_deref(),
        Some(USER_AGENT),
        "the adapter must identify itself, as the providers' terms require"
    );

    // (b) Second identical tick: the poll happens, the diff suppresses the duplicate fact.
    harness.drain_events();
    harness
        .emit_clock_tick(CLOCK_PATH, "weather-poll", 2)
        .expect("clock tick 2");
    fixture
        .provider
        .wait_for_hits(2, Duration::from_secs(5))
        .await;
    assert!(
        harness
            .next_fact_matching(FORECAST_PATH, schema.clone(), Duration::from_millis(400))
            .await
            .is_err(),
        "an unchanged poll must not emit a duplicate weather@1 fact"
    );

    // (c) A changed response emits the new state.
    fixture.provider.set_body(Some(changed.clone()));
    harness
        .emit_clock_tick(CLOCK_PATH, "weather-poll", 3)
        .expect("clock tick 3");
    let updated = harness
        .next_fact_matching(FORECAST_PATH, schema.clone(), Duration::from_secs(5))
        .await
        .expect("a changed response should emit the new state");
    assert_ne!(
        updated.payload, first.payload,
        "the emitted state must be the new one"
    );

    // (d) A 503 fails that poll and nothing else: the interpreter keeps polling.
    fixture.provider.set_body(None);
    harness
        .emit_clock_tick(CLOCK_PATH, "weather-poll", 4)
        .expect("clock tick 4");
    fixture
        .provider
        .wait_for_hits(4, Duration::from_secs(5))
        .await;
    fixture.provider.set_body(Some(initial));
    harness
        .emit_clock_tick(CLOCK_PATH, "weather-poll", 5)
        .expect("clock tick 5");
    let recovered = harness
        .next_fact_matching(FORECAST_PATH, schema.clone(), Duration::from_secs(5))
        .await
        .expect("the interpreter must survive a failed poll");
    assert_eq!(recovered.payload, first.payload);

    // (e) The adapter is read-only, so it accepts no schema and no request reaches it.
    assert_read_only(fixture.interpreter.as_ref());
    let response = harness
        .request(FORECAST_PATH, schema, json!({ "action": "refresh" }))
        .await
        .expect("the bus answers an unroutable request with a rejection, not an error");
    assert!(
        matches!(
            response.kind,
            EventKind::Rejection {
                reason: RejectionReason::NoRoute,
                ..
            }
        ),
        "a request must not be routed to a read-only adapter: {:?}",
        response.kind
    );
    assert_eq!(response.schema, SchemaName::request_rejected());
    assert!(
        harness
            .next_event_matching(
                FORECAST_PATH,
                adapter_error_name(),
                Duration::from_millis(400)
            )
            .await
            .is_err(),
        "this adapter must never answer a request with adapter.error@1"
    );
    assert_eq!(
        fixture.provider.hits(),
        5,
        "a request must never reach the provider"
    );
}

/// Asserts that the mounted interpreter accepts no command schema at all.
///
/// A read-only adapter that accepted `weather@1` would let any principal with a `Request` grant
/// broadcast forecast-shaped payloads to every `weather@1` observer under its own provenance, so
/// the manifest must carry no accepted schema and no `Receive` grant for it.
fn assert_read_only(interpreter: &PollInterpreter<WeatherCodec>) {
    let manifest = interpreter.manifest();
    assert!(
        manifest.schemas_accepted.is_empty(),
        "a read-only adapter declares no accepted schema: {:?}",
        manifest.schemas_accepted
    );
    assert!(
        !manifest.bus_grants.iter().any(|grant| {
            grant.action == BusAction::Receive
                && grant.schema == SchemaPattern::Exact(weather_name())
        }),
        "no Receive grant may name weather@1: {:?}",
        manifest.bus_grants
    );
}

#[tokio::test]
async fn metno_polls_project_a_tainted_weather_fact_and_accept_no_command() {
    drive_provider(metno_codec(), metno_body(3.1), metno_body(9.5), "cloudy").await;
}

#[tokio::test]
async fn nws_polls_project_a_tainted_weather_fact_and_accept_no_command() {
    drive_provider(nws_codec(), nws_body(34.0), nws_body(41.0), "clear").await;
}

#[tokio::test]
async fn a_read_only_weather_thing_never_parses_a_malformed_command() {
    let fixture = boot(metno_codec(), metno_body(3.1)).await;
    let harness = &fixture.harness;

    harness
        .emit_clock_tick(CLOCK_PATH, "weather-poll", 1)
        .expect("clock tick 1");
    harness
        .next_fact_matching(FORECAST_PATH, weather_name(), Duration::from_secs(5))
        .await
        .expect("the first poll should emit a weather fact");

    // A payload with a field the command shape does not declare is not a command at all — and
    // because no request is routed here, this adapter never even sees it.
    let response = harness
        .request(
            FORECAST_PATH,
            weather_name(),
            json!({ "action": "refresh", "set_temperature_c": 21.0 }),
        )
        .await
        .expect("the bus answers an unroutable request with a rejection");
    assert!(
        matches!(
            response.kind,
            EventKind::Rejection {
                reason: RejectionReason::NoRoute,
                ..
            }
        ),
        "a malformed command must not be routed here either: {:?}",
        response.kind
    );
    assert_eq!(
        fixture.provider.hits(),
        1,
        "no request may reach the provider"
    );
}

/// The hub's own weather (a bounded ten-minute interval, no clock) fetches the forecast as soon
/// as it starts, so a hub that just started never shows "No data" until the first interval.
#[tokio::test]
async fn the_hubs_weather_fetches_the_forecast_as_soon_as_it_starts() {
    let (base_url, provider) = spawn_provider(metno_body(3.1)).await;
    let harness = TestHarness::new();
    let config = wrath_adapter_weather::WeatherConfig::new(WeatherProvider::MetNo {
        latitude: 12.3456,
        longitude: -45.6789,
    })
    .expect("valid configuration")
    .with_endpoint(
        base_url,
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        },
    )
    .expect("a local endpoint");
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let adapter = Arc::new(
        wrath_adapter_weather::build_weather_adapter(config, broker).expect("adapter builds"),
    );
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("mount");

    // No clock tick and no interval has passed: the forecast comes from the fetch at start.
    let first = harness
        .next_fact_matching("/weather/forecast", weather_name(), Duration::from_secs(5))
        .await
        .expect("a forecast right after start");
    assert_eq!(first.payload["condition"], "partly_cloudy");
    assert_eq!(provider.hits(), 1);
    harness.shutdown();
}
