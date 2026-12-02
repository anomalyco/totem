//! `totem-adapter-weather`: a clean-room, pure-functional weather adapter for Totem.
//!
//! The adapter turns a public forecast response into one normalized `weather@1` thing. It is a
//! pure function, not a task: [`WeatherCodec`] turns a Met.no Locationforecast 2.0 `compact`
//! response or a US National Weather Service forecast document into
//! [`ThingDelta`](totem_adapter_sdk::pure::ThingDelta)s, and refuses every command, because a
//! forecast cannot be actuated. It holds no credential, opens no socket, reads no clock and takes
//! no lock, so a recorded response replays to exactly the same deltas as a live one.
//!
//! # Split of responsibility
//!
//! - **The codec** ([`codec`], always compiled) describes work as values: an
//!   [`HttpSpec`](totem_adapter_sdk::pure::HttpSpec) to perform and deltas to apply.
//! - **The providers** ([`metno`], [`nws`], always compiled) are two decoders that project a
//!   vendor's document onto one shape ([`schema::WeatherReading`]). They are written from the
//!   vendors' public documentation; nothing is copied from another project.
//! - **The host** (`host`, feature `host`) supplies everything a value cannot: its name and
//!   principal, its owned prefix, its egress allowlist, the schedule it polls on, the taint every
//!   fact carries, and the single event loop that folds each response back into state.
//!
//! # No secrets, no clock
//!
//! Both providers are public, unauthenticated, read-only services, so the adapter asks for no
//! credential and can be given none. The codec also never reads a clock: it projects what the
//! response says — first entry for current conditions, following entries for the horizon — and
//! leaves "which entry is current" to the host.
//!
//! # Safety
//!
//! Provider text and numbers are untrusted input. Every string is bounded with control
//! characters stripped, every instant must be an ISO-8601 instant
//! [`valid_instant`](schema::valid_instant) accepts — so a `time`, `startTime` or `endTime` field
//! can never carry provider prose — and its calendar year must also fall inside
//! [`MIN_INSTANT_YEAR`]..=[`MAX_INSTANT_YEAR`], so an absurd date is dropped exactly like a
//! malformed one. Every number is checked for finiteness and clamped into a documented range, the
//! forecast horizon is capped, the response body is capped, and every fact is published with
//! [`Origin::ExternalUntrusted`](totem_adapter_sdk::totem_core::Origin::ExternalUntrusted)
//! so the core keeps it tainted.
//!
//! # The advertised schema documents; it does not enforce
//!
//! [`weather_json_schema`] is the descriptor the manifest
//! advertises, and it mirrors the payload exactly. `totem-core` stores and publishes it but never
//! evaluates it — it depends on no JSON Schema implementation — so `pattern`, `maxLength`,
//! `minimum`, `maximum`, `maxItems` and `enum` are there for a subscriber to read, not for the
//! bus to enforce. The enforcement is the helpers in [`schema`], applied while a payload is
//! built; see [`weather_json_schema`] for the full statement.
//!
//! # Read-only means no accepted schema
//!
//! A forecast cannot be actuated, so this adapter declares **no** accepted command schema: the
//! manifest's `schemas_accepted` is empty and the bus routes no request to it. Answering a
//! request with `adapter.error@1` would require accepting `weather@1`, which would let any
//! principal holding a `Request` grant broadcast forecast-shaped payloads to every `weather@1`
//! observer under its own provenance. [`host::build_weather_interpreter`] therefore refuses a
//! pre-supplied command schema, and [`WeatherCodec::encode_command`] refuses every command as
//! defence in depth for a host that bypasses the builder.
//!
//! # Entry points, and what each one guarantees
//!
//! - [`host::build_weather_interpreter`] is the canonical way to run the codec, and it is safe by
//!   construction rather than by convention. It refuses a non-external origin, a reclassified
//!   `weather@1` descriptor, any command schema and a poll interval below
//!   [`MIN_POLL_INTERVAL`]; it installs [`DEFAULT_HEARTBEAT_INTERVAL`] when the bindings carry no
//!   heartbeat; and it leaves the schedule exactly as supplied — a
//!   [`PollSchedule::ClockBus`](totem_adapter_sdk::PollSchedule) schedule is *not* rewritten,
//!   so a clock-driven poll inherits that clock's cadence and nothing here bounds it.
//! - [`host::build_weather_adapter`] runs a [`host::WeatherConfig`] instead: the bounded
//!   [`DEFAULT_POLL_INTERVAL`] and the [`DEFAULT_HEARTBEAT_INTERVAL`] heartbeat by default,
//!   [`host::WeatherConfig::with_poll_interval`] clamped up to [`MIN_POLL_INTERVAL`], and an
//!   explicit [`host::WeatherConfig::without_heartbeat`] honoured rather than overwritten.
//! - [`host::WeatherConfig::into_host_bindings`] validates and assembles bindings only, so a host
//!   that drives [`PollInterpreter`](totem_adapter_sdk::PollInterpreter) itself gets exactly what
//!   it configured.
//!
//! # Provider etiquette
//!
//! Both providers are free public services. The default poll schedule is a bounded interval
//! ([`DEFAULT_POLL_INTERVAL`]), not one poll per tick of every clock schedule, nothing below
//! [`MIN_POLL_INTERVAL`] is ever accepted silently, and every request carries an identifying
//! `User-Agent`. A retained forecast also carries the provider's own validity time and is
//! repeated every [`DEFAULT_HEARTBEAT_INTERVAL`] when it does not change, so a subscriber can
//! tell a stale fact from a dead adapter.
//!
//! # Example
//!
//! ```
//! use totem_adapter_sdk::pure::PollAdapter;
//! use totem_adapter_weather::{WeatherCodec, WeatherProvider};
//!
//! let codec = WeatherCodec::new(WeatherProvider::MetNo {
//!     latitude: 12.3456,
//!     longitude: -45.6789,
//! })?;
//! let body = br#"{"properties":{"timeseries":[
//!     {"time":"2026-01-01T00:00:00Z","data":{
//!         "instant":{"details":{"air_temperature":3.1,"wind_speed":4.2}},
//!         "next_1_hours":{"summary":{"symbol_code":"partlycloudy_day"}}}}]}}"#;
//!
//! // No network, no clock, no credential: bytes in, deltas out.
//! let (_, deltas) = codec.decode_poll(&(), 200, body)?;
//! assert_eq!(deltas.len(), 1);
//! assert_eq!(deltas[0].key().as_str(), "forecast");
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod codec;
pub mod metno;
pub mod nws;
pub mod schema;

#[cfg(feature = "host")]
pub mod host;

pub use codec::{
    WeatherCodec, WeatherCommand, WeatherProvider, DEFAULT_THING_KEY, MAX_FORECAST_PATH_CHARS,
    METNO_FORECAST_PATH, USER_AGENT,
};
pub use schema::{
    bounded_message, bounded_text, clamp_finite, finite_number, normalize_condition,
    normalize_humidity_pct, normalize_precip_mm, normalize_temperature_c, normalize_wind_mps,
    parse_json_body, push_hourly, sanitize_text, valid_instant, weather_json_schema,
    HourlyForecast, WeatherDecodeError, WeatherReading, CONDITION_UNKNOWN, CONDITION_VOCABULARY,
    INSTANT_PATTERN, MAX_BODY_BYTES, MAX_HOURLY_FORECAST_ENTRIES, MAX_HUMIDITY_PCT,
    MAX_INSTANT_YEAR, MAX_MESSAGE_CHARS, MAX_PRECIP_MM, MAX_TEMPERATURE_C, MAX_TEXT_CHARS,
    MAX_TIME_CHARS, MAX_TIME_FRACTION_DIGITS, MAX_WIND_MPS, MIN_INSTANT_YEAR, MIN_TEMPERATURE_C,
    WEATHER_SCHEMA_TAG,
};

#[cfg(feature = "host")]
pub use host::{
    build_weather_adapter, build_weather_interpreter, weather_schema, WeatherConfig,
    DEFAULT_CLOCK_GLOB, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_NAME, DEFAULT_OWNED_PREFIX,
    DEFAULT_POLL_INTERVAL, METNO_BASE_URL, METNO_HOST, MIN_POLL_INTERVAL, NWS_BASE_URL, NWS_HOST,
};
