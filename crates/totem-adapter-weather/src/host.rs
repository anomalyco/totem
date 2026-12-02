//! Host-side mounting for the pure weather codec.
//!
//! Two things live here, and both belong to the host rather than to the codec:
//!
//! - [`build_weather_interpreter`], the canonical way to run [`WeatherCodec`] as a standard
//!   adapter: it completes the bindings the host supplied, refuses bindings that would launder
//!   externally sourced data or hammer a public provider, and hands everything to
//!   [`PollInterpreter`] together with the egress broker the host owns.
//! - [`WeatherConfig`], a convenience configuration for a daemon that wants the usual weather
//!   defaults (the provider's public origin, a host-pattern egress rule naming only that host, a
//!   bounded poll interval and a heartbeat) without assembling [`HostBindings`] by hand.
//!
//! There is no credential anywhere in this module. Both providers are public, unauthenticated
//! read-only services, so the adapter asks for no secret, holds no secret and can be given none:
//! a configuration has nothing to leak.
//!
//! # What each entry point guarantees
//!
//! Three entry points exist, and they guarantee different things:
//!
//! | Entry point | Schedule | Heartbeat |
//! | --- | --- | --- |
//! | [`build_weather_interpreter`] | left exactly as supplied; [`PollSchedule::ClockBus`] is *not* rewritten, and an [`PollSchedule::Interval`] below [`MIN_POLL_INTERVAL`] is refused | [`DEFAULT_HEARTBEAT_INTERVAL`] is installed when the bindings carry none; an explicit interval is preserved |
//! | [`build_weather_adapter`] | whatever [`WeatherConfig`] says: the bounded [`DEFAULT_POLL_INTERVAL`] unless overridden | whatever [`WeatherConfig`] says: on by default, and genuinely off after [`WeatherConfig::without_heartbeat`] |
//! | [`WeatherConfig::into_host_bindings`] | whatever the configuration says; a sub-floor interval is refused | whatever the configuration says, including none |
//!
//! All three run the same checks — [`Origin::ExternalUntrusted`], an un-reclassified `weather@1`
//! descriptor, no command schema and the [`MIN_POLL_INTERVAL`] floor — so a host cannot reach a
//! weaker policy by picking a different door. The only thing they differ on is the heartbeat
//! default, because only [`WeatherConfig`] can express "deliberately none"; see
//! [`build_weather_interpreter`] for why.
//!
//! # No command schema
//!
//! A forecast cannot be actuated, so this adapter declares **no** accepted command schema. The
//! manifest's `schemas_accepted` is therefore empty, the interpreter creates no request
//! subscription, and the bus routes no request here: a principal with a `Request` grant cannot
//! make every `weather@1` observer see a forecast-shaped payload under its own provenance.
//! Declaring `weather@1` as an accepted schema only so that a request could be answered with
//! `adapter.error@1` would buy a nicer refusal at the price of a real attack surface, so
//! [`build_weather_interpreter`] refuses any pre-supplied command schema instead.
//! [`WeatherCodec::encode_command`](crate::codec::WeatherCodec) still refuses every command, as
//! defence in depth for a host that bypasses this builder.
//!
//! # Taint
//!
//! Everything a forecast service returns is untrusted external text and numbers. The bindings
//! this module builds therefore always carry [`Origin::ExternalUntrusted`], and
//! [`build_weather_interpreter`] rejects any other origin, so a `weather@1` fact can never be
//! published as if a trusted local component had produced it.
//!
//! # A clock-driven schedule inherits the host's cadence
//!
//! [`PollSchedule::ClockBus`] is left alone by both builders, because a host that names a clock
//! schedule means it. The cost is that the request rate stops being this adapter's etiquette and
//! becomes a property of that clock: one poll per tick of every matching clock schedule can
//! reach a free public provider far more often than its terms allow, and this module cannot see
//! or bound that cadence from here. [`WeatherConfig`] with its [`DEFAULT_POLL_INTERVAL`] — or
//! [`WeatherConfig::with_poll_interval`] for a different bounded period — is the bounded choice.
//!
//! # No backoff, and why
//!
//! The bounded [`DEFAULT_POLL_INTERVAL`] keeps the request rate polite, but a provider that
//! answers `429` or `403` is not backed off here: the poll loop, the schedule and the retry policy
//! belong to [`PollInterpreter`] in the SDK, which exposes no hook for an adapter to delay its own
//! next poll, and this crate must not modify the SDK. A host that needs backoff should therefore
//! widen the interval with [`WeatherConfig::with_poll_interval`] or drive polls itself through
//! [`WeatherConfig::with_clock_bus`] and a clock schedule that is already backed off.

use std::sync::Arc;
use std::time::Duration;

use totem_adapter_sdk::totem_core::{EgressRule, Origin, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    HostBindings, PollInterpreter, PollSchedule, RuntimeError, SchemaTag, ThingKey,
};
use totem_adapter_vault::EgressBroker;

use crate::codec::{WeatherCodec, WeatherProvider, DEFAULT_THING_KEY};
use crate::schema::{weather_json_schema, WEATHER_SCHEMA_TAG};

/// Adapter name, also the last segment of the derived principal.
pub const DEFAULT_NAME: &str = "weather";

/// Prefix the adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/weather";

/// Glob the host's clock publishes ticks on.
pub const DEFAULT_CLOCK_GLOB: &str = "/adapters/clock/**";

/// Default time between polls: ten minutes.
///
/// Both providers are free public services that ask clients not to hammer them, so the default
/// schedule is a bounded interval owned by the interpreter rather than one poll per tick of every
/// clock schedule. Met.no's terms of service (<https://api.met.no/doc/terms-of-service>) ask for
/// a reasonable request rate and an identifying `User-Agent`; the National Weather Service API
/// documentation (<https://www.weather.gov/documentation/services-web-api>) asks for the same
/// courtesy and returns `429`/`403` to clients that do not. Ten minutes is well inside what a
/// forecast can usefully change by.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(600);

/// Default interval after which an unchanged forecast is re-emitted: thirty minutes.
///
/// A retained `weather@1` fact carries the provider's own validity time, and this heartbeat is
/// what tells a subscriber that the adapter is still alive when the forecast has not changed. It
/// is deliberately longer than [`DEFAULT_POLL_INTERVAL`], so a heartbeat never doubles a poll
/// that already produced news.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1_800);

/// Shortest poll interval this adapter will run: sixty seconds.
///
/// The floor exists because both providers are free public services. The SDK clamps an interval
/// schedule at one millisecond (`PollInterpreter` uses `period.max(1ms)`), so an interval of zero
/// or a few milliseconds is not "a fast poll" — it is a continuous request loop against a service
/// whose terms ask for a reasonable request rate, and it would be invisible in a configuration
/// review. Sixty seconds is already far more often than a forecast changes.
///
/// It is applied two ways, and never silently ignored: [`WeatherConfig::with_poll_interval`]
/// raises a shorter period to this floor, while [`build_weather_interpreter`] and
/// `WeatherConfig::validate` **refuse** a shorter [`PollSchedule::Interval`] rather than accept
/// a hot loop. [`PollSchedule::ManualOnly`] polls never and is always allowed.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Public origin of the Met.no Locationforecast service.
pub const METNO_BASE_URL: &str = "https://api.met.no";

/// Host the Met.no egress rule allows.
pub const METNO_HOST: &str = "api.met.no";

/// Public origin of the National Weather Service API.
pub const NWS_BASE_URL: &str = "https://api.weather.gov";

/// Host the National Weather Service egress rule allows.
pub const NWS_HOST: &str = "api.weather.gov";

/// Returns the parsed `weather@1` [`SchemaName`].
///
/// [`WEATHER_SCHEMA_TAG`] is a literal in the core schema grammar, so the parse succeeds;
/// `weather_schema_name_is_the_advertised_tag` asserts it. The fallback exists only so that a
/// future edit to the constant degrades into a visibly wrong descriptor instead of panicking
/// inside a host that is merely assembling a manifest.
fn weather_schema_name() -> SchemaName {
    SchemaName::parse(WEATHER_SCHEMA_TAG).unwrap_or_else(|_| SchemaName::adapter_health())
}

/// The `weather@1` schema descriptor.
///
/// Retained, because a subscriber that joins later should see the last forecast rather than
/// nothing, and [`SafetyClass::Standard`], because reading a forecast actuates nothing. The
/// description says out loud that the values are externally sourced and therefore tainted, so a
/// reader of the manifest does not have to infer it.
#[must_use]
pub fn weather_schema() -> Schema {
    Schema::new(weather_schema_name(), weather_json_schema())
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description(
            "Normalized weather conditions and forecast horizon. Every value is externally \
             sourced from a public forecast service and is therefore untrusted, tainted input.",
        )
}

/// The refusal a poll interval below [`MIN_POLL_INTERVAL`] must produce.
///
/// The message names the floor and the reason, because the two entry points that raise it are the
/// only place a host learns why a short interval is not available.
fn poll_floor_refusal(period: Duration) -> RuntimeError {
    RuntimeError::InvalidBinding {
        message: format!(
            "weather polls a free public forecast service: PollSchedule::Interval period must be \
             at least {MIN_POLL_INTERVAL:?} (MIN_POLL_INTERVAL), got {period:?}; a shorter period \
             becomes a continuous poll loop against a provider whose terms ask for a reasonable \
             request rate"
        ),
    }
}

/// Applies every host-side check to `bindings` and returns them unchanged when they pass.
///
/// Shared by both entry points so a host cannot reach a weaker policy through the other one. The
/// schedule is never rewritten here: a host that chose [`PollSchedule::ClockBus`] keeps it.
fn checked_bindings(mut bindings: HostBindings) -> Result<HostBindings, RuntimeError> {
    if bindings.origin != Origin::ExternalUntrusted {
        return Err(RuntimeError::InvalidBinding {
            message: format!(
                "weather facts are externally sourced: bindings origin must be \
                 Origin::ExternalUntrusted, got {:?}",
                bindings.origin
            ),
        });
    }

    let schema_name = weather_schema_name();
    match bindings
        .schemas
        .iter()
        .find(|schema| schema.name == schema_name)
    {
        Some(existing) if existing.safety != SafetyClass::Standard => {
            return Err(RuntimeError::InvalidBinding {
                message: format!(
                    "weather@1 schema must retain SafetyClass::Standard, got {:?}",
                    existing.safety
                ),
            });
        }
        Some(_) => {}
        None => bindings.push_schema(weather_schema()),
    }

    if let Some(existing) = &bindings.command_schema {
        return Err(RuntimeError::InvalidBinding {
            message: format!(
                "weather is read-only and declares no command schema: the manifest's \
                 schemas_accepted must stay empty so the bus routes no request here, got '{existing}'"
            ),
        });
    }

    // A sub-floor interval is refused rather than clamped: silently raising it would hide a hot
    // loop from whoever wrote the bindings, and the SDK would otherwise run it at up to one poll
    // per millisecond.
    if let PollSchedule::Interval { period } = &bindings.schedule {
        if *period < MIN_POLL_INTERVAL {
            return Err(poll_floor_refusal(*period));
        }
    }

    Ok(bindings)
}

/// Installs [`DEFAULT_HEARTBEAT_INTERVAL`] when the bindings carry no heartbeat at all.
///
/// A retained `weather@1` fact with no heartbeat is indistinguishable from a dead adapter, so the
/// canonical entry point supplies one. An interval the host set is left exactly as it is.
fn with_default_heartbeat(mut bindings: HostBindings) -> HostBindings {
    if bindings.heartbeat_interval.is_none() {
        bindings.heartbeat_interval = Some(DEFAULT_HEARTBEAT_INTERVAL);
    }
    bindings
}

/// Runs every check and default, and returns the exact bindings [`PollInterpreter`] will get.
///
/// `install_default_heartbeat` is what separates the two entry points: raw bindings cannot say
/// "no heartbeat, on purpose" (see [`build_weather_interpreter`]), while a [`WeatherConfig`] can.
fn completed_bindings(
    bindings: HostBindings,
    install_default_heartbeat: bool,
) -> Result<HostBindings, RuntimeError> {
    let bindings = checked_bindings(bindings)?;
    Ok(if install_default_heartbeat {
        with_default_heartbeat(bindings)
    } else {
        bindings
    })
}

/// Runs the pure codec with host-owned bindings and egress.
///
/// This is the canonical way to run [`WeatherCodec`], so it is safe by construction rather than by
/// convention: five things are enforced here, because they are host policy rather than codec
/// behaviour.
///
/// - the `weather@1` schema is always advertised, and a pre-supplied descriptor for it may not
///   reclassify it above [`SafetyClass::Standard`];
/// - the bindings must carry [`Origin::ExternalUntrusted`], so a forecast can never be published
///   as trusted local data;
/// - the bindings must declare **no** command schema, because the adapter is read-only. A
///   pre-supplied command schema is refused rather than silently dropped, and none is installed,
///   so the manifest's `schemas_accepted` is empty and the interpreter subscribes to no request
///   route. Refusing a request with `adapter.error@1` would require accepting the schema, which
///   would let any principal with a `Request` grant broadcast forecast-shaped payloads to every
///   `weather@1` observer under its own provenance; a read-only adapter accepts nothing instead;
/// - a [`PollSchedule::Interval`] shorter than [`MIN_POLL_INTERVAL`] is refused, naming the floor
///   and the provider-etiquette reason, because both providers are free public services and a
///   sub-minute interval is a continuous poll loop against them;
/// - bindings that carry **no** heartbeat get [`DEFAULT_HEARTBEAT_INTERVAL`], so a retained
///   forecast that stops changing cannot be mistaken for a dead adapter.
///
/// # The schedule is never rewritten
///
/// A supplied schedule is passed through untouched. In particular [`PollSchedule::ClockBus`] is
/// preserved: a host that names a clock schedule means it, and rewriting it would silently change
/// when the host's own clock drives this adapter. Be aware of what that costs — a clock-driven
/// poll inherits the cadence of every clock schedule matching the glob, so one poll per tick can
/// reach a public provider far more often than its terms allow, and nothing here bounds it.
/// [`WeatherConfig`] (whose default is the bounded [`DEFAULT_POLL_INTERVAL`]) or
/// [`WeatherConfig::with_poll_interval`] is the bounded choice; [`MIN_POLL_INTERVAL`] is the floor
/// below which an interval is refused outright.
///
/// # An explicit "no heartbeat" cannot be expressed in raw bindings
///
/// [`HostBindings::heartbeat_interval`] is an `Option<Duration>`, so the SDK cannot distinguish
/// "the host never set one" from "the host deliberately wants none", and this crate must not
/// modify the SDK to add a third state. `None` therefore means "install the default". A host that
/// genuinely wants silence has two honest routes: [`WeatherConfig::without_heartbeat`] followed by
/// [`build_weather_adapter`], which honours it, or [`WeatherConfig::into_host_bindings`] followed
/// by [`PollInterpreter::new`] directly, which bypasses this builder on purpose.
///
/// # Errors
///
/// [`RuntimeError::InvalidBinding`] when the origin is not [`Origin::ExternalUntrusted`], when a
/// pre-supplied `weather@1` descriptor is not [`SafetyClass::Standard`], when the bindings name
/// any command schema at all, or when the poll interval is below [`MIN_POLL_INTERVAL`]; any other
/// [`RuntimeError`] from manifest validation or interpreter construction.
pub fn build_weather_interpreter(
    codec: WeatherCodec,
    bindings: HostBindings,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<WeatherCodec>, RuntimeError> {
    let bindings = completed_bindings(bindings, true)?;
    PollInterpreter::new(codec, bindings, broker)
}

/// The usual weather deployment, expressed as host bindings.
///
/// Everything here is host policy: the name, the prefix the adapter owns, the origin it may
/// reach, the network egress it is allowed, when it is polled and how often an unchanged forecast
/// is repeated. The codec sees none of it.
#[derive(Debug, Clone)]
pub struct WeatherConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Which forecast service to poll, and where.
    pub provider: WeatherProvider,
    /// Origin every relative request is resolved against.
    pub api_base_url: String,
    /// Network egress the adapter is allowed to use.
    pub egress_rule: EgressRule,
    /// Glob the host's clock publishes ticks on, used when [`Self::schedule`] is clock-driven.
    pub clock_glob: String,
    /// When the adapter polls.
    ///
    /// The default is the bounded [`DEFAULT_POLL_INTERVAL`] interval, which is provider
    /// etiquette: polling a free public service on every tick of every clock schedule would
    /// abuse it. A host that drives polls from its own clock can switch with
    /// [`Self::with_clock_bus`].
    ///
    /// The field is public, so a host can set a schedule directly; it is not a way around the
    /// floor. A [`PollSchedule::Interval`] shorter than [`MIN_POLL_INTERVAL`] is refused by
    /// `Self::validate` (and therefore by [`Self::into_host_bindings`] and
    /// [`build_weather_adapter`]) and by [`build_weather_interpreter`], because a sub-minute
    /// interval against a free public provider is a continuous poll loop, not a fast poll. Use
    /// [`Self::with_poll_interval`] to be clamped to the floor instead of refused.
    pub schedule: PollSchedule,
    /// How long an unchanged forecast may stay silent before it is re-emitted.
    ///
    /// `None` disables the heartbeat, which is only safe when something else proves liveness.
    pub heartbeat_interval: Option<Duration>,
    /// Relative thing key the forecast is projected onto.
    pub thing_key: String,
    /// Per-request timeout handed to the egress broker.
    pub request_timeout: Duration,
}

impl WeatherConfig {
    /// Creates a configuration for `provider` with that provider's public origin and a
    /// host-pattern egress rule naming only that provider's host.
    ///
    /// Defaults: name `weather`, owned prefix `/weather`, thing key `forecast`, a
    /// [`DEFAULT_POLL_INTERVAL`] poll interval, clock glob `/adapters/clock/**` (used only by
    /// [`Self::with_clock_bus`]), a [`DEFAULT_HEARTBEAT_INTERVAL`] heartbeat and a ten second
    /// request timeout.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] when the provider configuration is not usable (an impossible
    /// coordinate, or a forecast path that is not one safe relative path), and
    /// [`RuntimeError::InvalidBinding`] when the resulting bindings would not be accepted.
    pub fn new(provider: WeatherProvider) -> Result<Self, RuntimeError> {
        let (api_base_url, host) = match &provider {
            WeatherProvider::MetNo { .. } => (METNO_BASE_URL, METNO_HOST),
            WeatherProvider::Nws { .. } => (NWS_BASE_URL, NWS_HOST),
        };
        let config = Self {
            name: DEFAULT_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            provider,
            api_base_url: api_base_url.to_string(),
            egress_rule: EgressRule::HostPattern {
                hosts: vec![host.to_string()],
            },
            clock_glob: DEFAULT_CLOCK_GLOB.to_string(),
            schedule: PollSchedule::Interval {
                period: DEFAULT_POLL_INTERVAL,
            },
            heartbeat_interval: Some(DEFAULT_HEARTBEAT_INTERVAL),
            thing_key: DEFAULT_THING_KEY.to_string(),
            request_timeout: Duration::from_secs(10),
        };
        config.validate()?;
        Ok(config)
    }

    /// Replaces the origin and the egress rule, for a deployment that proxies the provider or
    /// runs against a local stand-in.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when the base URL is not an `http`/`https` origin the
    /// interpreter could parse, or when it is plaintext `http://` without a
    /// [`EgressRule::LocalOnly`] rule.
    pub fn with_endpoint(
        mut self,
        api_base_url: impl Into<String>,
        egress_rule: EgressRule,
    ) -> Result<Self, RuntimeError> {
        self.api_base_url = api_base_url.into().trim_end_matches('/').to_string();
        self.egress_rule = egress_rule;
        self.validate()?;
        Ok(self)
    }

    /// Polls on the host's clock instead of on a bounded interval, matching `glob`.
    ///
    /// The override exists for a host that owns scheduling itself (a clock with a deliberately
    /// slow schedule, or a test that drives polls by hand). It is not the default because it
    /// makes the request rate a property of the clock rather than of this adapter's etiquette:
    /// one poll per tick of every matching clock schedule can reach a public provider far more
    /// often than its terms allow.
    #[must_use]
    pub fn with_clock_bus(mut self, glob: impl Into<String>) -> Self {
        let glob = glob.into();
        self.clock_glob = glob.clone();
        self.schedule = PollSchedule::ClockBus { clock_glob: glob };
        self
    }

    /// Sets the bounded interval the adapter polls on.
    ///
    /// A period shorter than [`MIN_POLL_INTERVAL`] is raised to the floor rather than refused, so
    /// a caller that computes an interval from somewhere else cannot accidentally configure a
    /// continuous poll loop against a free public provider. Nothing is silently accepted, though:
    /// the floor is also enforced as a refusal by `Self::validate` for a [`Self::schedule`] set
    /// through the public field, and by [`build_weather_interpreter`] for raw bindings.
    #[must_use]
    pub fn with_poll_interval(mut self, period: Duration) -> Self {
        self.schedule = PollSchedule::Interval {
            period: period.max(MIN_POLL_INTERVAL),
        };
        self
    }

    /// Re-emits an unchanged forecast every `interval`, so a subscriber can tell a live adapter
    /// from a dead one.
    #[must_use]
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = Some(interval);
        self
    }

    /// Turns the heartbeat off, for a deployment that proves liveness some other way.
    ///
    /// The choice survives [`build_weather_adapter`] and [`Self::into_host_bindings`]. It cannot
    /// survive [`build_weather_interpreter`], whose raw [`HostBindings`] cannot express "none, on
    /// purpose" and therefore installs [`DEFAULT_HEARTBEAT_INTERVAL`] for a `None` heartbeat; see
    /// that function's documentation for the two honest routes to a silent adapter.
    #[must_use]
    pub fn without_heartbeat(mut self) -> Self {
        self.heartbeat_interval = None;
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the relative thing key the forecast is projected onto.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] wrapping [`AlgebraError::InvalidKey`] when `key` is not a valid
    /// relative thing key.
    ///
    /// [`AlgebraError::InvalidKey`]: totem_adapter_sdk::pure::AlgebraError::InvalidKey
    pub fn with_thing_key(mut self, key: impl Into<String>) -> Result<Self, RuntimeError> {
        self.thing_key = key.into();
        self.validate()?;
        Ok(self)
    }

    /// Sets the per-request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Builds the codec this configuration describes.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] when the provider configuration or the thing key is invalid.
    pub fn codec(&self) -> Result<WeatherCodec, RuntimeError> {
        WeatherCodec::with_key(self.provider.clone(), &self.thing_key)
            .map_err(RuntimeError::Algebra)
    }

    /// Turns the configuration into validated host bindings.
    ///
    /// The result advertises the `weather@1` schema, declares **no** command schema (a
    /// read-only adapter accepts nothing), mounts the forecast thing before readiness, polls on
    /// the configured schedule — the bounded [`DEFAULT_POLL_INTERVAL`] unless a host overrode it,
    /// and never a sub-[`MIN_POLL_INTERVAL`] interval — re-emits an unchanged forecast every
    /// [`DEFAULT_HEARTBEAT_INTERVAL`] by default, and stamps every fact with
    /// [`Origin::ExternalUntrusted`].
    ///
    /// This is the one entry point that installs no default of its own beyond the ones
    /// [`Self::new`] chose, so a host that drives [`PollInterpreter`] itself sees exactly what it
    /// configured — including a heartbeat that [`Self::without_heartbeat`] turned off.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix, the base URL, the egress rule, the
    /// thing key or the poll interval is rejected.
    pub fn into_host_bindings(self) -> Result<HostBindings, RuntimeError> {
        self.validate()?;
        let key = ThingKey::new(&self.thing_key).map_err(RuntimeError::Algebra)?;
        let tag = SchemaTag::new(WEATHER_SCHEMA_TAG)?;

        let mut bindings = HostBindings::new(
            self.name,
            self.owned_prefix,
            self.api_base_url,
            self.egress_rule,
        )?
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_schedule(self.schedule)
        .with_request_timeout(self.request_timeout)
        .with_schema(weather_schema())
        .with_initial_thing(key, vec![tag])
        .with_origin(Origin::ExternalUntrusted);

        // A retained forecast with no heartbeat is indistinguishable from a dead provider, so the
        // heartbeat is on unless a host turns it off deliberately.
        if let Some(interval) = self.heartbeat_interval {
            bindings = bindings.with_heartbeat_interval(interval);
        }

        Ok(bindings)
    }

    /// Checks everything a configuration can get wrong, before anything is mounted.
    fn validate(&self) -> Result<(), RuntimeError> {
        // The provider and the key must be usable before any socket exists.
        self.codec()?;

        // `schedule` is a public field, so the floor is enforced here as well as in the builder:
        // a sub-minute interval would become a continuous poll loop against a free public
        // provider, and refusing it is the only way that never happens silently.
        if let PollSchedule::Interval { period } = &self.schedule {
            if *period < MIN_POLL_INTERVAL {
                return Err(poll_floor_refusal(*period));
            }
        }

        let base = self.api_base_url.as_str();
        if !base.starts_with("https://") && !base.starts_with("http://") {
            return Err(RuntimeError::InvalidBinding {
                message: "api_base_url must begin with https:// or http://".to_string(),
            });
        }
        if base.starts_with("http://") && !matches!(self.egress_rule, EgressRule::LocalOnly { .. })
        {
            return Err(RuntimeError::InvalidBinding {
                message: "api_base_url must use https:// for non-LocalOnly egress rules"
                    .to_string(),
            });
        }

        // Dry-check the origin, name and prefix with the same parser the interpreter will use.
        HostBindings::new(
            self.name.clone(),
            self.owned_prefix.clone(),
            self.api_base_url.clone(),
            self.egress_rule.clone(),
        )?;
        Ok(())
    }
}

/// Builds the interpreter a [`WeatherConfig`] describes, against a broker the caller owns.
///
/// Every check [`build_weather_interpreter`] performs still runs, because both go through the
/// same `completed_bindings`. What differs is the heartbeat: [`WeatherConfig`] already defaults
/// it to [`DEFAULT_HEARTBEAT_INTERVAL`], and an explicit [`WeatherConfig::without_heartbeat`] is
/// honoured all the way into the interpreter rather than being overwritten with the default.
///
/// # Errors
///
/// [`RuntimeError`] from configuration, binding or manifest validation, including
/// [`RuntimeError::InvalidBinding`] when the configured poll interval is below
/// [`MIN_POLL_INTERVAL`].
pub fn build_weather_adapter(
    config: WeatherConfig,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<WeatherCodec>, RuntimeError> {
    let codec = config.codec()?;
    let bindings = config.into_host_bindings()?;
    // `WeatherConfig` can express "no heartbeat, on purpose", so this path never installs one
    // behind the caller's back.
    let bindings = completed_bindings(bindings, false)?;
    PollInterpreter::new(codec, bindings, broker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{BusAction, GrantTarget, SchemaPattern};
    use totem_adapter_vault::VaultStore;

    fn broker() -> Arc<EgressBroker> {
        Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())))
    }

    fn metno_provider() -> WeatherProvider {
        WeatherProvider::MetNo {
            latitude: 12.3456,
            longitude: -45.6789,
        }
    }

    fn metno_codec() -> WeatherCodec {
        WeatherCodec::new(metno_provider()).expect("valid codec")
    }

    /// The bindings a host gets from the SDK before this crate touches them: no heartbeat, and
    /// the SDK's default clock-driven schedule.
    fn bare_bindings() -> HostBindings {
        HostBindings::new(
            DEFAULT_NAME,
            DEFAULT_OWNED_PREFIX,
            METNO_BASE_URL,
            EgressRule::HostPattern {
                hosts: vec![METNO_HOST.to_string()],
            },
        )
        .expect("valid bindings")
    }

    /// Unwraps the refusal a host-side check must produce.
    fn refusal(result: Result<PollInterpreter<WeatherCodec>, RuntimeError>) -> RuntimeError {
        match result {
            Ok(_) => panic!("the host must refuse this configuration"),
            Err(err) => err,
        }
    }

    #[test]
    fn the_advertised_schema_is_retained_standard_and_says_it_is_tainted() {
        let schema = weather_schema();
        assert_eq!(schema.name.as_str(), WEATHER_SCHEMA_TAG);
        assert!(schema.retained);
        assert!(!schema.ephemeral);
        assert_eq!(schema.safety, SafetyClass::Standard);
        assert!(
            schema.description.contains("tainted"),
            "the description must say the values are untrusted"
        );
        assert_eq!(schema.json_schema, weather_json_schema());
    }

    #[test]
    fn weather_schema_name_is_the_advertised_tag() {
        assert_eq!(weather_schema_name().as_str(), WEATHER_SCHEMA_TAG);
    }

    #[test]
    fn the_interpreter_refuses_bindings_that_would_launder_external_data() {
        let bindings = HostBindings::new(
            DEFAULT_NAME,
            DEFAULT_OWNED_PREFIX,
            METNO_BASE_URL,
            EgressRule::HostPattern {
                hosts: vec![METNO_HOST.to_string()],
            },
        )
        .expect("valid bindings")
        .with_origin(Origin::Adapter);

        let err = refusal(build_weather_interpreter(
            WeatherCodec::new(metno_provider()).expect("valid codec"),
            bindings,
            broker(),
        ));
        assert!(matches!(err, RuntimeError::InvalidBinding { .. }));
        assert!(err.to_string().contains("ExternalUntrusted"));
    }

    #[test]
    fn the_interpreter_refuses_a_reclassified_schema_or_any_command_schema() {
        let critical = HostBindings::new(
            DEFAULT_NAME,
            DEFAULT_OWNED_PREFIX,
            METNO_BASE_URL,
            EgressRule::HostPattern {
                hosts: vec![METNO_HOST.to_string()],
            },
        )
        .expect("valid bindings")
        .with_schema(weather_schema().with_safety(SafetyClass::Critical));

        let err = refusal(build_weather_interpreter(
            WeatherCodec::new(metno_provider()).expect("valid codec"),
            critical,
            broker(),
        ));
        assert!(matches!(err, RuntimeError::InvalidBinding { .. }));

        // A read-only adapter accepts nothing: not a foreign command schema, and not `weather@1`
        // either, because accepting the schema it emits would let any principal with a `Request`
        // grant broadcast forecast-shaped payloads to every `weather@1` observer.
        for command in [
            SchemaName::parse("weather.command@1").expect("valid schema"),
            weather_schema_name(),
        ] {
            let with_command = HostBindings::new(
                DEFAULT_NAME,
                DEFAULT_OWNED_PREFIX,
                METNO_BASE_URL,
                EgressRule::HostPattern {
                    hosts: vec![METNO_HOST.to_string()],
                },
            )
            .expect("valid bindings")
            .with_command_schema(command.clone());

            let err = refusal(build_weather_interpreter(
                WeatherCodec::new(metno_provider()).expect("valid codec"),
                with_command,
                broker(),
            ));
            assert!(matches!(err, RuntimeError::InvalidBinding { .. }));
            assert!(
                err.to_string().contains("read-only"),
                "the refusal must say why: {err}"
            );
            assert!(
                err.to_string().contains(command.as_str()),
                "the refusal must name the offending schema: {err}"
            );
        }
    }

    #[test]
    fn the_interpreter_advertises_the_schema_and_accepts_no_command_at_all() {
        let interpreter = build_weather_adapter(
            WeatherConfig::new(metno_provider()).expect("valid configuration"),
            broker(),
        )
        .expect("interpreter builds without I/O");
        let manifest = interpreter.manifest();

        assert_eq!(manifest.principal.as_str(), "/adapters/weather");
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == WEATHER_SCHEMA_TAG));
        assert!(
            manifest.schemas_accepted.is_empty(),
            "a read-only adapter declares no accepted schema: {:?}",
            manifest.schemas_accepted
        );
        assert!(
            !manifest.bus_grants.iter().any(|grant| {
                grant.action == BusAction::Receive
                    && grant.schema == SchemaPattern::Exact(weather_schema_name())
            }),
            "no Receive grant may name weather@1, or the bus would route requests here"
        );
        assert!(
            !manifest.sandbox.iter().any(|cap| matches!(
                cap,
                totem_adapter_sdk::totem_core::SandboxCapability::Secret(_)
            )),
            "a public forecast service needs no credential"
        );
    }

    #[test]
    fn a_configuration_defaults_to_the_provider_origin_and_host_pattern() {
        let config = WeatherConfig::new(metno_provider()).expect("valid configuration");
        assert_eq!(config.api_base_url, METNO_BASE_URL);
        assert_eq!(
            config.egress_rule,
            EgressRule::HostPattern {
                hosts: vec![METNO_HOST.to_string()]
            }
        );
        assert_eq!(config.name, DEFAULT_NAME);
        assert_eq!(config.owned_prefix, DEFAULT_OWNED_PREFIX);
        assert_eq!(config.thing_key, DEFAULT_THING_KEY);
        assert_eq!(config.clock_glob, DEFAULT_CLOCK_GLOB);
        assert_eq!(config.request_timeout, Duration::from_secs(10));

        let nws = WeatherConfig::new(WeatherProvider::Nws {
            forecast_path: "/gridpoints/EXAMPLE/1,1/forecast".to_string(),
        })
        .expect("valid configuration");
        assert_eq!(nws.api_base_url, NWS_BASE_URL);
        assert_eq!(
            nws.egress_rule,
            EgressRule::HostPattern {
                hosts: vec![NWS_HOST.to_string()]
            }
        );
    }

    #[test]
    fn the_default_schedule_is_a_bounded_interval_and_a_host_may_override_it() {
        let config = WeatherConfig::new(metno_provider()).expect("valid configuration");
        assert_eq!(
            config.schedule,
            PollSchedule::Interval {
                period: DEFAULT_POLL_INTERVAL
            },
            "polling a free public provider once per clock tick is not provider etiquette"
        );
        assert_eq!(DEFAULT_POLL_INTERVAL, Duration::from_secs(600));

        let bindings = config.clone().into_host_bindings().expect("valid bindings");
        assert_eq!(
            bindings.schedule,
            PollSchedule::Interval {
                period: DEFAULT_POLL_INTERVAL
            }
        );

        let on_clock = config.clone().with_clock_bus("/adapters/clock/forecast");
        assert_eq!(on_clock.clock_glob, "/adapters/clock/forecast");
        assert_eq!(
            on_clock.schedule,
            PollSchedule::ClockBus {
                clock_glob: "/adapters/clock/forecast".to_string()
            }
        );
        assert_eq!(
            on_clock
                .into_host_bindings()
                .expect("valid bindings")
                .schedule,
            PollSchedule::ClockBus {
                clock_glob: "/adapters/clock/forecast".to_string()
            },
            "an explicit override is honoured all the way into the bindings"
        );

        let slower = config.with_poll_interval(Duration::from_secs(3_600));
        assert_eq!(
            slower.schedule,
            PollSchedule::Interval {
                period: Duration::from_secs(3_600)
            }
        );
    }

    #[test]
    fn the_default_bindings_carry_a_heartbeat_and_a_host_may_change_it() {
        let config = WeatherConfig::new(metno_provider()).expect("valid configuration");
        assert_eq!(
            config.heartbeat_interval,
            Some(DEFAULT_HEARTBEAT_INTERVAL),
            "an unchanged retained forecast needs liveness"
        );
        assert_eq!(DEFAULT_HEARTBEAT_INTERVAL, Duration::from_secs(1_800));

        let bindings = config.clone().into_host_bindings().expect("valid bindings");
        assert_eq!(
            bindings.heartbeat_interval,
            Some(DEFAULT_HEARTBEAT_INTERVAL)
        );

        let faster = config
            .clone()
            .with_heartbeat_interval(Duration::from_secs(120))
            .into_host_bindings()
            .expect("valid bindings");
        assert_eq!(faster.heartbeat_interval, Some(Duration::from_secs(120)));

        let off = config
            .without_heartbeat()
            .into_host_bindings()
            .expect("valid bindings");
        assert_eq!(off.heartbeat_interval, None);
    }

    #[test]
    fn plaintext_origins_need_a_local_only_egress_rule() {
        let config = WeatherConfig::new(metno_provider()).expect("valid configuration");

        let err = config
            .clone()
            .with_endpoint(
                "http://api.met.no",
                EgressRule::HostPattern {
                    hosts: vec![METNO_HOST.to_string()],
                },
            )
            .expect_err("plaintext to a public host must be refused");
        assert!(matches!(err, RuntimeError::InvalidBinding { .. }));

        let local = config
            .with_endpoint(
                "http://127.0.0.1:8080",
                EgressRule::LocalOnly {
                    cidrs: vec!["127.0.0.1/32".to_string()],
                },
            )
            .expect("plaintext to a loopback stand-in is allowed");
        assert_eq!(local.api_base_url, "http://127.0.0.1:8080");

        let bad_scheme = WeatherConfig::new(metno_provider())
            .expect("valid configuration")
            .with_endpoint(
                "ftp://api.met.no",
                EgressRule::HostPattern {
                    hosts: vec![METNO_HOST.to_string()],
                },
            );
        assert!(bad_scheme.is_err());
    }

    #[test]
    fn a_configuration_rejects_an_unusable_provider_or_key() {
        assert!(WeatherConfig::new(WeatherProvider::MetNo {
            latitude: 91.0,
            longitude: 0.0
        })
        .is_err());

        assert!(WeatherConfig::new(WeatherProvider::Nws {
            forecast_path: "/gridpoints/../../admin".to_string()
        })
        .is_err());

        let config = WeatherConfig::new(metno_provider()).expect("valid configuration");
        assert!(config.clone().with_thing_key("../escape").is_err());
        assert!(config.with_thing_key("locations/zone-a").is_ok());
    }

    #[test]
    fn host_bindings_mount_the_forecast_thing_and_stay_tainted() {
        let bindings = WeatherConfig::new(metno_provider())
            .expect("valid configuration")
            .with_thing_key("locations/zone-a")
            .expect("a safe nested key")
            .into_host_bindings()
            .expect("valid bindings");

        assert_eq!(bindings.origin, Origin::ExternalUntrusted);
        assert_eq!(bindings.initial_things.len(), 1);
        assert_eq!(bindings.initial_things[0].0.as_str(), "locations/zone-a");
        assert_eq!(
            bindings.initial_things[0].1,
            vec![SchemaTag::new(WEATHER_SCHEMA_TAG).expect("valid tag")]
        );
        assert_eq!(
            bindings.schedule,
            PollSchedule::Interval {
                period: DEFAULT_POLL_INTERVAL
            }
        );
        assert_eq!(
            bindings.command_schema, None,
            "a read-only adapter declares no accepted schema"
        );
    }

    // -----------------------------------------------------------------------------------------
    // R1: the canonical builder is safe by construction, not by convention.
    // -----------------------------------------------------------------------------------------

    #[test]
    fn bindings_without_a_heartbeat_get_the_documented_default() {
        let bindings = bare_bindings();
        assert_eq!(
            bindings.heartbeat_interval, None,
            "the SDK's own default is no heartbeat at all"
        );

        // `completed_bindings(.., true)` is exactly what `build_weather_interpreter` hands to
        // `PollInterpreter::new`, so this is the bindings the interpreter really runs with.
        let completed = completed_bindings(bindings.clone(), true).expect("valid bindings");
        assert_eq!(
            completed.heartbeat_interval,
            Some(DEFAULT_HEARTBEAT_INTERVAL),
            "a retained forecast with no heartbeat is indistinguishable from a dead adapter"
        );
        assert_eq!(DEFAULT_HEARTBEAT_INTERVAL, Duration::from_secs(1_800));

        // And the entry point itself completes rather than refuses such bindings.
        let interpreter = build_weather_interpreter(metno_codec(), bindings, broker())
            .expect("bindings with no heartbeat are completed, not refused");
        assert_eq!(
            interpreter.manifest().principal.as_str(),
            "/adapters/weather"
        );
    }

    #[test]
    fn an_explicit_heartbeat_is_preserved_by_both_entry_points() {
        for interval in [
            Duration::from_secs(120),
            DEFAULT_HEARTBEAT_INTERVAL,
            Duration::from_secs(86_400),
        ] {
            let raw = bare_bindings().with_heartbeat_interval(interval);
            let completed = completed_bindings(raw, true).expect("valid bindings");
            assert_eq!(
                completed.heartbeat_interval,
                Some(interval),
                "an explicit heartbeat must survive the defaulting"
            );

            let configured = WeatherConfig::new(metno_provider())
                .expect("valid configuration")
                .with_heartbeat_interval(interval)
                .into_host_bindings()
                .expect("valid bindings");
            assert_eq!(
                completed_bindings(configured, false)
                    .expect("valid bindings")
                    .heartbeat_interval,
                Some(interval)
            );
        }
    }

    #[test]
    fn an_explicit_no_heartbeat_survives_the_configuration_path_only() {
        // `WeatherConfig` can say "none, on purpose", and that must survive both
        // `into_host_bindings` and `build_weather_adapter`.
        let silent = WeatherConfig::new(metno_provider())
            .expect("valid configuration")
            .without_heartbeat();
        let bindings = silent.clone().into_host_bindings().expect("valid bindings");
        assert_eq!(bindings.heartbeat_interval, None);
        assert_eq!(
            completed_bindings(bindings.clone(), false)
                .expect("valid bindings")
                .heartbeat_interval,
            None,
            "the configuration path must not install a heartbeat behind the caller's back"
        );
        let interpreter =
            build_weather_adapter(silent, broker()).expect("a deliberately silent adapter builds");
        assert_eq!(
            interpreter.manifest().principal.as_str(),
            "/adapters/weather"
        );

        // Raw bindings cannot express that, so the canonical builder installs the default. This
        // is the documented SDK limitation, not a silent override of an explicit choice.
        assert_eq!(
            completed_bindings(bindings, true)
                .expect("valid bindings")
                .heartbeat_interval,
            Some(DEFAULT_HEARTBEAT_INTERVAL)
        );
    }

    #[test]
    fn a_clock_driven_schedule_is_preserved_and_never_rewritten() {
        let clock_glob = "/adapters/clock/forecast".to_string();
        let clock_driven = bare_bindings().with_schedule(PollSchedule::ClockBus {
            clock_glob: clock_glob.clone(),
        });

        let completed = completed_bindings(clock_driven.clone(), true).expect("valid bindings");
        assert_eq!(
            completed.schedule, clock_driven.schedule,
            "an explicit host schedule must never be rewritten"
        );

        // The manifest proves the interpreter really observes that clock and nothing else.
        let interpreter = build_weather_interpreter(metno_codec(), clock_driven, broker())
            .expect("a clock-driven adapter builds");
        let clock_tick = SchemaName::parse("clock.tick@1").expect("valid schema");
        assert!(
            interpreter.manifest().bus_grants.iter().any(|grant| {
                grant.action == BusAction::Receive
                    && grant.schema == SchemaPattern::Exact(clock_tick.clone())
                    && matches!(
                        &grant.target,
                        GrantTarget::PathGlob(glob) if glob.as_str() == clock_glob
                    )
            }),
            "the host's own clock glob must survive into the manifest"
        );

        // A bounded interval observes no clock at all.
        let interval = build_weather_interpreter(
            metno_codec(),
            bare_bindings().with_schedule(PollSchedule::Interval {
                period: DEFAULT_POLL_INTERVAL,
            }),
            broker(),
        )
        .expect("an interval-driven adapter builds");
        assert!(
            !interval
                .manifest()
                .bus_grants
                .iter()
                .any(|grant| grant.schema == SchemaPattern::Exact(clock_tick.clone())),
            "an interval schedule must not subscribe to a clock"
        );
    }

    #[test]
    fn a_configuration_still_produces_the_bounded_interval_and_heartbeat() {
        let config = WeatherConfig::new(metno_provider()).expect("valid configuration");
        assert_eq!(
            config.schedule,
            PollSchedule::Interval {
                period: DEFAULT_POLL_INTERVAL
            }
        );

        let completed =
            completed_bindings(config.into_host_bindings().expect("valid bindings"), false)
                .expect("valid bindings");
        assert_eq!(
            completed.schedule,
            PollSchedule::Interval {
                period: DEFAULT_POLL_INTERVAL
            }
        );
        assert_eq!(
            completed.heartbeat_interval,
            Some(DEFAULT_HEARTBEAT_INTERVAL)
        );
    }

    // -----------------------------------------------------------------------------------------
    // R2: the poll interval has a floor, and a hot loop is never accepted silently.
    // -----------------------------------------------------------------------------------------

    #[test]
    fn a_sub_minimum_poll_interval_is_refused_by_the_builder() {
        assert_eq!(MIN_POLL_INTERVAL, Duration::from_secs(60));

        for period in [
            Duration::ZERO,
            Duration::from_millis(1),
            Duration::from_millis(999),
            Duration::from_secs(59),
        ] {
            let err = refusal(build_weather_interpreter(
                metno_codec(),
                bare_bindings().with_schedule(PollSchedule::Interval { period }),
                broker(),
            ));
            assert!(
                matches!(err, RuntimeError::InvalidBinding { .. }),
                "{period:?} gave {err:?}"
            );
            let message = err.to_string();
            assert!(
                message.contains("MIN_POLL_INTERVAL") && message.contains("60s"),
                "the refusal must name the floor: {message}"
            );
            assert!(
                message.contains("public"),
                "the refusal must name the provider-etiquette reason: {message}"
            );
        }

        // The floor itself, and anything above it, is accepted.
        for period in [
            MIN_POLL_INTERVAL,
            DEFAULT_POLL_INTERVAL,
            Duration::from_secs(3_600),
        ] {
            let interpreter = build_weather_interpreter(
                metno_codec(),
                bare_bindings().with_schedule(PollSchedule::Interval { period }),
                broker(),
            )
            .expect("a polite interval is accepted");
            assert_eq!(
                interpreter.manifest().principal.as_str(),
                "/adapters/weather"
            );
        }
    }

    #[test]
    fn with_poll_interval_clamps_to_the_floor() {
        let config = WeatherConfig::new(metno_provider()).expect("valid configuration");

        for period in [
            Duration::ZERO,
            Duration::from_millis(1),
            Duration::from_secs(59),
        ] {
            let clamped = config.clone().with_poll_interval(period);
            assert_eq!(
                clamped.schedule,
                PollSchedule::Interval {
                    period: MIN_POLL_INTERVAL
                },
                "{period:?} must be raised to the floor"
            );
            assert_eq!(
                clamped
                    .into_host_bindings()
                    .expect("clamped bindings are valid")
                    .schedule,
                PollSchedule::Interval {
                    period: MIN_POLL_INTERVAL
                }
            );
        }
    }

    #[test]
    fn a_reasonable_poll_interval_is_accepted_unchanged() {
        for period in [
            MIN_POLL_INTERVAL,
            DEFAULT_POLL_INTERVAL,
            Duration::from_secs(3_600),
            Duration::from_secs(86_400),
        ] {
            let config = WeatherConfig::new(metno_provider())
                .expect("valid configuration")
                .with_poll_interval(period);
            assert_eq!(config.schedule, PollSchedule::Interval { period });

            let bindings = config.into_host_bindings().expect("valid bindings");
            assert_eq!(bindings.schedule, PollSchedule::Interval { period });
            assert!(build_weather_interpreter(metno_codec(), bindings, broker()).is_ok());
        }
    }

    #[test]
    fn a_sub_minimum_interval_in_the_public_field_is_refused_not_clamped() {
        let mut config = WeatherConfig::new(metno_provider()).expect("valid configuration");
        config.schedule = PollSchedule::Interval {
            period: Duration::from_millis(250),
        };

        let err = config
            .clone()
            .into_host_bindings()
            .expect_err("the public field is not a way around the floor");
        assert!(matches!(err, RuntimeError::InvalidBinding { .. }));
        assert!(err.to_string().contains("MIN_POLL_INTERVAL"), "{err}");

        let err = refusal(build_weather_adapter(config, broker()));
        assert!(matches!(err, RuntimeError::InvalidBinding { .. }));

        // `ManualOnly` never polls, so it is not a hot loop and stays allowed.
        let mut manual = WeatherConfig::new(metno_provider()).expect("valid configuration");
        manual.schedule = PollSchedule::ManualOnly;
        assert_eq!(
            manual
                .into_host_bindings()
                .expect("a never-polling schedule is valid")
                .schedule,
            PollSchedule::ManualOnly
        );
    }
}
