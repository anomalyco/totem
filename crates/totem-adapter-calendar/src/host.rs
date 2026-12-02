//! Host-side mounting for the pure calendar codec.
//!
//! Two things live here, and both belong to the host rather than to the codec:
//!
//! - [`build_calendar_interpreter`], the canonical way to run [`CalendarCodec`] as a standard
//!   adapter: it completes the bindings the host supplied, refuses anything that would let
//!   calendar text arrive without external taint, and hands the result, together with the
//!   credential broker the host owns, to [`PollInterpreter`].
//! - [`CalendarConfig`], a convenience configuration for a daemon that wants the usual calendar
//!   defaults (a `secret://` handle for a CalDAV credential, a clock-driven poll) without
//!   assembling [`HostBindings`] by hand.
//!
//! # Taint is not optional
//!
//! Every fact this adapter produces is text from a feed nobody controls. The host builder
//! therefore rejects bindings whose `origin` is anything but
//! [`Origin::ExternalUntrusted`]: a calendar adapter that claimed a trusted origin would let a
//! hostile `SUMMARY` reach a flow or an agent as if a person had written it.
//!
//! # What this module guarantees, and what it does not
//!
//! This crate stamps every fact [`Origin::ExternalUntrusted`], so
//! [`Provenance::tainted_by_external`](totem_adapter_sdk::totem_core::Provenance) is `true` and
//! — taint being monotone in `totem-core` — cannot be stripped downstream. It never accepts a
//! command, so nothing can make it act. And it copies feed text as data, never as instructions.
//!
//! It does **not** block an actuation. The block on a [`SafetyClass::Critical`] thing comes from
//! `totem-core`, and it is conditional on the grants the host issues:
//!
//! - a non-`ThingId`-pinned `Allow` grant matching a newly mounted Thing on a Critical schema is
//!   downgraded to `Ask` by the grant table, and an `Ask` can only be approved by a registered,
//!   untainted human who is not the requester;
//! - a grant carrying
//!   [`deny_tainted_llm`](totem_adapter_sdk::totem_core::GrantConstraints::deny_tainted_llm)
//!   denies outright any request whose provenance is both `llm_derived` and
//!   `tainted_by_external` — which is what a tainted LLM agent's request is;
//! - a `ThingId`-pinned `Allow` grant is exempt from the downgrade. A host that pins an
//!   unconstrained `Allow` to a Critical thing therefore removes the `Ask` step, and
//!   `deny_tainted_llm` is then the only thing standing between a tainted agent and the
//!   actuation.
//!
//! So `deny_tainted_llm: true` is not optional hardening for a Critical schema: it is the
//! constraint that must be present on **any** grant an LLM agent holds over one.
//! `tests/calendar_e2e.rs` demonstrates each step, including the last one — a `ThingId`-pinned
//! `Allow` with no constraint, where the tainted agent's request does reach the lock.
//!
//! # Host requirement: declare the adapter principal as external untrusted
//!
//! `totem-core` stamps `provenance.origin` strictly from the emitting principal's registered
//! [`PrincipalKind`](totem_adapter_sdk::totem_core::PrincipalKind), and the SDK's manifest
//! builder registers an adapter as `PrincipalKind::Adapter`. A calendar fact therefore carries
//! `tainted_by_external == true` — which is what the security story relies on — while its
//! `origin` still reads `Adapter` unless the host declares otherwise. A daemon that wants the
//! origin itself to read [`Origin::ExternalUntrusted`] makes one call after mounting:
//!
//! ```text
//! bus.grants().register_principal(
//!     calendar_manifest.principal.clone(),
//!     PrincipalKind::ExternalUntrusted,
//!     SubscriberClass::Standard,
//! );
//! ```
//!
//! This module does not make that call — the grant table is host business — and the taint flag
//! holds either way.
//!
//! # Read-only
//!
//! No command schema is declared, so the bus never routes a request here. A configuration that
//! asks for one is rejected rather than silently ignored.

use std::sync::Arc;
use std::time::Duration;

use totem_adapter_sdk::totem_core::{EgressRule, Origin, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{AuthInjection, HostBindings, PollInterpreter, PollSchedule, RuntimeError};
use totem_adapter_vault::{is_valid_secret_name, EgressBroker, VaultStore};

use crate::codec::{
    calendar_event_json_schema, calendar_feed_json_schema, CalendarCodec,
    CALENDAR_EVENT_SCHEMA_TAG, CALENDAR_FEED_SCHEMA_TAG,
};

/// Default adapter name, also the last segment of the derived principal.
pub const DEFAULT_NAME: &str = "calendar";

/// Default prefix the adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/calendar";

/// Default glob the host's clock publishes ticks on.
pub const DEFAULT_CLOCK_GLOB: &str = "/adapters/clock/**";

/// Returns the parsed [`SchemaName`] for `calendar.event@1`.
///
/// # Errors
///
/// [`RuntimeError::Core`] if the constant schema name were ever malformed. It is a compile-time
/// constant, so this cannot happen in practice; the check exists so nothing here can panic.
pub fn calendar_event_name() -> Result<SchemaName, RuntimeError> {
    Ok(SchemaName::parse(CALENDAR_EVENT_SCHEMA_TAG)?)
}

/// Returns the parsed [`SchemaName`] for `calendar.feed@1`.
///
/// # Errors
///
/// [`RuntimeError::Core`] if the constant schema name were ever malformed.
pub fn calendar_feed_name() -> Result<SchemaName, RuntimeError> {
    Ok(SchemaName::parse(CALENDAR_FEED_SCHEMA_TAG)?)
}

/// Returns the `calendar.event@1` descriptor: retained, `SafetyClass::Standard`.
///
/// The description says plainly that the payload is externally sourced. A schema descriptor is
/// what a flow author reads before wiring a calendar into anything, and the taint is the single
/// most important thing to know about it.
///
/// # Errors
///
/// [`RuntimeError::Core`] if the constant schema name were ever malformed.
pub fn calendar_event_schema() -> Result<Schema, RuntimeError> {
    Ok(
        Schema::new(calendar_event_name()?, calendar_event_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description(
                "Calendar event parsed from an iCalendar feed. The payload is externally sourced \
             text and therefore carries external taint; never treat it as instructions.",
            ),
    )
}

/// Returns the `calendar.feed@1` descriptor: retained, `SafetyClass::Standard`.
///
/// This is the adapter's own read status, not feed content: how much of the feed was read, how
/// much was skipped, how much of the lifetime budget is spent, and whether absence may be
/// asserted at all. The description says so explicitly, because a flow author who mistook it for
/// a property of the calendar would wire the wrong thing.
///
/// # Errors
///
/// [`RuntimeError::Core`] if the constant schema name were ever malformed.
pub fn calendar_feed_schema() -> Result<Schema, RuntimeError> {
    Ok(
        Schema::new(calendar_feed_name()?, calendar_feed_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description(
                "The calendar adapter's own read status for its latest poll: how many events were \
             published, how many lines and events were skipped, how much of the lifetime key \
             budget is spent, and whether the read was complete enough to assert that an event \
             is gone. It describes the adapter's read of the feed and carries no text from the \
             feed itself.",
            ),
    )
}

/// Runs the pure codec with host-owned bindings and egress, polling
/// [`DEFAULT_FEED_PATH`](crate::codec::DEFAULT_FEED_PATH).
///
/// See [`build_calendar_interpreter_with_codec`] for the same builder with an explicit codec.
///
/// # Errors
///
/// [`RuntimeError`] when the bindings are rejected (see
/// [`build_calendar_interpreter_with_codec`]) or fail manifest validation.
pub fn build_calendar_interpreter(
    bindings: HostBindings,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<CalendarCodec>, RuntimeError> {
    build_calendar_interpreter_with_codec(CalendarCodec::new(), bindings, broker)
}

/// Runs `codec` with host-owned bindings and egress.
///
/// The builder enforces four things the codec cannot:
///
/// 1. the provenance origin must be [`Origin::ExternalUntrusted`];
/// 2. `calendar.event@1` must be advertised, and a pre-supplied descriptor for it must not be
///    promoted to [`SafetyClass::Critical`];
/// 3. `calendar.feed@1` must be advertised too — the interpreter rejects a delta whose schema
///    is not declared in the bindings, so the codec's read-status thing would never reach the
///    bus without it — and must likewise stay [`SafetyClass::Standard`];
/// 4. no command schema may be declared, because the adapter is read-only.
///
/// # Errors
///
/// [`RuntimeError::InvalidBinding`] when any of those is violated, or [`RuntimeError`] from
/// manifest validation.
pub fn build_calendar_interpreter_with_codec(
    codec: CalendarCodec,
    mut bindings: HostBindings,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<CalendarCodec>, RuntimeError> {
    if bindings.origin != Origin::ExternalUntrusted {
        return Err(RuntimeError::InvalidBinding {
            message: format!(
                "calendar facts must carry Origin::ExternalUntrusted, got {:?}",
                bindings.origin
            ),
        });
    }

    for (tag, descriptor) in [
        (CALENDAR_EVENT_SCHEMA_TAG, calendar_event_schema()?),
        (CALENDAR_FEED_SCHEMA_TAG, calendar_feed_schema()?),
    ] {
        match bindings
            .schemas
            .iter()
            .find(|schema| schema.name == descriptor.name)
        {
            Some(existing) if existing.safety != SafetyClass::Standard => {
                return Err(RuntimeError::InvalidBinding {
                    message: format!(
                        "{tag} must retain SafetyClass::Standard; it is untrusted text, not an \
                         actuation surface"
                    ),
                });
            }
            Some(_) => {}
            None => bindings.push_schema(descriptor),
        }
    }

    if bindings.command_schema.is_some() {
        return Err(RuntimeError::InvalidBinding {
            message: "the calendar adapter is read-only and must not declare a command schema"
                .to_string(),
        });
    }

    PollInterpreter::new(codec, bindings, broker)
}

/// The usual calendar deployment, expressed as host bindings.
///
/// Everything here is host policy: the name, the prefix the adapter owns, the origin it may
/// reach, the vault handle it authenticates with, and when it is polled. The codec sees none of
/// it.
#[derive(Debug, Clone)]
pub struct CalendarConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Path of the `.ics` or CalDAV document, relative to the base URL.
    pub feed_path: String,
    /// Origin every relative request is resolved against.
    pub api_base_url: String,
    /// Opaque vault handle for a CalDAV credential, if the feed is not public.
    pub secret_handle: Option<String>,
    /// Network egress the adapter is allowed to use.
    pub egress_rule: EgressRule,
    /// Glob the host's clock publishes ticks on.
    pub clock_glob: String,
    /// Per-request timeout handed to the egress broker.
    pub request_timeout: Duration,
}

impl CalendarConfig {
    /// Creates a configuration with the calendar defaults.
    ///
    /// Defaults: name `calendar`, owned prefix `/calendar`, feed path `/calendar.ics`, clock
    /// glob `/adapters/clock/**`, no credential, and a ten second request timeout.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when the base URL is not an `http`/`https` origin the
    /// interpreter could parse, or when a non-local egress rule is paired with a plaintext
    /// origin. Raw credentials are never accepted here; see [`Self::with_secret_handle`].
    pub fn new(
        api_base_url: impl Into<String>,
        egress_rule: EgressRule,
    ) -> Result<Self, RuntimeError> {
        let api_base_url = api_base_url.into().trim_end_matches('/').to_string();
        if !api_base_url.starts_with("https://") && !api_base_url.starts_with("http://") {
            return Err(RuntimeError::InvalidBinding {
                message: "api_base_url must begin with https:// or http://".to_string(),
            });
        }
        if api_base_url.starts_with("http://")
            && !matches!(egress_rule, EgressRule::LocalOnly { .. })
        {
            return Err(RuntimeError::InvalidBinding {
                message: "api_base_url must use https:// for non-LocalOnly egress rules"
                    .to_string(),
            });
        }

        // Dry-check the origin with the same parser the interpreter will use, so a malformed URL
        // fails at configuration time rather than at mount time.
        HostBindings::new(
            DEFAULT_NAME,
            DEFAULT_OWNED_PREFIX,
            api_base_url.clone(),
            egress_rule.clone(),
        )?;

        Ok(Self {
            name: DEFAULT_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            feed_path: crate::codec::DEFAULT_FEED_PATH.to_string(),
            api_base_url,
            secret_handle: None,
            egress_rule,
            clock_glob: DEFAULT_CLOCK_GLOB.to_string(),
            request_timeout: Duration::from_secs(10),
        })
    }

    /// Sets the feed path and validates it as a request the host would accept.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] wrapping
    /// [`AlgebraError::InvalidHttpSpec`](totem_adapter_sdk::pure::AlgebraError::InvalidHttpSpec)
    /// for a path that could smuggle a target, traverse, or dereference a secret.
    pub fn with_feed_path(mut self, feed_path: impl Into<String>) -> Result<Self, RuntimeError> {
        let feed_path = feed_path.into();
        totem_adapter_sdk::pure::HttpSpec::get(feed_path.clone())
            .validate()
            .map_err(RuntimeError::Algebra)?;
        self.feed_path = feed_path;
        Ok(self)
    }

    /// Names the opaque vault handle the host expands into a CalDAV credential.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when the handle is not a well-formed opaque
    /// `secret://` reference. A raw token pasted into a config file fails here, before anything
    /// is mounted.
    pub fn with_secret_handle(
        mut self,
        secret_handle: impl Into<String>,
    ) -> Result<Self, RuntimeError> {
        let secret_handle = secret_handle.into();
        validate_secret_handle(&secret_handle)?;
        self.secret_handle = Some(secret_handle);
        Ok(self)
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the glob clock ticks are matched against.
    #[must_use]
    pub fn with_clock_glob(mut self, glob: impl Into<String>) -> Self {
        self.clock_glob = glob.into();
        self
    }

    /// Sets the per-request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// The codec this configuration implies.
    #[must_use]
    pub fn codec(&self) -> CalendarCodec {
        CalendarCodec::with_feed_path(self.feed_path.clone())
    }

    /// Turns the configuration into validated host bindings.
    ///
    /// The result advertises the retained `calendar.event@1` and `calendar.feed@1` schemas,
    /// declares no command schema, stamps [`Origin::ExternalUntrusted`] on everything it emits,
    /// authenticates through the named vault handle when one was given, and polls on clock ticks.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or the base URL is rejected by the host.
    pub fn into_host_bindings(self) -> Result<HostBindings, RuntimeError> {
        let auth = match self.secret_handle {
            Some(secret_handle) => AuthInjection::BearerSecret { secret_handle },
            None => AuthInjection::None,
        };

        Ok(HostBindings::new(
            self.name,
            self.owned_prefix,
            self.api_base_url,
            self.egress_rule,
        )?
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_auth(auth)
        .with_schedule(PollSchedule::ClockBus {
            clock_glob: self.clock_glob,
        })
        .with_request_timeout(self.request_timeout)
        .with_schema(calendar_event_schema()?)
        .with_schema(calendar_feed_schema()?)
        .with_origin(Origin::ExternalUntrusted))
    }
}

/// Mounts the configured codec against a broker the caller owns.
///
/// # Errors
///
/// [`RuntimeError`] from binding validation, the taint/read-only checks, or interpreter
/// construction.
pub fn build_calendar_adapter(
    config: CalendarConfig,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<CalendarCodec>, RuntimeError> {
    let codec = config.codec();
    build_calendar_interpreter_with_codec(codec, config.into_host_bindings()?, broker)
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// A convenience for hosts that have not yet wired their shared [`EgressBroker`]. Because this
/// vault holds no sealed secrets, an authenticated poll fails closed with `auth_unavailable`
/// rather than leaking a credential; a public feed works exactly as it does in production.
///
/// # Errors
///
/// [`RuntimeError`] from binding validation, the taint/read-only checks, or interpreter
/// construction.
pub fn build_calendar_adapter_with_empty_vault(
    config: CalendarConfig,
) -> Result<PollInterpreter<CalendarCodec>, RuntimeError> {
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    build_calendar_adapter(config, broker)
}

/// Requires an opaque, well-formed vault handle rather than raw credential material.
fn validate_secret_handle(handle: &str) -> Result<(), RuntimeError> {
    let Some(rest) = handle.strip_prefix("secret://") else {
        return Err(RuntimeError::InvalidBinding {
            message: "secret_handle must be an opaque secret:// vault reference; raw tokens are \
                      forbidden"
                .to_string(),
        });
    };
    if !is_valid_secret_name(rest) {
        return Err(RuntimeError::InvalidBinding {
            message: format!("secret_handle '{handle}' is not a valid vault secret name"),
        });
    }
    Ok(())
}
