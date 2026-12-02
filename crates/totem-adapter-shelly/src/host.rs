//! Host-side mounting for the pure Shelly codec.
//!
//! Everything in this module is host policy, never device logic:
//!
//! - [`build_shelly_interpreter`] completes the bindings a host supplied (the schemas a family
//!   emits, the single command schema that family accepts, and the safety class of `cover@1`)
//!   and hands them, together with the credential broker the host owns, to [`PollInterpreter`].
//! - [`ShellyConfig`] expresses the usual deployment as one value: the device origin, the
//!   egress rule it may use, an optional opaque vault handle, the clock glob it polls on and
//!   the channels that exist before readiness.
//!
//! The codec sees none of it. It names no origin, holds no credential, opens no socket, reads
//! no clock and takes no lock, so a recorded status document replays to exactly the same
//! deltas as a live one.
//!
//! # Authentication
//!
//! A Shelly Gen2+ device protects its HTTP channel with RFC 7616 digest authentication
//! (SHA-256), answering an unauthenticated request with `401` and a `WWW-Authenticate`
//! challenge (<https://shelly-api-docs.shelly.cloud/gen2/General/Authentication>). Performing
//! that challenge/response is the host's own HTTP client's concern: neither this crate nor the
//! SDK's auth injection can produce a digest response.
//!
//! What a configuration can declare is a host-owned *static* `Authorization` header, for a
//! device or a reverse proxy in front of one that accepts a static credential — see
//! [`ShellyConfig::with_authorization_secret`]. A configuration only ever names an opaque
//! `secret://` handle, a raw credential pasted into configuration is rejected before anything is
//! mounted, and a static credential is never sent over a plaintext `http://` origin. The codec
//! never sees a credential in any case.
//!
//! # Names are per family
//!
//! The default adapter name and owned prefix are derived from the family
//! (`shelly-<family>` / `/shelly-<family>`), not from the device, so a second device of the same
//! family must be given its own name and prefix with [`ShellyConfig::with_name`] and
//! [`ShellyConfig::with_owned_prefix`].

use std::sync::Arc;
use std::time::Duration;

use totem_adapter_sdk::totem_core::{EgressRule, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    schemas, AuthInjection, HostBindings, PollInterpreter, PollSchedule, RuntimeError, SchemaTag,
    ThingKey,
};
use totem_adapter_vault::{is_valid_secret_name, EgressBroker, VaultStore};

use crate::codec::{
    channel_key, ShellyChannel, ShellyCodec, ShellyFamily, ENERGY_SCHEMA_TAG, MAX_CHANNEL_INDEX,
    POWER_SCHEMA_TAG,
};

/// Local-network egress CIDR a Shelly device typically lives on.
///
/// `192.168.0.0/16` is one of the three RFC 1918 private blocks (`10.0.0.0/8`,
/// `172.16.0.0/12` and `192.168.0.0/16` are the other two), never a real host address. It is a
/// private range the core accepts as strictly local for [`EgressRule::LocalOnly`], so a host
/// that starts from this placeholder gets a manifest that validates and still cannot reach the
/// public internet. A deployment should narrow it to the subnet its devices actually sit on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &["192.168.0.0/16"];

/// Glob the host's clock publishes ticks on.
pub const DEFAULT_CLOCK_GLOB: &str = "/adapters/clock/**";

/// Default per-request timeout for a local device.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Header the host writes a static device credential into.
const DEVICE_AUTH_HEADER: &str = "Authorization";

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// Schema descriptor for `power.watts@1` (retained, [`SafetyClass::Standard`]).
///
/// The payload is `{"watts": <number>}`: instantaneous active power as reported by the
/// device's `apower` field.
#[must_use]
pub fn power_watts_schema() -> Schema {
    Schema::new(
        power_watts_name(),
        serde_json::json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous active power in watts")
}

/// Schema descriptor for `energy.kwh@1` (retained, [`SafetyClass::Standard`]).
///
/// The payload is `{"kwh": <number>}`: a cumulative energy counter converted from the device's
/// watt-hour total. It is resettable, not monotonic: `Switch.ResetCounters`,
/// `Light.ResetCounters` and `Cover.ResetCounters` can reset `aenergy.total`, so a consumer must
/// read a decrease as a counter reset rather than as an error.
#[must_use]
pub fn energy_kwh_schema() -> Schema {
    Schema::new(
        energy_kwh_name(),
        serde_json::json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Accumulated active energy in kilowatt-hours")
}

/// Every schema a family emits.
///
/// The family state schema comes first (`switch@1` for [`ShellyFamily::Switch`] and
/// [`ShellyFamily::Light`], `cover@1` for [`ShellyFamily::Cover`]), then `brightness@1` for a
/// dimmer, then the three meter schemas every family may project. Canonical descriptors come
/// from [`totem_adapter_sdk::schemas`]; only the two meter schemas Totem does not ship
/// canonically are declared here.
#[must_use]
pub fn shelly_schemas(family: ShellyFamily) -> Vec<Schema> {
    let mut out = Vec::with_capacity(5);
    match family {
        ShellyFamily::Switch => out.push(schemas::switch_schema()),
        ShellyFamily::Light => {
            out.push(schemas::switch_schema());
            out.push(schemas::brightness_schema());
        }
        ShellyFamily::Cover => out.push(schemas::cover_schema()),
    }
    out.push(power_watts_schema());
    out.push(energy_kwh_schema());
    out.push(schemas::temperature_schema());
    out
}

/// The single command schema a family's interpreter accepts.
///
/// A [`PollInterpreter`] accepts exactly one command schema, which is why one interpreter
/// exists per family: covers keep `cover@1` ([`SafetyClass::Critical`]) while switches and
/// dimmers stay on `switch@1` ([`SafetyClass::Standard`]).
#[must_use]
pub fn family_command_schema(family: ShellyFamily) -> SchemaName {
    match family {
        ShellyFamily::Switch | ShellyFamily::Light => schemas::switch(),
        ShellyFamily::Cover => schemas::cover(),
    }
}

/// Runs the pure codec with host-owned bindings and egress.
///
/// Every schema the family emits is pushed onto the bindings. A pre-supplied `cover@1`
/// descriptor must still be [`SafetyClass::Critical`]; it is never downgraded. The accepted
/// command schema is set to [`family_command_schema`] when the host left it unset, and any
/// other value is rejected.
///
/// # A cover thing must be declared and pinned first
///
/// `cover@1` is [`SafetyClass::Critical`], and that is what makes the core downgrade an unpinned
/// path-glob `Allow` on a newly mounted thing to `Ask`. A Critical emit on a thing the host has
/// not pinned cannot suspend for `Ask`, so a cover that would only be discovered by a poll must
/// be declared up front with [`ShellyConfig::with_initial_channels`] and pinned by the host
/// before that poll can emit it.
///
/// Denying a tainted LLM request is a different mechanism: the core denies such a request only
/// when a matching grant carries the `deny_tainted_llm` constraint. It is not a consequence of
/// [`SafetyClass::Critical`].
///
/// # Errors
///
/// [`RuntimeError::InvalidBinding`] when the bindings downgrade `cover@1` safety or declare an
/// incompatible command schema, and any [`RuntimeError`] from [`PollInterpreter::new`].
pub fn build_shelly_interpreter(
    family: ShellyFamily,
    mut bindings: HostBindings,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<ShellyCodec>, RuntimeError> {
    for schema in shelly_schemas(family) {
        bindings.push_schema(schema);
    }

    if let Some(existing) = bindings
        .schemas
        .iter()
        .find(|schema| schema.name == schemas::cover())
    {
        if existing.safety != SafetyClass::Critical {
            return Err(RuntimeError::InvalidBinding {
                message: "cover@1 schema must retain SafetyClass::Critical".to_string(),
            });
        }
    }

    let expected = family_command_schema(family);
    match &bindings.command_schema {
        None => bindings.command_schema = Some(expected),
        Some(existing) if *existing == expected => {}
        Some(other) => {
            return Err(RuntimeError::InvalidBinding {
                message: format!(
                    "shelly {} interpreter requires command_schema '{expected}', got '{other}'",
                    family.as_str()
                ),
            });
        }
    }

    PollInterpreter::new(ShellyCodec::new(family), bindings, broker)
}

/// The usual Shelly deployment, expressed as host bindings.
///
/// Everything here is host policy: the adapter's name, the prefix it owns, the origin it may
/// reach, the credential handle it authenticates with, when it is polled and which channels
/// already exist at readiness. The codec sees none of it.
///
/// The default name and owned prefix are per family (`shelly-<family>` and `/shelly-<family>`),
/// not per device. A second device of the same family therefore needs its own
/// [`ShellyConfig::with_name`] and [`ShellyConfig::with_owned_prefix`], or both instances would
/// claim the same bus prefix and the same principal.
///
/// Every field is public because other host code reads it, and every field may therefore be
/// mutated after construction. [`ShellyConfig::validate`] re-runs on
/// [`ShellyConfig::into_host_bindings`], so mutating a field cannot smuggle a broken
/// configuration past the plaintext-HTTP rule or the credential rule.
#[derive(Debug, Clone)]
pub struct ShellyConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Origin every relative request is resolved against.
    pub device_base_url: String,
    /// Which controllable surface family this instance projects.
    pub family: ShellyFamily,
    /// Network egress the adapter is allowed to use.
    pub egress_rule: EgressRule,
    /// Opaque vault handle the host expands into a static `Authorization` header, if any.
    pub secret_handle: Option<String>,
    /// Glob the host's clock publishes ticks on.
    pub clock_glob: String,
    /// Channel indices mounted before the interpreter signals readiness.
    pub initial_channels: Vec<u32>,
    /// Per-request timeout handed to the egress broker.
    pub request_timeout: Duration,
}

impl ShellyConfig {
    /// Creates a configuration with Shelly's defaults.
    ///
    /// Defaults: name `shelly-<family>`, owned prefix `/shelly-<family>`, clock glob
    /// [`DEFAULT_CLOCK_GLOB`], no secret handle, no initial channels and a five second request
    /// timeout.
    ///
    /// # Errors
    ///
    /// Every error [`ShellyConfig::validate`] reports — a device base URL that is not an
    /// `http`/`https` origin, or a plaintext `http://` origin under an egress rule that is not
    /// [`EgressRule::LocalOnly`] — plus [`RuntimeError::InvalidBinding`] when the origin, name
    /// or prefix fails the same validation the interpreter applies at mount time.
    pub fn new(
        family: ShellyFamily,
        device_base_url: impl Into<String>,
        egress_rule: EgressRule,
    ) -> Result<Self, RuntimeError> {
        let config = Self {
            name: format!("shelly-{}", family.as_str()),
            owned_prefix: format!("/shelly-{}", family.as_str()),
            device_base_url: device_base_url.into().trim_end_matches('/').to_string(),
            family,
            egress_rule,
            secret_handle: None,
            clock_glob: DEFAULT_CLOCK_GLOB.to_string(),
            initial_channels: Vec::new(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        };
        config.validate()?;

        // Dry-check the origin, name and prefix with the same validation the interpreter
        // applies, so a malformed URL fails at configuration time rather than at mount time.
        HostBindings::new(
            config.name.clone(),
            config.owned_prefix.clone(),
            config.device_base_url.clone(),
            config.egress_rule.clone(),
        )?;

        Ok(config)
    }

    /// Re-checks every rule [`ShellyConfig::new`] enforces.
    ///
    /// The rules are:
    ///
    /// - the device base URL is an `http://` or `https://` origin;
    /// - a plaintext `http://` device base URL implies [`EgressRule::LocalOnly`], because a
    ///   plaintext local device must never be reached over an internet-permitting rule;
    /// - when a `secret_handle` is declared, the handle is a well-formed opaque `secret://`
    ///   reference and the device base URL is not plaintext `http://`, because a static
    ///   credential is never sent in cleartext.
    ///
    /// This is called from [`ShellyConfig::new`], from
    /// [`ShellyConfig::with_authorization_secret`] and again from
    /// [`ShellyConfig::into_host_bindings`], so mutating a public field cannot bypass it.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when any rule above is broken. The message never echoes
    /// the secret handle.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        let base_url = self.device_base_url.as_str();
        if !base_url.starts_with("https://") && !base_url.starts_with("http://") {
            return Err(RuntimeError::InvalidBinding {
                message: "device_base_url must begin with http:// or https://".to_string(),
            });
        }

        let plaintext = base_url.starts_with("http://");
        if plaintext && !matches!(self.egress_rule, EgressRule::LocalOnly { .. }) {
            return Err(RuntimeError::InvalidBinding {
                message: "device_base_url must use https:// unless egress_rule is LocalOnly"
                    .to_string(),
            });
        }

        if let Some(handle) = self.secret_handle.as_deref() {
            validate_secret_handle(handle)?;
            if plaintext {
                return Err(RuntimeError::InvalidBinding {
                    message: "a static Authorization credential must never be sent over a \
                              plaintext http:// device_base_url; use https:// or declare no \
                              secret_handle"
                        .to_string(),
                });
            }
        }

        Ok(())
    }

    /// Declares an opaque vault handle the host expands into a static `Authorization` header.
    ///
    /// The codec never sees a credential: device authentication is a host HTTP client concern.
    /// The handle maps to [`AuthInjection::HeaderSecret`] with the host-owned `Authorization`
    /// header and a `Basic ` prefix, so the host writes a static
    /// `Authorization: Basic <secret>` header on every request.
    ///
    /// That is the right shape only for a device, or a reverse proxy in front of one, that
    /// accepts a static credential. Shelly Gen2+ devices instead require RFC 7616 digest
    /// authentication (SHA-256) with a nonce and a `401` challenge, which only the host's own
    /// HTTP client can supply; a static `Basic` header does not satisfy a digest-protected
    /// device. Such a device must be authenticated by the host HTTP client, not by this method.
    ///
    /// A static credential is never sent in cleartext, so this fails when `device_base_url`
    /// starts with `http://`.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when the handle is not a well-formed opaque
    /// `secret://<name>` reference, or when the device base URL is plaintext `http://`. A raw
    /// credential pasted into configuration fails here, before anything is mounted, and the
    /// error never echoes the handle.
    pub fn with_authorization_secret(
        mut self,
        secret_handle: impl Into<String>,
    ) -> Result<Self, RuntimeError> {
        let handle = secret_handle.into();
        validate_secret_handle(&handle)?;
        self.secret_handle = Some(handle);
        self.validate()?;
        Ok(self)
    }

    /// Declares channels to exist before the interpreter signals readiness.
    ///
    /// Duplicates are collapsed, keeping the first occurrence of each index.
    ///
    /// A `cover@1` thing is [`SafetyClass::Critical`], so a cover that must be able to emit has
    /// to be declared here and then pinned by the host: a Critical emit on a thing the host has
    /// not pinned cannot suspend for `Ask`, and a poll-discovered cover would otherwise appear
    /// with no chance to be approved first.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] for any index above
    /// [`MAX_CHANNEL_INDEX`].
    pub fn with_initial_channels<I: IntoIterator<Item = u32>>(
        mut self,
        channels: I,
    ) -> Result<Self, RuntimeError> {
        let mut validated: Vec<u32> = Vec::new();
        for index in channels {
            if index > MAX_CHANNEL_INDEX {
                return Err(RuntimeError::InvalidBinding {
                    message: format!(
                        "channel index {index} exceeds MAX_CHANNEL_INDEX {MAX_CHANNEL_INDEX}"
                    ),
                });
            }
            if !validated.contains(&index) {
                validated.push(index);
            }
        }
        self.initial_channels = validated;
        Ok(self)
    }

    /// Sets the adapter name.
    ///
    /// The default is per family, not per device (`shelly-<family>`), so a second device of the
    /// same family needs its own name or it would claim the same principal.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    ///
    /// The default is per family, not per device (`/shelly-<family>`), so a second device of the
    /// same family needs its own prefix or both instances would claim the same bus namespace.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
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

    /// Turns the configuration into validated host bindings.
    ///
    /// The result advertises every schema the family emits, accepts the family's single
    /// command schema, mounts one initial thing per declared channel (the channel key with its
    /// state schema tag), authenticates through the named vault handle when one was declared,
    /// and polls on clock ticks.
    ///
    /// [`ShellyConfig::validate`] runs first, so a field mutated after construction cannot get a
    /// plaintext device origin under an internet-permitting egress rule, or a static credential
    /// over plaintext `http://`, past this point.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when [`ShellyConfig::validate`] rejects the
    /// configuration, and any [`RuntimeError`] when the name, the owned prefix or the device
    /// base URL is rejected by the host, or when a channel key or schema tag cannot be built.
    pub fn into_host_bindings(self) -> Result<HostBindings, RuntimeError> {
        self.validate()?;

        let family = self.family;
        let mut bindings = HostBindings::new(
            self.name,
            self.owned_prefix,
            self.device_base_url,
            self.egress_rule,
        )?
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_schedule(PollSchedule::ClockBus {
            clock_glob: self.clock_glob,
        })
        .with_request_timeout(self.request_timeout);

        for schema in shelly_schemas(family) {
            bindings.push_schema(schema);
        }
        bindings.command_schema = Some(family_command_schema(family));

        // A static `Authorization: Basic <secret>` header, for a device or reverse proxy that
        // accepts one. `validate` has already refused a plaintext origin, and a digest-protected
        // Shelly device needs the host's own HTTP client instead.
        if let Some(secret_handle) = self.secret_handle {
            bindings.auth = AuthInjection::HeaderSecret {
                header_name: DEVICE_AUTH_HEADER.to_string(),
                secret_handle,
                prefix: Some("Basic ".to_string()),
            };
        }

        let state_tag = SchemaTag::new(family.state_schema_tag()).map_err(RuntimeError::Algebra)?;
        for index in self.initial_channels {
            let key: ThingKey =
                channel_key(ShellyChannel { family, index }).map_err(RuntimeError::Algebra)?;
            bindings.initial_things.push((key, vec![state_tag.clone()]));
        }

        Ok(bindings)
    }
}

/// Mounts the codec against a broker the caller owns.
///
/// # Errors
///
/// [`RuntimeError`] from binding validation or interpreter construction.
pub fn build_shelly_adapter_with_broker(
    config: ShellyConfig,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<ShellyCodec>, RuntimeError> {
    build_shelly_interpreter(config.family, config.into_host_bindings()?, broker)
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a convenience entrypoint for hosts that have not yet wired their shared
/// [`EgressBroker`]. Because that vault holds no sealed secret, an authenticated device fails
/// closed with `auth_unavailable` rather than leaking a credential. Real deployments must pass
/// their host-owned broker via [`build_shelly_interpreter`] or
/// [`build_shelly_adapter_with_broker`].
///
/// # Errors
///
/// [`RuntimeError`] from binding validation or interpreter construction.
pub fn build_shelly_adapter(
    config: ShellyConfig,
) -> Result<PollInterpreter<ShellyCodec>, RuntimeError> {
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    build_shelly_adapter_with_broker(config, broker)
}

/// Parsed schema name for `power.watts@1`.
fn power_watts_name() -> SchemaName {
    SchemaName::parse(POWER_SCHEMA_TAG).expect("static power.watts@1 schema name is valid")
}

/// Parsed schema name for `energy.kwh@1`.
fn energy_kwh_name() -> SchemaName {
    SchemaName::parse(ENERGY_SCHEMA_TAG).expect("static energy.kwh@1 schema name is valid")
}

/// Requires an opaque, well-formed vault handle rather than raw credential material.
///
/// The handle must begin with `secret://` and the remainder must satisfy
/// [`is_valid_secret_name`]. Neither error message echoes the handle, so a raw credential
/// pasted into configuration can never be recovered from a log line.
fn validate_secret_handle(handle: &str) -> Result<(), RuntimeError> {
    let Some(name) = handle.strip_prefix(SECRET_SCHEME) else {
        return Err(RuntimeError::InvalidBinding {
            message: "secret_handle must be an opaque secret:// vault reference; raw credentials are forbidden"
                .to_string(),
        });
    };
    if !is_valid_secret_name(name) {
        return Err(RuntimeError::InvalidBinding {
            message: "secret_handle is not a valid vault secret name".to_string(),
        });
    }
    Ok(())
}
