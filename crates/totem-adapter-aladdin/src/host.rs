//! Host-side mounting for the pure Aladdin codec.
//!
//! Two things live here, and both belong to the host rather than to the codec:
//!
//! - [`build_aladdin_interpreter`], the canonical way to run [`AladdinCodec`] as a standard
//!   adapter: it completes the bindings the host supplied and hands them, together with the
//!   credential broker the host owns, to [`PollInterpreter`].
//! - [`AladdinConfig`], a convenience configuration for a daemon that wants the usual Aladdin
//!   defaults (a `secret://` handle, a clock-driven poll, the critical cover schema) without
//!   assembling [`HostBindings`] by hand.
//!
//! The credential is named, never held. A configuration accepts an opaque vault handle and
//! rejects anything that looks like a raw token, so a token pasted into a config file fails
//! immediately instead of being shipped to the cloud.

use std::sync::Arc;
use std::time::Duration;

use totem_adapter_sdk::totem_core::{EgressRule, SafetyClass};
use totem_adapter_sdk::{
    schemas, AuthInjection, HostBindings, PollInterpreter, PollSchedule, RuntimeError, SchemaTag,
    ThingKey,
};
use totem_adapter_vault::{is_valid_secret_name, EgressBroker, VaultStore};

use crate::codec::{validate_door_id, AladdinCodec, COVER_SCHEMA_TAG};

/// Default cloud API host pattern, used by host configuration for an allowlist entry.
pub const DEFAULT_CLOUD_HOST_PATTERN: &str = "*.aladdinconnect.example.com";

/// Runs the pure codec with host-owned bindings and egress.
///
/// The `cover@1` (`SafetyClass::Critical`) schema is always advertised and `cover@1` is always
/// the accepted command shape. Pre-supplied bindings that downgrade `cover@1` below
/// `SafetyClass::Critical` or override `command_schema` to a non-cover schema are rejected.
///
/// # Errors
///
/// [`RuntimeError`] when the bindings downgrade `cover@1` safety, declare an incompatible
/// command schema, or fail manifest validation.
pub fn build_aladdin_interpreter(
    mut bindings: HostBindings,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<AladdinCodec>, RuntimeError> {
    let cover_name = schemas::cover();
    if let Some(existing) = bindings
        .schemas
        .iter()
        .find(|schema| schema.name == cover_name)
    {
        if existing.safety != SafetyClass::Critical {
            return Err(RuntimeError::InvalidBinding {
                message: "cover@1 schema must retain SafetyClass::Critical".to_string(),
            });
        }
    } else {
        bindings.push_schema(schemas::cover_schema());
    }

    match &bindings.command_schema {
        None => bindings.command_schema = Some(cover_name),
        Some(existing) if *existing == cover_name => {}
        Some(other) => {
            return Err(RuntimeError::InvalidBinding {
                message: format!(
                    "aladdin interpreter requires command_schema '{cover_name}', got '{other}'"
                ),
            });
        }
    }

    PollInterpreter::new(AladdinCodec::new(), bindings, broker)
}

/// The usual Aladdin deployment, expressed as host bindings.
///
/// Everything here is host policy: the name, the prefix the adapter owns, the origin it may
/// reach, the vault handle it is authenticated with, and when it is polled. The codec sees
/// none of it.
#[derive(Debug, Clone)]
pub struct AladdinConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Origin every relative request is resolved against.
    pub api_base_url: String,
    /// Opaque vault handle the host expands into a bearer token.
    pub secret_handle: String,
    /// Network egress the adapter is allowed to use.
    pub egress_rule: EgressRule,
    /// Glob the host's clock publishes ticks on.
    pub clock_glob: String,
    /// Doors mounted before the interpreter signals readiness.
    pub initial_doors: Vec<String>,
    /// Per-request timeout handed to the egress broker.
    pub request_timeout: Duration,
}

impl AladdinConfig {
    /// Creates a configuration with Aladdin's defaults.
    ///
    /// Defaults: name `aladdin`, owned prefix `/aladdin`, clock glob `/adapters/clock/**`, no
    /// initial doors, and a ten second request timeout.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when the base URL is not an `http`/`https` origin the
    /// interpreter could parse, or when the secret handle is not a well-formed opaque vault
    /// reference. Raw credentials are rejected here, before anything is mounted.
    pub fn new(
        api_base_url: impl Into<String>,
        secret_handle: impl Into<String>,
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

        let secret_handle = secret_handle.into();
        validate_secret_handle(&secret_handle)?;

        // Dry-check the origin with the same parser the interpreter will use, so a malformed
        // URL fails at configuration time rather than at mount time.
        HostBindings::new(
            DEFAULT_NAME,
            DEFAULT_OWNED_PREFIX,
            api_base_url.clone(),
            egress_rule.clone(),
        )?;

        Ok(Self {
            name: DEFAULT_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            api_base_url,
            secret_handle,
            egress_rule,
            clock_glob: DEFAULT_CLOCK_GLOB.to_string(),
            initial_doors: Vec::new(),
            request_timeout: Duration::from_secs(10),
        })
    }

    /// Declares doors to mount before readiness, validating every identifier.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] wrapping [`AlgebraError::InvalidKey`] for a door id that is
    /// not one safe path segment.
    ///
    /// [`AlgebraError::InvalidKey`]: totem_adapter_sdk::pure::AlgebraError::InvalidKey
    pub fn with_initial_doors<I, S>(mut self, doors: I) -> Result<Self, RuntimeError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut validated = Vec::new();
        for door in doors {
            let id = door.into();
            validate_door_id(&id).map_err(RuntimeError::Algebra)?;
            validated.push(id);
        }
        self.initial_doors = validated;
        Ok(self)
    }

    /// Sets the glob clock ticks are matched against.
    #[must_use]
    pub fn with_clock_glob(mut self, glob: impl Into<String>) -> Self {
        self.clock_glob = glob.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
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
    /// The result advertises the critical cover schema, accepts `cover@1` commands, mounts
    /// every declared door, authenticates through the named vault handle, and polls on clock
    /// ticks.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or the base URL is rejected by the
    /// host, or when a door key cannot be built.
    pub fn into_host_bindings(self) -> Result<HostBindings, RuntimeError> {
        let mut bindings = HostBindings::new(
            self.name,
            self.owned_prefix,
            self.api_base_url,
            self.egress_rule,
        )?
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_auth(AuthInjection::BearerSecret {
            secret_handle: self.secret_handle,
        })
        .with_schedule(PollSchedule::ClockBus {
            clock_glob: self.clock_glob,
        })
        .with_request_timeout(self.request_timeout)
        .with_schema(schemas::cover_schema())
        .with_command_schema(schemas::cover());

        for door_id in &self.initial_doors {
            bindings = bindings.with_initial_thing(
                ThingKey::new(format!("doors/{door_id}")).map_err(RuntimeError::Algebra)?,
                vec![SchemaTag::new(COVER_SCHEMA_TAG)?],
            );
        }

        Ok(bindings)
    }
}

/// Mounts the codec against a broker the caller owns.
///
/// # Errors
///
/// [`RuntimeError`] from binding validation or interpreter construction.
pub fn build_aladdin_adapter_with_broker(
    config: AladdinConfig,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<AladdinCodec>, RuntimeError> {
    build_aladdin_interpreter(config.into_host_bindings()?, broker)
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a compatibility entrypoint for hosts that have not yet wired their shared
/// [`EgressBroker`]; because its vault holds no sealed secrets, outbound polls and commands
/// fail closed with `auth_unavailable` rather than leaking credentials. Real deployments must
/// pass their host-owned broker via [`build_aladdin_interpreter`] or
/// [`build_aladdin_adapter_with_broker`].
///
/// # Errors
///
/// [`RuntimeError`] from binding validation or interpreter construction.
pub fn build_aladdin_adapter(
    config: AladdinConfig,
) -> Result<PollInterpreter<AladdinCodec>, RuntimeError> {
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    build_aladdin_adapter_with_broker(config, broker)
}

const DEFAULT_NAME: &str = "aladdin";
const DEFAULT_OWNED_PREFIX: &str = "/aladdin";
const DEFAULT_CLOCK_GLOB: &str = "/adapters/clock/**";

/// Requires an opaque, well-formed vault handle rather than raw credential material.
fn validate_secret_handle(handle: &str) -> Result<(), RuntimeError> {
    let Some(rest) = handle.strip_prefix("secret://") else {
        return Err(RuntimeError::InvalidBinding {
            message: "secret_handle must be an opaque secret:// vault reference; raw tokens are forbidden"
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
