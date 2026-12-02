//! Host-side mounting for the pure Aladdin codec.
//!
//! Two things live here, and both belong to the host rather than to the codec:
//!
//! - [`build_aladdin_interpreter`] and [`build_aladdin_interpreter_with_mode`], the canonical
//!   way to run [`AladdinCodec`] as a standard adapter: they complete the bindings the host
//!   supplied and hand them, together with the credential broker the host owns, to
//!   [`PollInterpreter`].
//! - [`AladdinConfig`], a convenience configuration for a daemon that wants the usual Aladdin
//!   defaults (a `secret://` handle, a clock-driven poll, the critical cover schema) without
//!   assembling [`HostBindings`] by hand.
//!
//! The credential is named, never held. A configuration accepts an opaque vault handle and
//! rejects anything that looks like a raw token, so a token pasted into a config file fails
//! immediately instead of being shipped to the cloud.
//!
//! # The two API modes
//!
//! The codec can speak either of this crate's two placeholder cloud surfaces, and the host
//! chooses which:
//!
//! - [`AladdinApiMode::LegacyRest`] polls `/v1/doors`, this crate's own placeholder REST surface.
//!   It is the default, so every existing deployment keeps its behaviour.
//! - [`AladdinApiMode::GenieOAuth2`] is an OAuth2-bearer-token mode that polls `/v2/doors`, again
//!   this crate's own placeholder surface. Neither path is a verified vendor path.
//!
//! In `GenieOAuth2` mode the handle in [`AladdinConfig::secret_handle`] names an OAuth2
//! credential brokered by `totem-adapter-vault`. The host's vault broker refreshes that
//! credential's access token and injects the result as `Authorization: Bearer <token>` on the
//! adapter's behalf. The refresh token never leaves the vault and the access token never enters
//! the adapter: the codec only ever sees the opaque `secret://` handle. The wire shape of this
//! mode — paths, request body field and status words — is still to be confirmed against the
//! vendor documentation; see the crate README's "Sources" and "Inferred" sections.
//!
//! # The API mode is not carried by the bindings
//!
//! [`AladdinConfig::into_host_bindings`] returns [`HostBindings`] alone, and [`HostBindings`] has
//! nowhere to keep the mode, so the mode selected with [`AladdinConfig::with_api_mode`] is
//! dropped. A caller that uses `into_host_bindings` must pass the mode explicitly to
//! [`build_aladdin_interpreter_with_mode`]; [`build_aladdin_interpreter`] always mounts
//! [`AladdinApiMode::LegacyRest`] and would otherwise silently run the `/v1` placeholder surface
//! with an OAuth2 credential. [`AladdinConfig::into_parts`] is the mode-aware way to split a
//! configuration, and [`build_aladdin_adapter_with_broker`] and [`build_aladdin_adapter`] read the
//! mode from the configuration themselves.

use std::sync::Arc;
use std::time::Duration;

use totem_adapter_sdk::totem_core::{EgressRule, SafetyClass};
use totem_adapter_sdk::{
    schemas, AuthInjection, HostBindings, PollInterpreter, PollSchedule, RuntimeError, SchemaTag,
    ThingKey,
};
use totem_adapter_vault::{is_valid_secret_name, EgressBroker, VaultStore};

use crate::codec::{validate_door_id, AladdinApiMode, AladdinCodec, COVER_SCHEMA_TAG};

/// Default cloud API host pattern, used by host configuration for an allowlist entry.
///
/// NON-MATCHING PLACEHOLDER: `example.com` is a reserved documentation domain, so this pattern
/// matches no real host. A deployment must replace it with the origin it actually talks to.
pub const DEFAULT_CLOUD_HOST_PATTERN: &str = "*.aladdinconnect.example.com";

/// NON-MATCHING PLACEHOLDER host pattern for the Genie API origin.
///
/// `*.aladdinconnect.example.com` matches nothing, because `example.com` is reserved for
/// documentation; no deployment can reach a real origin through it. A deployment must replace
/// this value with the real API origin. The real Genie base URL is documented by the vendor —
/// see the crate README's "Sources" section.
pub const GENIE_API_HOST_PATTERN: &str = "*.aladdinconnect.example.com";

/// NON-MATCHING PLACEHOLDER host pattern for the OAuth2 token endpoint (the vault broker refreshes
/// against it).
///
/// `*.auth.example.com` matches nothing, because `example.com` is reserved for documentation; no
/// deployment can reach a real token endpoint through it. A deployment must replace this value
/// with the real token origin. The real Genie base URL, and the token endpoint it implies, are
/// documented by the vendor — see the crate README's "Sources" section.
pub const GENIE_TOKEN_HOST_PATTERN: &str = "*.auth.example.com";

/// Runs the pure codec with host-owned bindings and egress, in the legacy REST mode.
///
/// This is [`build_aladdin_interpreter_with_mode`] with [`AladdinApiMode::LegacyRest`], so the
/// historical door-list surface keeps working unchanged. Note that the mode is a parameter of
/// the mount, not of the bindings: bindings produced by [`AladdinConfig::into_host_bindings`] do
/// not carry the mode, so a caller that configured [`AladdinApiMode::GenieOAuth2`] must use
/// [`build_aladdin_interpreter_with_mode`] (or [`AladdinConfig::into_parts`]) instead of this
/// function, which would mount the `/v1` placeholder surface with an OAuth2 credential.
///
/// # Errors
///
/// [`RuntimeError`] when the bindings downgrade `cover@1` safety, declare an incompatible
/// command schema, or fail manifest validation.
pub fn build_aladdin_interpreter(
    bindings: HostBindings,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<AladdinCodec>, RuntimeError> {
    build_aladdin_interpreter_with_mode(AladdinApiMode::LegacyRest, bindings, broker)
}

/// Runs the pure codec with host-owned bindings and egress, in the given API mode.
///
/// The `cover@1` (`SafetyClass::Critical`) schema is always advertised and `cover@1` is always
/// the accepted command shape. Pre-supplied bindings that downgrade `cover@1` below
/// `SafetyClass::Critical` or override `command_schema` to a non-cover schema are rejected.
/// `mode` selects which of this crate's two placeholder surfaces the codec speaks; nothing else
/// about the mount changes. Because [`HostBindings`] cannot carry the mode, this is the mount a
/// caller must use when the bindings came from [`AladdinConfig::into_host_bindings`] or
/// [`AladdinConfig::into_parts`].
///
/// In [`AladdinApiMode::GenieOAuth2`] the credential named by the bindings' auth injection is an
/// OAuth2 credential brokered by `totem-adapter-vault`: the host refreshes its access token and
/// injects `Authorization: Bearer <token>` itself, so no token is ever handed to the adapter. The
/// outbound request still has to pass the manifest's egress rule, and the broker still refuses a
/// host the credential is not bound to. The wire shape of this mode is still to be confirmed
/// against the vendor documentation; see the crate README's "Sources" and "Inferred" sections.
///
/// # Errors
///
/// [`RuntimeError`] when the bindings downgrade `cover@1` safety, declare an incompatible
/// command schema, or fail manifest validation.
pub fn build_aladdin_interpreter_with_mode(
    mode: AladdinApiMode,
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

    PollInterpreter::new(AladdinCodec::with_mode(mode), bindings, broker)
}

/// The usual Aladdin deployment, expressed as host bindings.
///
/// Everything here is host policy: the name, the prefix the adapter owns, the origin it may
/// reach, the vault handle it is authenticated with, which of this crate's two placeholder
/// surfaces it speaks, and when it is polled. The codec sees none of it.
#[derive(Debug, Clone)]
pub struct AladdinConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Origin every relative request is resolved against.
    pub api_base_url: String,
    /// Opaque vault handle the host expands into a bearer token.
    ///
    /// In [`AladdinApiMode::GenieOAuth2`] this handle names an OAuth2 credential brokered by
    /// `totem-adapter-vault` rather than a static token: the host refreshes the access token and
    /// injects it, and the adapter only ever names the handle.
    pub secret_handle: String,
    /// Network egress the adapter is allowed to use.
    pub egress_rule: EgressRule,
    /// Glob the host's clock publishes ticks on.
    pub clock_glob: String,
    /// Doors mounted before the interpreter signals readiness.
    pub initial_doors: Vec<String>,
    /// Per-request timeout handed to the egress broker.
    pub request_timeout: Duration,
    /// Which of this crate's two placeholder cloud surfaces the codec speaks. Defaults to
    /// [`AladdinApiMode::LegacyRest`].
    pub api_mode: AladdinApiMode,
}

impl AladdinConfig {
    /// Creates a configuration with Aladdin's defaults.
    ///
    /// Defaults: name `aladdin`, owned prefix `/aladdin`, clock glob `/adapters/clock/**`, no
    /// initial doors, a ten second request timeout, and [`AladdinApiMode::LegacyRest`].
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
            api_mode: AladdinApiMode::LegacyRest,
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

    /// Selects which of this crate's two placeholder cloud surfaces the codec speaks.
    ///
    /// [`AladdinApiMode::LegacyRest`] is the default. [`AladdinApiMode::GenieOAuth2`] switches
    /// the codec to this crate's placeholder OAuth2-bearer-token surface (`/v2/doors`, not a
    /// verified vendor path) and expects [`secret_handle`](Self::secret_handle) to name an OAuth2
    /// credential brokered by `totem-adapter-vault`.
    #[must_use]
    pub fn with_api_mode(mut self, mode: AladdinApiMode) -> Self {
        self.api_mode = mode;
        self
    }

    /// Turns the configuration into validated host bindings.
    ///
    /// The result advertises the critical cover schema, accepts `cover@1` commands, mounts
    /// every declared door, authenticates through the named vault handle, and polls on clock
    /// ticks.
    ///
    /// **The returned bindings do NOT carry the API mode.** [`HostBindings`] has nowhere to keep
    /// it, so the mode selected with [`with_api_mode`](Self::with_api_mode) is dropped here. A
    /// caller using this method must pass the mode explicitly to
    /// [`build_aladdin_interpreter_with_mode`]; [`build_aladdin_interpreter`] would otherwise mount
    /// [`AladdinApiMode::LegacyRest`] and silently run the `/v1` placeholder surface with an
    /// OAuth2 credential. Use [`into_parts`](Self::into_parts) for the mode-aware split, or
    /// [`build_aladdin_adapter_with_broker`] / [`build_aladdin_adapter`], which read the mode from
    /// the configuration.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or the base URL is rejected by the
    /// host, or when a door key cannot be built.
    pub fn into_host_bindings(self) -> Result<HostBindings, RuntimeError> {
        let (bindings, _api_mode) = self.into_parts()?;
        Ok(bindings)
    }

    /// Builds the bindings and hands back the API mode the caller selected.
    ///
    /// This is the mode-aware way to split a configuration: unlike
    /// [`into_host_bindings`](Self::into_host_bindings), which drops the mode, it returns both
    /// halves so the caller can pass the mode straight to
    /// [`build_aladdin_interpreter_with_mode`].
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or the base URL is rejected by the
    /// host, or when a door key cannot be built.
    pub fn into_parts(self) -> Result<(HostBindings, AladdinApiMode), RuntimeError> {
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

        Ok((bindings, self.api_mode))
    }
}

/// Mounts the codec against a broker the caller owns, in the configuration's API mode.
///
/// The mode is read from the configuration through [`AladdinConfig::into_parts`], so the mount
/// always speaks the surface [`AladdinConfig::with_api_mode`] selected.
///
/// # Errors
///
/// [`RuntimeError`] from binding validation or interpreter construction.
pub fn build_aladdin_adapter_with_broker(
    config: AladdinConfig,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<AladdinCodec>, RuntimeError> {
    let (bindings, mode) = config.into_parts()?;
    build_aladdin_interpreter_with_mode(mode, bindings, broker)
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a compatibility entrypoint for hosts that have not yet wired their shared
/// [`EgressBroker`]; because its vault holds no sealed secrets, outbound polls and commands
/// fail closed with `auth_unavailable` rather than leaking credentials. Real deployments must
/// pass their host-owned broker via [`build_aladdin_interpreter`],
/// [`build_aladdin_interpreter_with_mode`] or [`build_aladdin_adapter_with_broker`].
///
/// Like [`build_aladdin_adapter_with_broker`], this reads the API mode from the configuration.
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
