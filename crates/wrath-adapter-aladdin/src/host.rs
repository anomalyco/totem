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
//! - [`AladdinApiMode::GenieOAuth2`] is the Genie Partner API: an OAuth2 bearer token plus the
//!   partner `x-api-key`, polling the device-oriented `GET /devices` and commanding
//!   `POST /devices/<device>/doors/<n>/command`. The host's base URL may already carry the
//!   version prefix; the codec's relative paths are appended to it.
//!
//! In `GenieOAuth2` mode the handle in [`AladdinConfig::secret_handle`] names an OAuth2
//! credential brokered by `wrath-adapter-vault`. The host's vault broker refreshes that
//! credential's access token and injects the result as `Authorization: Bearer <token>` on the
//! adapter's behalf. The refresh token never leaves the vault and the access token never enters
//! the adapter: the codec only ever sees the opaque `secret://` handle. The wire shape of this
//! mode — paths, request body field and status words — follows the vendor's published partner
//! documentation.
//!
//! A repeated command can return HTTP 400 on the Partner API. The interpreter checks the
//! requested door immediately in either Genie mode and never resends the command.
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

use wrath_adapter_sdk::interpreter::poll::PollObservation;
use wrath_adapter_sdk::interpreter::{info, warn};
use wrath_adapter_sdk::wrath_core::{EgressRule, Path, SafetyClass};
use wrath_adapter_sdk::{
    schemas, AuthInjection, HostBindings, PollInterpreter, PollSchedule, RuntimeError, SchemaTag,
    ThingKey,
};
use wrath_adapter_vault::{is_valid_secret_name, EgressBroker, VaultStore};

use crate::codec::{
    validate_door_id, AladdinApiMode, AladdinCodec, COVER_SCHEMA_TAG,
    DEFAULT_CONFIRM_POLL_INTERVAL_MS, DEFAULT_CONFIRM_TIMEOUT_MS, DEFAULT_STARTUP_GRACE_MS,
};

/// Default cloud API host pattern, used by host configuration for an allowlist entry.
///
/// NON-MATCHING PLACEHOLDER: `example.com` is a reserved documentation domain, so this pattern
/// matches no real host. A deployment must replace it with the origin it actually talks to.
pub const DEFAULT_CLOUD_HOST_PATTERN: &str = "*.aladdinconnect.example.com";

/// NON-MATCHING PLACEHOLDER host pattern for the Genie API origin.
///
/// `*.aladdinconnect.example.com` matches nothing, because `example.com` is reserved for
/// documentation; no deployment can reach a real origin through it. A deployment must replace
/// this value with the real API origin. The real Genie base URL is documented by the vendor.
pub const GENIE_API_HOST_PATTERN: &str = "*.aladdinconnect.example.com";

/// NON-MATCHING PLACEHOLDER host pattern for the OAuth2 token endpoint (the vault broker refreshes
/// against it).
///
/// `*.auth.example.com` matches nothing, because `example.com` is reserved for documentation; no
/// deployment can reach a real token endpoint through it. A deployment must replace this value
/// with the real token origin. The real Genie base URL, and the token endpoint it implies, are
/// documented by the vendor.
pub const GENIE_TOKEN_HOST_PATTERN: &str = "*.auth.example.com";

/// The adapter's name. Its vault owner is `/adapters/aladdin`.
pub const ADAPTER_NAME: &str = "aladdin";

/// The vault handle a configuration uses when it names none.
///
/// It is the Genie sign-in saved with
/// `wrathd vault seal-oauth --adapter /adapters/aladdin --name aladdin_oauth`: a bare name the
/// vault can hold, so the shipped default is one the mount accepts.
pub const DEFAULT_SECRET_HANDLE: &str = "secret://aladdin_oauth";

/// The longest confirmation a configuration may ask for, in seconds.
///
/// The app, the `wrath` command and the assistant wait about a minute for a door's answer, so a
/// longer confirmation would be cut off by the client and reported as a failure while the door
/// is still moving.
pub use crate::codec::MAX_CONFIRM_TIMEOUT_SECS;

/// The words a configuration's `api_mode` may use, with the mode each selects.
pub const API_MODE_NAMES: [(&str, AladdinApiMode); 3] = [
    ("legacy_rest", AladdinApiMode::LegacyRest),
    ("genie_oauth2", AladdinApiMode::GenieOAuth2),
    ("genie_mobile", AladdinApiMode::GenieMobile),
];

/// The mode a configuration's `api_mode` word selects, ignoring case and surrounding space.
///
/// An empty word is the default, [`AladdinApiMode::LegacyRest`]; an unknown word is `None`.
#[must_use]
pub fn api_mode_from_config(value: &str) -> Option<AladdinApiMode> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Some(AladdinApiMode::LegacyRest);
    }
    API_MODE_NAMES
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, mode)| *mode)
}

/// Whether `handle` is a `secret://` reference whose bare name the vault can hold.
///
/// This is the rule the mount applies, so a configuration check can apply it first.
#[must_use]
pub fn is_valid_secret_handle(handle: &str) -> bool {
    handle
        .strip_prefix("secret://")
        .is_some_and(is_valid_secret_name)
}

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
/// `mode` selects which cloud surface the codec speaks; nothing else about the mount changes.
/// Because [`HostBindings`] cannot carry the mode, this is the mount a caller must use when the
/// bindings came from [`AladdinConfig::into_host_bindings`] or [`AladdinConfig::into_parts`].
///
/// The codec is mounted with the default confirmation timing; a caller that configured
/// [`AladdinConfig::with_confirm_timeout`] or [`AladdinConfig::with_friendly_paths`] must use
/// [`build_aladdin_interpreter_with_codec`] (or [`build_aladdin_adapter_with_broker`], which
/// reads everything from the configuration).
///
/// In [`AladdinApiMode::GenieOAuth2`] and [`AladdinApiMode::GenieMobile`] the credential named by
/// the bindings' auth injection is brokered by `wrath-adapter-vault`: the host refreshes an
/// OAuth2 access token and injects it, so no token is ever handed to the adapter. The outbound
/// request still has to pass the manifest's egress rule, and the broker still refuses a host the
/// credential is not bound to.
///
/// # Errors
///
/// [`RuntimeError`] when the bindings downgrade `cover@1` safety, declare an incompatible
/// command schema, or fail manifest validation.
pub fn build_aladdin_interpreter_with_mode(
    mode: AladdinApiMode,
    bindings: HostBindings,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<AladdinCodec>, RuntimeError> {
    build_aladdin_interpreter_with_codec(AladdinCodec::with_mode(mode), bindings, broker)
}

/// Runs a fully configured codec with host-owned bindings and egress.
///
/// This is the mount that carries everything a configuration can express: the API mode, the
/// confirmation timing and any friendly path mapping. The bindings are completed exactly as in
/// [`build_aladdin_interpreter_with_mode`].
///
/// # Errors
///
/// [`RuntimeError`] when the bindings downgrade `cover@1` safety, declare an incompatible
/// command schema, or fail manifest validation.
pub fn build_aladdin_interpreter_with_codec(
    codec: AladdinCodec,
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

    Ok(PollInterpreter::new(codec, bindings, broker)?.with_observer(observe_door))
}

// The cloud may return arbitrary text for a state. Only known words belong in logs.
fn logged_state(cover: &serde_json::Value) -> &str {
    match cover.get("state").and_then(serde_json::Value::as_str) {
        Some(word @ ("open" | "opening" | "closed" | "closing" | "stopped"
            | crate::codec::OPEN_TIMEOUT | crate::codec::CLOSED_TIMEOUT)) => word,
        _ => "unknown",
    }
}

fn observe_door(path: &Path, observation: PollObservation<'_>) {
    match observation {
        PollObservation::StateChanged { previous, current } => {
            let previous = logged_state(previous);
            let current = logged_state(current);
            if previous != current {
                info!(%path, previous, current, "Aladdin door {path}: {previous} -> {current}");
            }
        }
        PollObservation::Confirmation(Ok(())) => {
            info!(%path, "Aladdin door {path} confirmed the command");
        }
        PollObservation::Confirmation(Err(code)) => {
            warn!(%path, code, "Aladdin door {path} did not confirm the command: {code}");
        }
    }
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
    /// `wrath-adapter-vault` rather than a static token: the host refreshes the access token and
    /// injects it, and the adapter only ever names the handle.
    pub secret_handle: String,
    /// Optional second opaque vault handle the host expands into the vendor's API-key header.
    ///
    /// Both Genie surfaces authenticate a request twice: a static partner key in `x-api-key` and
    /// a bearer token in `Authorization`. The key is a separate sealed secret, so it is a separate
    /// handle here; when it is absent only the bearer credential is injected.
    pub api_key_secret_handle: Option<String>,
    /// Network egress the adapter is allowed to use.
    pub egress_rule: EgressRule,
    /// Glob the host's clock publishes ticks on.
    pub clock_glob: String,
    /// Doors mounted before the interpreter signals readiness.
    pub initial_doors: Vec<String>,
    /// Per-request timeout handed to the egress broker.
    pub request_timeout: Duration,
    /// Which cloud surface the codec speaks. Defaults to [`AladdinApiMode::LegacyRest`].
    pub api_mode: AladdinApiMode,
    /// How long a command may wait for its end state to be observed.
    ///
    /// Only the Genie modes confirm commands; see [`AladdinApiMode::verifies_commands`]. When the
    /// wait expires the command is answered with an explicit `confirmation_timeout` error and
    /// never with a success.
    pub confirm_timeout: Duration,
    /// How long the host waits between two status reads while confirming a command.
    pub confirm_poll_interval: Duration,
    /// How long a door may keep reporting its starting position before the command is treated
    /// as reversed.
    ///
    /// Real Genie openers sound a UL-325 five second warning beep before moving and the cloud
    /// reports a new state only after its next poll, so the historical three poll intervals are
    /// too short. Defaults to 25 seconds.
    pub startup_grace: Duration,
    /// Door id to relative thing key, for deployments that want human-readable paths.
    pub friendly_paths: Vec<(String, String)>,
}

impl AladdinConfig {
    /// Creates a configuration with Aladdin's defaults.
    ///
    /// Defaults: name `aladdin`, owned prefix `/aladdin`, clock glob `/adapters/clock/**`, no
    /// initial doors, a ten second request timeout, and [`AladdinApiMode::LegacyRest`].
    ///
    /// `secret_handle` names the credential the vault seals for this adapter's principal under
    /// the handle's bare name: `secret://aladdin_oauth` is the secret `aladdin_oauth`. A `/` is
    /// not a legal secret-name byte, so a path-shaped name such as `adapters/aladdin/oauth` is
    /// refused by the egress broker. In [`AladdinApiMode::GenieOAuth2`] the handle names a
    /// vault-brokered OAuth2 credential, which the host refreshes and injects as
    /// `Authorization: Bearer`; with no credential registered for it a poll fails closed with
    /// `auth_unavailable` and no request is made.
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
            api_key_secret_handle: None,
            egress_rule,
            clock_glob: DEFAULT_CLOCK_GLOB.to_string(),
            initial_doors: Vec::new(),
            request_timeout: Duration::from_secs(10),
            api_mode: AladdinApiMode::LegacyRest,
            confirm_timeout: Duration::from_millis(DEFAULT_CONFIRM_TIMEOUT_MS),
            confirm_poll_interval: Duration::from_millis(DEFAULT_CONFIRM_POLL_INTERVAL_MS),
            startup_grace: Duration::from_millis(DEFAULT_STARTUP_GRACE_MS),
            friendly_paths: Vec::new(),
        })
    }

    /// Declares doors to mount before readiness, validating every identifier.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] wrapping [`AlgebraError::InvalidKey`] for a door id that is
    /// not one safe path segment.
    ///
    /// [`AlgebraError::InvalidKey`]: wrath_adapter_sdk::pure::AlgebraError::InvalidKey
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

    /// Selects which cloud surface the codec speaks.
    ///
    /// [`AladdinApiMode::LegacyRest`] is the default and keeps this crate's placeholder `/v1`
    /// surface with no command confirmation. [`AladdinApiMode::GenieOAuth2`] speaks the Genie
    /// Partner API and [`AladdinApiMode::GenieMobile`] the Aladdin Connect mobile API Gateway;
    /// both confirm a command's end state before answering it and expect
    /// [`secret_handle`](Self::secret_handle) to name a credential brokered by
    /// `wrath-adapter-vault`.
    #[must_use]
    pub fn with_api_mode(mut self, mode: AladdinApiMode) -> Self {
        self.api_mode = mode;
        self
    }

    /// Names the vault handle the host expands into the vendor's API-key header.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::InvalidBinding`] when the handle is not a well-formed opaque vault
    /// reference. Raw credentials are rejected here, before anything is mounted.
    pub fn with_api_key_secret_handle(
        mut self,
        handle: impl Into<String>,
    ) -> Result<Self, RuntimeError> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.api_key_secret_handle = Some(handle);
        Ok(self)
    }

    /// Sets the confirmation wait, capped at [`MAX_CONFIRM_TIMEOUT_SECS`].
    ///
    /// A wait that expires is answered with an explicit `confirmation_timeout` error; it is never
    /// reported as a success.
    #[must_use]
    pub fn with_confirm_timeout(mut self, timeout: Duration) -> Self {
        self.confirm_timeout = timeout.min(Duration::from_secs(MAX_CONFIRM_TIMEOUT_SECS));
        self
    }

    /// Sets how long the host waits between two status reads while confirming a command.
    ///
    /// The startup grace period a door gets to begin moving is independent of this; set it with
    /// [`with_startup_grace`](Self::with_startup_grace), which defaults to 25 seconds.
    #[must_use]
    pub fn with_confirm_poll_interval(mut self, interval: Duration) -> Self {
        self.confirm_poll_interval = interval;
        self
    }

    /// Sets how long a door may keep reporting its starting position after a command.
    ///
    /// Real Genie openers sound a UL-325 warning beep before they move and the cloud reports a
    /// new state only after its next poll, so a grace shorter than that falsely reports
    /// `door_reversed`. Defaults to 25 seconds.
    #[must_use]
    pub fn with_startup_grace(mut self, grace: Duration) -> Self {
        self.startup_grace = grace;
        self
    }

    /// Mounts doors under human-readable relative keys instead of `doors/<door id>`.
    ///
    /// Each pair is `(door id, relative thing key)`; a key may also be written as an absolute
    /// path under this adapter's owned prefix, which is stripped. Every door that is not listed
    /// keeps the default key.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Algebra`] wrapping [`AlgebraError::InvalidKey`] for a door id that is not
    /// one safe path segment or a key that is not a valid thing key, and
    /// [`RuntimeError::InvalidBinding`] when a key falls outside the owned prefix or is claimed
    /// twice.
    pub fn with_friendly_paths<I, S, T>(mut self, paths: I) -> Result<Self, RuntimeError>
    where
        I: IntoIterator<Item = (S, T)>,
        S: Into<String>,
        T: Into<String>,
    {
        let prefix = self.owned_prefix.trim_end_matches('/').to_string();
        let mut validated: Vec<(String, String)> = Vec::new();
        for (door_id, raw_key) in paths {
            let door_id = door_id.into();
            let raw_key = raw_key.into();
            validate_door_id(&door_id).map_err(RuntimeError::Algebra)?;

            let relative = raw_key
                .strip_prefix(&prefix)
                .map(|rest| rest.trim_start_matches('/').to_string());
            let key = match relative {
                Some(rest) if !rest.is_empty() => rest,
                Some(_) => {
                    return Err(RuntimeError::InvalidBinding {
                        message: format!(
                            "friendly path '{raw_key}' names the owned prefix itself, not a thing below it"
                        ),
                    })
                }
                None if raw_key.starts_with('/') => {
                    return Err(RuntimeError::InvalidBinding {
                        message: format!(
                            "friendly path '{raw_key}' is outside the owned prefix '{prefix}'"
                        ),
                    })
                }
                None => raw_key,
            };

            let validated_key = ThingKey::new(key.as_str()).map_err(RuntimeError::Algebra)?;
            if validated
                .iter()
                .any(|(seen_door, seen_key)| seen_key == &key || seen_door == &door_id)
            {
                return Err(RuntimeError::InvalidBinding {
                    message: format!("friendly path '{key}' or door '{door_id}' is claimed twice"),
                });
            }
            validated.push((door_id, validated_key.as_str().to_string()));
        }
        self.friendly_paths = validated;
        Ok(self)
    }

    /// Turns the configuration into validated host bindings.
    ///
    /// The result advertises the critical cover schema, accepts `cover@1` commands, mounts
    /// every declared door, authenticates through the named vault handle, and polls on clock
    /// ticks.
    ///
    /// **The returned bindings do NOT carry the API mode, the confirmation timing or the
    /// friendly path mapping.** [`HostBindings`] has nowhere to keep them, so they are dropped
    /// here. A caller using this method must pass the mode explicitly to
    /// [`build_aladdin_interpreter_with_mode`]; [`build_aladdin_interpreter`] would otherwise mount
    /// [`AladdinApiMode::LegacyRest`] and silently run the `/v1` placeholder surface with an
    /// OAuth2 credential. Use [`into_codec_parts`](Self::into_codec_parts) for the lossless
    /// split, or [`build_aladdin_adapter_with_broker`] / [`build_aladdin_adapter`], which read
    /// everything from the configuration.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or the base URL is rejected by the
    /// host, or when a door key cannot be built.
    pub fn into_host_bindings(self) -> Result<HostBindings, RuntimeError> {
        let (bindings, _codec) = self.into_codec_parts()?;
        Ok(bindings)
    }

    /// Builds the bindings and hands back the API mode the caller selected.
    ///
    /// This is the mode-aware way to split a configuration: unlike
    /// [`into_host_bindings`](Self::into_host_bindings), which drops the mode, it returns both
    /// halves so the caller can pass the mode straight to
    /// [`build_aladdin_interpreter_with_mode`]. The confirmation timing and the friendly path
    /// mapping are still dropped, because a bare mode cannot carry them; use
    /// [`into_codec_parts`](Self::into_codec_parts) to keep them.
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or the base URL is rejected by the
    /// host, or when a door key cannot be built.
    pub fn into_parts(self) -> Result<(HostBindings, AladdinApiMode), RuntimeError> {
        let mode = self.api_mode;
        let (bindings, _codec) = self.into_codec_parts()?;
        Ok((bindings, mode))
    }

    /// Builds the bindings and the fully configured codec.
    ///
    /// This is the lossless split: the returned codec carries the API mode, the confirmation
    /// timing and the friendly path mapping, and the returned bindings mount every declared door
    /// at the key that codec will emit. Pass both to
    /// [`build_aladdin_interpreter_with_codec`].
    ///
    /// # Errors
    ///
    /// [`RuntimeError`] when the name, the owned prefix or the base URL is rejected by the
    /// host, when a credential handle is malformed, or when a door key cannot be built.
    pub fn into_codec_parts(self) -> Result<(HostBindings, AladdinCodec), RuntimeError> {
        let codec = AladdinCodec::with_mode(self.api_mode)
            .with_confirm_timeout_ms(duration_to_ms(self.confirm_timeout))
            .with_confirm_poll_interval_ms(duration_to_ms(self.confirm_poll_interval))
            .with_startup_grace_ms(duration_to_ms(self.startup_grace))
            .with_friendly_paths(self.friendly_paths.iter().cloned())
            .map_err(RuntimeError::Algebra)?;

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

        if let Some(api_key_handle) = self.api_key_secret_handle {
            bindings = bindings.with_additional_auth(AuthInjection::HeaderSecret {
                header_name: API_KEY_HEADER.to_string(),
                secret_handle: api_key_handle,
                prefix: None,
            });
        }

        for door_id in &self.initial_doors {
            bindings = bindings.with_initial_thing(
                codec.thing_key_for_door(door_id).map_err(RuntimeError::Algebra)?,
                vec![SchemaTag::new(COVER_SCHEMA_TAG)?],
            );
        }

        Ok((bindings, codec))
    }
}

/// The vendor header the host writes the API-key credential into.
pub const API_KEY_HEADER: &str = "x-api-key";

/// Milliseconds for a duration, saturating rather than overflowing.
fn duration_to_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Mounts the codec against a broker the caller owns, in the configuration's API mode.
///
/// Everything the configuration expresses is honoured: the mode, the confirmation timing, the
/// friendly path mapping and both credential handles.
///
/// # Errors
///
/// [`RuntimeError`] from binding validation or interpreter construction.
pub fn build_aladdin_adapter_with_broker(
    config: AladdinConfig,
    broker: Arc<EgressBroker>,
) -> Result<PollInterpreter<AladdinCodec>, RuntimeError> {
    let (bindings, codec) = config.into_codec_parts()?;
    build_aladdin_interpreter_with_codec(codec, bindings, broker)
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

const DEFAULT_NAME: &str = ADAPTER_NAME;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_timeout_is_bounded_even_for_direct_config_edits() {
        let limit = Duration::from_secs(MAX_CONFIRM_TIMEOUT_SECS);
        let mut config = AladdinConfig::new(
            "https://127.0.0.1:8443",
            DEFAULT_SECRET_HANDLE,
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
        )
        .unwrap()
        .with_confirm_timeout(limit + Duration::from_millis(1));
        assert_eq!(config.confirm_timeout, limit);
        config.confirm_timeout = Duration::MAX;
        let (_, codec) = config.into_codec_parts().unwrap();
        assert_eq!(codec.confirm_timeout_ms(), MAX_CONFIRM_TIMEOUT_SECS * 1_000);
    }

    #[test]
    fn door_logs_only_include_known_states() {
        for word in ["open", "closing", "closed", "open_timeout", "closed_timeout"] {
            assert_eq!(logged_state(&serde_json::json!({"state": word})), word);
        }
        assert_eq!(logged_state(&serde_json::json!({"state": "unexpected cloud text"})), "unknown");
    }

    #[test]
    fn the_default_secret_handle_is_one_the_mount_accepts() {
        assert!(is_valid_secret_handle(DEFAULT_SECRET_HANDLE));
        assert!(validate_secret_handle(DEFAULT_SECRET_HANDLE).is_ok());
        let config = AladdinConfig::new(
            "https://127.0.0.1:8443",
            DEFAULT_SECRET_HANDLE,
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
        );
        assert!(config.is_ok(), "{config:?}");
    }

    #[test]
    fn a_path_shaped_or_raw_handle_is_not_valid() {
        for handle in [
            "secret://vault/aladdin",
            "secret://adapters/aladdin/oauth",
            "secret://",
            "raw-token",
        ] {
            assert!(!is_valid_secret_handle(handle), "{handle}");
            assert!(validate_secret_handle(handle).is_err(), "{handle}");
        }
    }

    #[test]
    fn api_mode_words_select_the_three_modes() {
        assert_eq!(api_mode_from_config(""), Some(AladdinApiMode::LegacyRest));
        assert_eq!(api_mode_from_config("legacy_rest"), Some(AladdinApiMode::LegacyRest));
        assert_eq!(api_mode_from_config(" Genie_OAuth2 "), Some(AladdinApiMode::GenieOAuth2));
        assert_eq!(api_mode_from_config("genie_mobile"), Some(AladdinApiMode::GenieMobile));
        assert_eq!(api_mode_from_config("genie"), None);
    }
}
