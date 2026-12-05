//! The thin imperative shell around the pure codec.
//!
//! Everything here is host policy and I/O; none of it decides what a printer report means:
//!
//! - [`BambuConfig`] expresses a deployment as one value: the adapter's name, the prefix it
//!   owns, the printer serial, the vault handle for the LAN access code, the egress rule its
//!   transport may use, the bounds the codec enforces and the publish timeout.
//! - [`BambuShared`] owns the mutable state a run needs — the pure [`BambuState`] and the
//!   registry of mounted things — behind one lock.
//! - [`BambuAdapter`] is the [`totem_core::Adapter`] a host mounts. Its whole job is to move
//!   reports from a [`BambuTransport`] into [`BambuCodec::decode_frame`], apply the resulting
//!   deltas, and turn an inbound request into [`BambuCodec::encode_command`] plus a publish.
//!
//! # Credentials
//!
//! The printer's LAN access code is the only secret. Prefer
//! [`BambuConfig::with_access_code_handle`], which keeps the value in the host vault and passes
//! only an opaque `secret://` reference through configuration. [`BambuConfig::with_access_code`]
//! exists for tests and single-operator deployments; its `Debug` output is redacted.
//!
//! The adapter never puts the code in a bus payload, a log line or a topic: the host's
//! transport uses it to authenticate, and the codec has no notion of a credential.
//!
//! # Critical things must be pinned
//!
//! `printer3d@1` is `SafetyClass::Critical`, so the core downgrades an unpinned path-glob
//! `Allow` on the newly mounted printer thing to `Ask`. The thing is mounted before readiness,
//! so a host can pin it with its test or policy harness before the first report arrives.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::Mutex;

use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingDelta, ThingKey};
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Grant, GrantEffect, GrantTarget, Path, PrincipalId, SchemaName, SchemaPattern,
};
use totem_adapter_sdk::{
    adapter_ack_name, adapter_ack_schema, adapter_error_schema, AdapterApp, AdapterRuntime,
    HandlerResponse, RequestContext, SdkError, SdkResult,
};
use totem_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    is_safe_serial, thing_key, BambuCodec, BambuCommand, BambuFrame, BambuState, BambuThing,
    MAX_PAYLOAD_BYTES, MAX_SERIAL_BYTES,
};
use crate::schemas::{bambu_schemas, command_schema_names, emitted_schema_names, thing_schema};
use crate::transport::{BambuMessage, BambuTransport};

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_ADAPTER_NAME: &str = "bambu";

/// Default prefix this adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/bambu";

/// Default vault handle a deployment uses for the printer's LAN access code.
pub const DEFAULT_ACCESS_CODE_HANDLE: &str = "secret://bambu-access-code";

/// Default per-publish timeout.
pub const DEFAULT_PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);

/// Local-network CIDRs a printer and its broker live on.
///
/// `127.0.0.0/8` is loopback and `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` are the
/// three RFC 1918 private blocks. A deployment should narrow this to the subnet the printer
/// actually sits on.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Prefix roots an adapter must never claim as its owned subtree.
const RESERVED_PREFIXES: &[&str] = &["/system", "/adapters", "/principals", "/agents"];

/// The bus path a schema registration grant targets.
const BUS_PATH: &str = "/system/bus";

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// One printer's LAN access code.
///
/// The `Debug` output is always redacted, and the value is only exposed by [`Self::as_str`] for
/// the host that authenticates the MQTT connection.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessCode(String);

impl AccessCode {
    /// Validates and wraps a LAN access code.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the code is not exactly eight ASCII alphanumerics, which is
    /// the shape Bambu firmware issues.
    pub fn new(raw: impl Into<String>) -> SdkResult<Self> {
        let raw = raw.into();
        if raw.len() != 8 || !raw.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(SdkError::handler(
                "invalid_access_code",
                "a Bambu LAN access code is exactly eight ASCII alphanumerics",
            ));
        }
        Ok(Self(raw))
    }

    /// Exposes the code strictly for the host's MQTT authentication.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AccessCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessCode([REDACTED])")
    }
}

/// One thing a declared printer mounts: its path, the schemas it emits and the schemas it
/// accepts a command on.
pub type DeclaredThing = (String, Vec<SchemaName>, Vec<SchemaName>);

/// The usual Bambu LAN-mode deployment, expressed as host policy.
///
/// Every field is public because other host code reads it, and every field may therefore be
/// mutated after construction. [`BambuConfig::validate`] re-runs on [`BambuConfig::codec`],
/// [`BambuConfig::declared_things`] and inside every builder, so mutating a field cannot smuggle
/// a broken configuration past the reserved-prefix, serial or handle rules.
#[derive(Debug, Clone)]
pub struct BambuConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// The printer's serial, exactly as it appears in its MQTT topics.
    pub serial: String,
    /// Opaque vault handle holding the LAN access code, when one is used.
    pub access_code_handle: Option<String>,
    /// An explicit LAN access code, for tests and single-operator deployments.
    pub access_code: Option<AccessCode>,
    /// Network egress the host transport is allowed to use.
    pub egress_rule: EgressRule,
    /// Largest accepted report payload, in bytes.
    pub max_payload_bytes: usize,
    /// Per-publish timeout.
    pub publish_timeout: Duration,
}

impl BambuConfig {
    /// Creates a configuration for one printer serial with the defaults above.
    ///
    /// The serial is required because it forms both MQTT topics and every thing key. A
    /// deployment still has to supply an access code, by handle or explicitly, before an
    /// adapter will build.
    ///
    /// # Errors
    ///
    /// Whatever [`BambuConfig::validate`] reports.
    pub fn new(serial: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            serial: serial.into(),
            access_code_handle: None,
            access_code: None,
            egress_rule: EgressRule::LocalOnly {
                cidrs: DEFAULT_LOCAL_CIDRS
                    .iter()
                    .map(|cidr| (*cidr).to_string())
                    .collect(),
            },
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            publish_timeout: DEFAULT_PUBLISH_TIMEOUT,
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the egress rule the host transport may use.
    #[must_use]
    pub fn with_egress_rule(mut self, rule: EgressRule) -> Self {
        self.egress_rule = rule;
        self
    }

    /// Sets the largest accepted report payload.
    #[must_use]
    pub fn with_max_payload_bytes(mut self, bytes: usize) -> Self {
        self.max_payload_bytes = bytes;
        self
    }

    /// Sets the per-publish timeout.
    #[must_use]
    pub fn with_publish_timeout(mut self, timeout: Duration) -> Self {
        self.publish_timeout = timeout;
        self
    }

    /// Declares an opaque vault handle holding the LAN access code.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle is not a well-formed `secret://<name>` reference. A
    /// raw code pasted into configuration fails here, and the message never echoes it.
    pub fn with_access_code_handle(mut self, handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.access_code_handle = Some(handle);
        Ok(self)
    }

    /// Declares an explicit LAN access code.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the code is malformed.
    pub fn with_access_code(self, code: impl Into<String>) -> SdkResult<Self> {
        let code = AccessCode::new(code)?;
        Ok(Self {
            access_code: Some(code),
            ..self
        })
    }

    /// Re-checks every rule this configuration must satisfy.
    ///
    /// # Errors
    ///
    /// [`SdkError::Core`] when the owned prefix is not a valid path, is the root, or sits under
    /// a reserved root, and [`SdkError::Handler`] for an unusable adapter name, serial, bound or
    /// secret handle.
    pub fn validate(&self) -> SdkResult<()> {
        let name = self.name.trim();
        if name.is_empty()
            || name == "."
            || name == ".."
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        {
            return Err(SdkError::handler(
                "invalid_config",
                "adapter name must be a single path segment",
            ));
        }

        let prefix = Path::new(self.owned_prefix.as_str())?;
        if prefix.as_str() == "/" {
            return Err(SdkError::handler(
                "invalid_config",
                "owned_prefix must not be the root '/'",
            ));
        }
        for reserved in RESERVED_PREFIXES {
            let reserved_path = Path::new(reserved).expect("static reserved path is valid");
            if prefix.is_under(&reserved_path) {
                return Err(SdkError::handler(
                    "invalid_config",
                    format!(
                        "owned_prefix '{prefix}' must not be under reserved prefix '{reserved}'"
                    ),
                ));
            }
        }

        if !is_safe_serial(&self.serial) {
            return Err(SdkError::handler(
                "invalid_serial",
                format!("serial must be 1..={MAX_SERIAL_BYTES} ASCII alphanumerics, '-' or '_'"),
            ));
        }

        if self.max_payload_bytes == 0 {
            return Err(SdkError::handler(
                "invalid_config",
                "max_payload_bytes must be at least one",
            ));
        }
        if self.publish_timeout.is_zero() {
            return Err(SdkError::handler(
                "invalid_config",
                "publish_timeout must be greater than zero",
            ));
        }
        if let Some(handle) = self.access_code_handle.as_deref() {
            validate_secret_handle(handle)?;
        }

        Ok(())
    }

    /// The pure codec this configuration implies.
    ///
    /// # Errors
    ///
    /// Whatever [`BambuConfig::validate`] reports, plus [`SdkError::Protocol`] when the serial
    /// cannot form a topic.
    pub fn codec(&self) -> SdkResult<BambuCodec> {
        self.validate()?;
        BambuCodec::new(self.serial.clone())
            .map(|codec| codec.with_max_payload_bytes(self.max_payload_bytes))
            .map_err(|err| SdkError::Protocol(err.to_string()))
    }

    /// The `(path, emitted, accepted)` triples this printer mounts.
    ///
    /// # Errors
    ///
    /// Whatever [`BambuConfig::validate`] reports, plus [`SdkError::Core`] when a static schema
    /// name or a derived key cannot be built.
    pub fn declared_things(&self) -> SdkResult<Vec<DeclaredThing>> {
        self.validate()?;
        let prefix = self.owned_prefix.trim_end_matches('/').to_string();
        let mut out = Vec::with_capacity(BambuThing::ALL.len());
        for thing in BambuThing::ALL {
            let key = thing_key(&self.serial, thing)
                .map_err(|err| SdkError::Protocol(format!("declared key: {err}")))?;
            let schema = thing_schema(thing).name;
            let accepted = if thing.is_commandable() {
                vec![schema.clone()]
            } else {
                Vec::new()
            };
            out.push((format!("{prefix}/{key}"), vec![schema], accepted));
        }
        Ok(out)
    }

    /// The full bus path of one codec key.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the key cannot be built for this serial.
    pub fn bus_path(&self, thing: BambuThing) -> SdkResult<String> {
        let key =
            thing_key(&self.serial, thing).map_err(|err| SdkError::Protocol(err.to_string()))?;
        Ok(format!(
            "{}/{}",
            self.owned_prefix.trim_end_matches('/'),
            key.as_str()
        ))
    }

    /// Resolves the LAN access code from an explicit value or the declared vault handle.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when no code is configured, the handle cannot be resolved, or the
    /// sealed value is not a valid access code. The message never echoes the value.
    pub fn resolve_access_code(&self, vault: &VaultStore) -> SdkResult<AccessCode> {
        if let Some(code) = &self.access_code {
            return Ok(code.clone());
        }
        let Some(handle) = self.access_code_handle.as_deref() else {
            return Err(SdkError::handler(
                "credentials_unavailable",
                "LAN mode needs an access code; declare with_access_code_handle or with_access_code",
            ));
        };
        let name = normalize_secret_name(handle)
            .map_err(|err| SdkError::handler("invalid_access_code_handle", err.to_string()))?;
        let principal = PrincipalId::new(format!("/adapters/{}", self.name.trim()))
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        let entry = vault
            .get(&principal, name)
            .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?
            .ok_or_else(|| {
                SdkError::handler(
                    "credentials_unavailable",
                    "the declared secret handle holds no sealed access code",
                )
            })?;
        let raw = entry
            .value
            .as_str()
            .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?;
        AccessCode::new(raw)
    }
}

/// Requires an opaque, well-formed vault handle rather than raw credential material.
fn validate_secret_handle(handle: &str) -> SdkResult<()> {
    let Some(name) = handle.strip_prefix(SECRET_SCHEME) else {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "access_code_handle must be an opaque secret:// vault reference; raw codes are forbidden",
        ));
    };
    if !is_valid_secret_name(name) {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "access_code_handle is not a valid vault secret name",
        ));
    }
    Ok(())
}

/// One mounted thing the shell tracks.
struct MountedThing {
    handle: totem_adapter_sdk::ThingHandle,
    last: Option<serde_json::Value>,
}

/// The mutable state one run needs.
#[derive(Default)]
struct ShellState {
    pure: BambuState,
    mounted: BTreeMap<String, MountedThing>,
}

/// State shared by the run loop and every request handler.
pub struct BambuShared {
    codec: BambuCodec,
    transport: Arc<dyn BambuTransport>,
    publish_timeout: Duration,
    shell: Mutex<ShellState>,
    /// Whether the printer has answered since the connection last failed: a command sent while
    /// it has not would only wait in the connection's queue.
    answering: std::sync::atomic::AtomicBool,
}

impl BambuShared {
    /// The pure codec this adapter runs.
    #[must_use]
    pub fn codec(&self) -> &BambuCodec {
        &self.codec
    }

    /// The host transport this adapter reads and publishes through.
    #[must_use]
    pub fn transport(&self) -> &Arc<dyn BambuTransport> {
        &self.transport
    }

    /// A snapshot of the pure state, for tests and hosts that inspect it.
    pub async fn state(&self) -> BambuState {
        self.shell.lock().await.pure.clone()
    }

    /// The keys currently mounted, in sorted order.
    pub async fn mounted_keys(&self) -> Vec<String> {
        self.shell.lock().await.mounted.keys().cloned().collect()
    }
}

/// A mounted Bambu Lab adapter.
///
/// The wrapper exists so a host has one named type to mount; the work is done by the
/// [`AdapterApp`] it holds.
pub struct BambuAdapter {
    app: Arc<AdapterApp<BambuShared>>,
}

impl BambuAdapter {
    /// Builds an adapter over a host-owned transport using an empty in-memory vault.
    ///
    /// A configuration that declares only a `secret://` handle fails closed here; real
    /// deployments use [`BambuAdapter::with_vault`] or [`build_bambu_adapter_with_vault`].
    ///
    /// # Errors
    ///
    /// [`SdkError`] from configuration validation, from resolving the access code, from
    /// manifest assembly or from a thing that cannot be mounted.
    pub fn new(config: BambuConfig, transport: Arc<dyn BambuTransport>) -> SdkResult<Self> {
        Self::with_vault(config, transport, Arc::new(VaultStore::in_memory()))
    }

    /// Builds an adapter over a host-owned transport and a vault the caller owns.
    ///
    /// # Errors
    ///
    /// [`SdkError`] from configuration validation, from resolving the access code, from
    /// manifest assembly or from a thing that cannot be mounted.
    pub fn with_vault(
        config: BambuConfig,
        transport: Arc<dyn BambuTransport>,
        vault: Arc<VaultStore>,
    ) -> SdkResult<Self> {
        config.validate()?;
        // Fail before readiness rather than after connecting to the printer.
        let _access_code = config.resolve_access_code(&vault)?;

        let codec = config.codec()?;
        let shared = BambuShared {
            codec,
            transport,
            publish_timeout: config.publish_timeout,
            shell: Mutex::new(ShellState::default()),
            answering: std::sync::atomic::AtomicBool::new(false),
        };

        let principal = PrincipalId::new(format!("/adapters/{}", config.name.trim()))?;
        let bus_path = Path::new(BUS_PATH)?;

        let mut builder = AdapterApp::builder(config.name.trim(), config.owned_prefix.as_str())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress(config.egress_rule.clone())
            .emit_schemas(emitted_schema_names())
            .emit_schema(adapter_ack_name())
            .accept_schemas(command_schema_names())
            .request_delivery(DeliveryClass::Reliable { capacity: 64 })
            .with_state(shared);

        for schema in bambu_schemas() {
            builder = builder.grant(register_schema_grant(
                &principal,
                &bus_path,
                schema.name.clone(),
            ));
        }
        for schema in [adapter_ack_schema(), adapter_error_schema()] {
            builder = builder.grant(register_schema_grant(
                &principal,
                &bus_path,
                schema.name.clone(),
            ));
        }

        for (path, emitted, accepted) in config.declared_things()? {
            builder = builder.mount_thing(path, emitted, accepted)?;
        }

        let app = builder
            .on_init(|rt: AdapterRuntime<BambuShared>| async move {
                register_descriptors(&rt)?;
                Ok(())
            })
            .on_run(|rt: AdapterRuntime<BambuShared>| async move { pump(rt).await })
            .on_request_json(
                format!("{}/**", config.owned_prefix.trim_end_matches('/')),
                SchemaPattern::Any,
                |req: RequestContext<BambuShared>| async move { handle_command(req).await },
            )?
            .build()?;

        Ok(Self { app: Arc::new(app) })
    }

    /// The underlying [`AdapterApp`], for a host that wants its readiness helpers.
    #[must_use]
    pub fn app(&self) -> Arc<AdapterApp<BambuShared>> {
        Arc::clone(&self.app)
    }

    /// The shared state, for a host or test that inspects the pure state.
    #[must_use]
    pub fn shared(&self) -> Arc<BambuShared> {
        self.app.state_arc()
    }

    /// Waits until schemas are registered, things are mounted and routes are subscribed.
    ///
    /// # Errors
    ///
    /// [`SdkError`] when startup failed or the adapter stopped before becoming ready.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }

    /// The adapter as the trait object a supervisor mounts.
    #[must_use]
    pub fn into_shared_adapter(self) -> Arc<dyn Adapter> {
        Arc::new(self) as Arc<dyn Adapter>
    }
}

#[async_trait]
impl Adapter for BambuAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.app.run(ctx, shutdown).await
    }
}

/// Builds an adapter over a host-owned transport using an empty in-memory vault.
///
/// # Errors
///
/// Whatever [`BambuAdapter::new`] reports.
pub fn build_bambu_adapter(
    config: BambuConfig,
    transport: Arc<dyn BambuTransport>,
) -> SdkResult<BambuAdapter> {
    BambuAdapter::new(config, transport)
}

/// Builds an adapter over a host-owned transport and a vault the caller owns.
///
/// # Errors
///
/// Whatever [`BambuAdapter::with_vault`] reports.
pub fn build_bambu_adapter_with_vault(
    config: BambuConfig,
    transport: Arc<dyn BambuTransport>,
    vault: Arc<VaultStore>,
) -> SdkResult<BambuAdapter> {
    BambuAdapter::with_vault(config, transport, vault)
}

/// A `RegisterSchema` grant on the bus path for one descriptor.
fn register_schema_grant(principal: &PrincipalId, bus_path: &Path, schema: SchemaName) -> Grant {
    Grant::new(
        principal.clone(),
        BusAction::RegisterSchema,
        GrantTarget::ExactPath(bus_path.clone()),
        SchemaPattern::Exact(schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_follow_new(true)
}

/// Registers every definition this integration speaks. One that another part of the hub
/// defines differently, or that the hub refuses and does not hold yet, stops the integration
/// with a reason naming it, instead of leaving it running half working.
fn register_descriptors(rt: &AdapterRuntime<BambuShared>) -> Result<(), CoreError> {
    totem_adapter_sdk::register_definitions(rt.ctx(), bambu_schemas().into_iter().chain([adapter_ack_schema(), adapter_error_schema()]))
}

/// Subscribes, asks for a full report, then folds every inbound report into state.
async fn pump(rt: AdapterRuntime<BambuShared>) -> SdkResult<()> {
    let shared = rt.state_arc();
    for filter in shared.codec.subscription_filters() {
        if let Err(err) = shared.transport.subscribe(&filter).await {
            tracing::warn!(filter = %filter, error = %err, "The Bambu Lab printer refused to send its updates");
            rt.not_connected(&err);
        }
    }

    // A fresh connection has no retained state, so ask the printer for everything once.
    let pushall = {
        let mut shell = shared.shell.lock().await;
        match shared.codec.pushall_frame(&shell.pure) {
            Ok((next, frame)) => {
                shell.pure = next;
                Some(frame)
            }
            Err(err) => {
                tracing::warn!(error = %err, "bambu pushall could not be encoded");
                None
            }
        }
    };
    if let Some(frame) = pushall {
        if let Err(err) = publish_frame(&shared, &frame).await {
            tracing::warn!(error = %err, "bambu pushall could not be published");
        }
    }

    let mut shutdown = rt.shutdown();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            message = shared.transport.next_message() => {
                let Some(message) = message else {
                    tracing::warn!("The connection to the Bambu Lab printer closed; the printer stops until the hub reconnects");
                    break;
                };
                let message = match message {
                    Ok(message) => {
                        shared.answering.store(true, std::sync::atomic::Ordering::SeqCst);
                        rt.connected();
                        message
                    }
                    Err(err) => {
                        shared.answering.store(false, std::sync::atomic::Ordering::SeqCst);
                        tracing::warn!(error = %err, "The connection to the Bambu Lab printer failed");
                        rt.not_connected(&err);
                        continue;
                    }
                };
                let frame = BambuFrame {
                    topic: message.topic,
                    payload: message.payload,
                    retained: message.retained,
                };
                let mut shell = shared.shell.lock().await;
                match shared.codec.decode_frame(&shell.pure, frame) {
                    Ok((next, deltas)) => {
                        shell.pure = next;
                        apply_deltas(&rt, &mut shell, &deltas);
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "bambu report rejected");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Publishes one frame within the configured timeout.
async fn publish_frame(shared: &BambuShared, frame: &BambuFrame) -> SdkResult<()> {
    tokio::time::timeout(
        shared.publish_timeout,
        shared
            .transport
            .publish(&frame.topic, &frame.payload, frame.retained),
    )
    .await
    .map_err(|_| SdkError::Timeout("bambu publish timed out".to_string()))?
    .map_err(|err| SdkError::Protocol(err.to_string()))
}

/// Applies one batch of deltas, mounting things on first sight and suppressing unchanged state.
fn apply_deltas(rt: &AdapterRuntime<BambuShared>, shell: &mut ShellState, deltas: &[ThingDelta]) {
    for delta in deltas {
        match delta {
            ThingDelta::Upsert {
                key,
                schemas,
                state,
            } => {
                let Some(primary) = schemas.first() else {
                    continue;
                };
                let Ok(schema_name) = SchemaName::parse(primary.as_str()) else {
                    continue;
                };
                let Some(mounted) = ensure_mounted(rt, shell, key, schemas) else {
                    continue;
                };
                if mounted.last.as_ref() == Some(state) {
                    continue;
                }
                match mounted.handle.emit(schema_name, state.clone()) {
                    Ok(_) => mounted.last = Some(state.clone()),
                    Err(err) => {
                        tracing::warn!(
                            key = %key,
                            error = %err,
                            "The hub refused a Bambu Lab printer update: a protected device must be approved on the hub first"
                        );
                    }
                }
            }
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => {
                let Ok(schema_name) = SchemaName::parse(schema.as_str()) else {
                    continue;
                };
                let Some(mounted) = ensure_mounted(rt, shell, key, std::slice::from_ref(schema))
                else {
                    continue;
                };
                if let Err(err) = mounted.handle.emit(schema_name, payload.clone()) {
                    tracing::warn!(key = %key, error = %err, "The hub refused a Bambu Lab printer event");
                }
            }
            ThingDelta::Remove { key } => {
                shell.mounted.remove(key.as_str());
            }
        }
    }
}

/// Mounts `key` on first sight and returns its tracked thing.
fn ensure_mounted<'a>(
    rt: &AdapterRuntime<BambuShared>,
    shell: &'a mut ShellState,
    key: &ThingKey,
    schemas: &[SchemaTag],
) -> Option<&'a mut MountedThing> {
    if !shell.mounted.contains_key(key.as_str()) {
        let emitted: Vec<SchemaName> = schemas
            .iter()
            .filter_map(|tag| SchemaName::parse(tag.as_str()).ok())
            .collect();
        if emitted.is_empty() {
            return None;
        }
        let accepted = accepted_schemas(key, &emitted);
        let path = thing_path(rt, key)?;
        match rt.mount_thing(path, emitted, accepted) {
            Ok(handle) => {
                shell.mounted.insert(
                    key.as_str().to_string(),
                    MountedThing { handle, last: None },
                );
            }
            Err(err) => {
                tracing::warn!(key = %key, error = %err, "Could not add a Bambu Lab printer device to the hub");
                return None;
            }
        }
    }
    shell.mounted.get_mut(key.as_str())
}

/// The schemas a thing accepts a command on.
fn accepted_schemas(key: &ThingKey, emitted: &[SchemaName]) -> Vec<SchemaName> {
    let segments = key.segments();
    let Some(segment) = segments.last() else {
        return Vec::new();
    };
    let Some(thing) = BambuThing::from_key_segment(segment) else {
        return Vec::new();
    };
    if !thing.is_commandable() {
        return Vec::new();
    }
    match SchemaName::parse(thing.schema_tag()) {
        Ok(schema) if emitted.contains(&schema) => vec![schema],
        _ => Vec::new(),
    }
}

/// The absolute path of one thing under the adapter's owned prefix.
fn thing_path(rt: &AdapterRuntime<BambuShared>, key: &ThingKey) -> Option<String> {
    let prefix = rt
        .ctx()
        .manifest()
        .owned_prefix
        .as_str()
        .trim_end_matches('/');
    let path = format!("{prefix}/{key}");
    Path::new(path.as_str()).ok()?;
    Some(path)
}

/// Recovers the relative key of an inbound request path.
fn key_from_path(prefix: &str, path: &str) -> Option<ThingKey> {
    let prefix = prefix.trim_end_matches('/');
    let rest = path.strip_prefix(prefix)?.trim_start_matches('/');
    if rest.is_empty() {
        return None;
    }
    ThingKey::new(rest).ok()
}

/// Turns one inbound request into a publish, or into a correlated error.
async fn handle_command(req: RequestContext<BambuShared>) -> SdkResult<HandlerResponse> {
    let shared = req.state_arc();
    let prefix = req
        .runtime
        .ctx()
        .manifest()
        .owned_prefix
        .as_str()
        .to_string();
    let key = key_from_path(&prefix, req.path().as_str())
        .ok_or_else(|| SdkError::handler("invalid_key", "request path names no thing"))?;
    if !shared.answering.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(SdkError::handler("not_connected", "the printer has not answered"));
    }
    let command = BambuCommand {
        schema: SchemaTag::new(req.schema().as_str())
            .map_err(|err| SdkError::handler("invalid_schema", err.to_string()))?,
        payload: req.payload().clone(),
    };

    let frame = {
        let mut shell = shared.shell.lock().await;
        let (next, frame) = shared
            .codec
            .encode_command(&shell.pure, &key, command)
            .map_err(|err| SdkError::handler(algebra_code(&err), err.to_string()))?;
        shell.pure = next;
        frame
    };

    publish_frame(&shared, &frame).await?;

    Ok(HandlerResponse::with_schema(
        adapter_ack_name(),
        json!({ "ok": true }),
    ))
}

/// The machine-readable code an algebra failure answers with.
fn algebra_code(err: &AlgebraError) -> &'static str {
    match err {
        AlgebraError::UnsupportedCommand { .. } => "unsupported_command",
        AlgebraError::UnknownThing { .. } => "unknown_thing",
        AlgebraError::UnexpectedStatus { .. } => "unexpected_status",
        AlgebraError::Decode { .. } => "decode_failed",
        AlgebraError::Encode { .. } => "encode_failed",
        AlgebraError::InvalidKey { .. }
        | AlgebraError::InvalidSchemaTag { .. }
        | AlgebraError::InvalidHttpSpec { .. } => "invalid_command",
    }
}

/// Builds a message the transport seam understands from a frame the codec produced.
#[must_use]
pub fn frame_to_message(frame: BambuFrame) -> BambuMessage {
    BambuMessage {
        topic: frame.topic,
        payload: frame.payload,
        retained: frame.retained,
    }
}

/// The keys a configured printer declares, for a host that wants to pin them.
///
/// # Errors
///
/// Whatever [`BambuConfig::declared_things`] reports.
pub fn declared_keys(config: &BambuConfig) -> SdkResult<Vec<String>> {
    Ok(config
        .declared_things()?
        .into_iter()
        .map(|(path, _, _)| path)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ChannelTransport;

    fn config() -> BambuConfig {
        BambuConfig::new("01S00C123456789")
            .expect("config")
            .with_access_code("12345678")
            .expect("access code")
    }

    #[test]
    fn a_configuration_validates_and_names_every_thing() {
        let config = config();
        assert_eq!(config.name, DEFAULT_ADAPTER_NAME);
        assert_eq!(config.owned_prefix, DEFAULT_OWNED_PREFIX);
        assert_eq!(config.codec().expect("codec").serial(), "01S00C123456789");
        let paths: Vec<String> = config
            .declared_things()
            .expect("things")
            .into_iter()
            .map(|(path, _, _)| path)
            .collect();
        assert_eq!(
            paths,
            vec![
                "/bambu/01s00c123456789/printer",
                "/bambu/01s00c123456789/nozzle-temperature",
                "/bambu/01s00c123456789/bed-temperature",
                "/bambu/01s00c123456789/chamber-temperature",
                "/bambu/01s00c123456789/chamber-light",
            ]
        );
    }

    #[test]
    fn reserved_prefixes_and_bad_serials_are_rejected() {
        for prefix in [
            "/",
            "/system",
            "/system/bus",
            "/adapters/x",
            "/principals/a",
        ] {
            assert!(BambuConfig::new("01S00C123456789")
                .expect("config")
                .with_owned_prefix(prefix)
                .validate()
                .is_err());
        }
        for serial in ["", "a/b", "a b", "a+b"] {
            assert!(BambuConfig::new(serial).is_err());
        }
        assert!(BambuConfig::new("01S00C123456789")
            .expect("config")
            .with_max_payload_bytes(0)
            .validate()
            .is_err());
        assert!(BambuConfig::new("01S00C123456789")
            .expect("config")
            .with_publish_timeout(Duration::from_millis(0))
            .validate()
            .is_err());
    }

    #[test]
    fn a_raw_code_is_refused_as_a_secret_handle() {
        assert!(BambuConfig::new("01S00C123456789")
            .expect("config")
            .with_access_code_handle("12345678")
            .is_err());
        assert!(BambuConfig::new("01S00C123456789")
            .expect("config")
            .with_access_code_handle("secret://bad name")
            .is_err());
        assert!(BambuConfig::new("01S00C123456789")
            .expect("config")
            .with_access_code("short")
            .is_err());
    }

    #[test]
    fn the_access_code_never_appears_in_debug_output() {
        let config = BambuConfig::new("01S00C123456789")
            .expect("config")
            .with_access_code("AbCdEfGh")
            .expect("access code");
        let debug = format!("{config:?}");
        assert!(!debug.contains("AbCdEfGh"), "{debug}");
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn keys_are_recovered_from_request_paths() {
        assert_eq!(
            key_from_path("/bambu", "/bambu/01s00c123456789/printer").map(|key| key.to_string()),
            Some("01s00c123456789/printer".to_string())
        );
        assert_eq!(key_from_path("/bambu", "/bambu"), None);
        assert_eq!(key_from_path("/bambu", "/other/printer"), None);
        assert_eq!(key_from_path("/bambu", "/bambu/../escape"), None);
    }

    #[tokio::test]
    async fn an_adapter_builds_over_a_channel_transport() {
        let (transport, _inbound, _outbound) = ChannelTransport::pair();
        let adapter = BambuAdapter::new(config(), Arc::new(transport)).expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, DEFAULT_ADAPTER_NAME);
        assert_eq!(manifest.principal.as_str(), "/adapters/bambu");
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|schema| schema.as_str() == "printer3d@1"));
        assert!(manifest
            .schemas_accepted
            .iter()
            .any(|schema| schema.as_str() == "switch@1"));
        assert!(!manifest
            .schemas_accepted
            .iter()
            .any(|schema| schema.as_str() == "temperature@1"));
    }
}
