//! The hub side of adding, changing and removing integrations from the app.
//!
//! [`HubIntegrationAdmin`] implements `totem_server::IntegrationAdmin`. It checks a form
//! against the catalog ([`crate::catalog`]), seals any secret in the vault, writes the
//! section as the integration's saved file ([`crate::managed`]), swaps the configuration
//! and starts (or stops) the integration under the hub's normal supervision, which then
//! publishes `integration.status@1` for it.
//!
//! Every change is serialized behind one lock. totem.toml is never written, and no route
//! returns a secret: settings report only whether one is saved.
//!
//! Pairing (Philips Hue's link button) and the found-on-network table use the guided
//! setup engine ([`totem_adapter_setup::FlowRegistry`]) directly, so `[setup]` can stay
//! off. [`FoundWatcher`] feeds the table from `discovery.found@1` / `discovery.lost@1`,
//! which are not retained, so the table is also kept in a file in the data folder: after a
//! restart it shows what was found before, with its age, until each entry expires.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::sync::watch;
use totem_adapter_discovery::schemas::{discovery_found, discovery_lost};
use totem_adapter_discovery::{DiscoveryFoundPayload, DiscoveryLostPayload};
use totem_adapter_homekit::{SlotName, BRIDGE_PAIRINGS_SECRET_NAME};
use totem_adapter_setup::{
    advertised, default_local_cidrs, execute_pairing, DiscoveredFlowCandidate, FlowRegistry, FlowsConfig,
    HuePairer, LutronPairer, RealHuePairer, RealLutronPairer, SetupFlowKind, SetupFlowListRequest,
    SetupFlowStartRequest, SetupFlowStatus, SetupFlowStepRequest, StepAction, StepResponse,
};
use totem_adapter_vault::{SecretEntry, SecretKind, VaultStore};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Grant, GrantEffect, GrantTarget, Path as TotemPath, PathGlob, PrincipalId, PrincipalKind,
    RouteFilter, SandboxCapability, SchemaPattern, SubscriberClass,
};
use totem_protocol::{
    AddIntegrationRequest, CatalogEntry, CatalogResponse, CatalogState, ChangeIntegrationRequest,
    ContinuePairingRequest, FieldValues, FoundItem, FoundResponse, HomekitPairingResponse,
    IntegrationChangeResponse, IntegrationSettings, PairingIntegration,
    PairingProblem, PairingResponse, PairingState, PairingStep, RemovedIntegrationResponse,
    SecretState, SettingsSource,
};
use totem_server::{AdminError, AdminResult, IntegrationAdmin};

use crate::catalog::{self, Engine, FieldError, SectionContext, Spec, Validated};
use crate::config::{DaemonConfig, SafetyProfile};
use crate::integrations::{display_name, static_id, IntegrationState, IntegrationStatus};
use crate::managed::{self, ManagedEntry};
use crate::runtime::IntegrationRuntime;

/// How long an add or change waits for the integration's first start attempt.
const FIRST_STATUS_WAIT: Duration = Duration::from_secs(10);

/// How long a pairing is kept.
const PAIRING_TTL_MS: i64 = 15 * 60 * 1000;

/// Principal of the found-on-network listener.
pub const FOUND_WATCHER_PRINCIPAL: &str = "/adapters/integration-admin";

/// Discovery facts are trusted only from the hub's own discovery.
const DISCOVERY_PRINCIPAL: &str = "/adapters/discovery";

/// Message when the Hue bridge did not see the button press.
const BUTTON_NOT_PRESSED_MESSAGE: &str =
    "The bridge did not see the button press. Press it, then select Continue within 30 seconds.";

/// Message when the Lutron Smart Bridge did not see the button press.
const LUTRON_BUTTON_NOT_PRESSED_MESSAGE: &str =
    "The Smart Bridge did not see the button press. Press it, then select Continue within a minute.";

/// The pairing's wording, by integration: (button not pressed, could not pair).
fn pairing_words(engine: Engine) -> (&'static str, &'static str) {
    match engine {
        Engine::LutronLink => (
            LUTRON_BUTTON_NOT_PRESSED_MESSAGE,
            "The hub could not pair with the Smart Bridge. Check that it is on and connected to your network, then try again.",
        ),
        _ => (
            BUTTON_NOT_PRESSED_MESSAGE,
            "The hub could not pair with the bridge. Check that it is on and connected to your network, then try again.",
        ),
    }
}

/// Whether a failed pairing only missed the button press, so it may be tried again.
fn missed_the_button(engine: Engine, raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    match engine {
        Engine::LutronLink => {
            lower.contains("timed out") || lower.contains("timeout") || lower.contains("physicalaccess")
        }
        _ => lower.contains("not pressed"),
    }
}

fn err(status: StatusCode, code: &str, message: impl Into<String>) -> AdminError {
    AdminError::new(status, code, message)
}

fn unknown_integration() -> AdminError {
    err(
        StatusCode::NOT_FOUND,
        "unknown_integration",
        "The hub does not know that integration. Update the app and try again.",
    )
}

fn not_added(id: &str) -> AdminError {
    err(
        StatusCode::NOT_FOUND,
        "unknown_integration",
        format!("{} is not added to this hub.", display_name(id)),
    )
}

fn managed_by_config_file() -> AdminError {
    err(
        StatusCode::CONFLICT,
        "managed_by_config_file",
        catalog::MANAGED_BY_CONFIG_FILE_MESSAGE,
    )
}

fn watch_only() -> AdminError {
    err(StatusCode::CONFLICT, "watch_only", catalog::WATCH_ONLY_MESSAGE)
}

fn vault_off() -> AdminError {
    err(
        StatusCode::CONFLICT,
        "vault_off",
        "The hub's vault is turned off, so it can't keep this password or key. Turn on [vault] in totem.toml, then restart the hub.",
    )
}

fn pairing_not_found() -> AdminError {
    err(
        StatusCode::NOT_FOUND,
        "pairing_not_found",
        "That pairing is over or has expired. Start again.",
    )
}

fn internal(detail: impl std::fmt::Display) -> AdminError {
    tracing::error!(error = %detail, "an integration change failed inside the hub");
    err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The hub could not complete that change. Try again; if it keeps happening, check the hub's log.",
    )
}

/// A change the hub could not write into its data folder `folder`: refused, saying where and
/// why, and that nothing was changed.
fn not_kept(folder: &std::path::Path, detail: impl std::fmt::Display) -> AdminError {
    let detail = detail.to_string();
    tracing::error!(error = %detail, folder = %folder.display(), "an integration change could not be written");
    let lower = detail.to_ascii_lowercase();
    let folder = folder.display();
    let message = if ["permission denied", "read-only file system", "operation not permitted", "readonly database"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        format!(
            "The hub could not keep that change: it may not write to its data folder {folder}. Nothing was changed. Let the hub's user write to that folder, then make the change again."
        )
    } else if ["no space left", "disk is full", "quota"].iter().any(|needle| lower.contains(needle)) {
        format!(
            "The hub could not keep that change: the disk its data folder {folder} is on is full. Nothing was changed. Free some space, then make the change again."
        )
    } else {
        format!("The hub could not keep that change in its data folder {folder}, so nothing was changed. The hub's log says why.")
    };
    err(StatusCode::SERVICE_UNAVAILABLE, "not_kept", message)
}

fn field_error(error: FieldError) -> AdminError {
    err(StatusCode::UNPROCESSABLE_ENTITY, error.code, error.message).with_field(error.field)
}

/// The home-network ranges addresses must be in: `[setup] allowed_cidrs`, or the defaults.
pub fn local_cidrs(config: &DaemonConfig) -> Vec<String> {
    config
        .setup
        .as_ref()
        .map(|setup| setup.allowed_cidrs.clone())
        .filter(|cidrs| !cidrs.is_empty())
        .unwrap_or_else(default_local_cidrs)
}

/// The serial ports a form may offer: what the hub sees now, plus the one already saved.
pub fn offered_serial_ports(config: &DaemonConfig) -> Vec<String> {
    let mut ports = crate::serial_ports::list();
    if let Some(saved) = config.insteon.as_ref().map(|section| section.serial_port.clone()) {
        if !saved.trim().is_empty() && !ports.contains(&saved) {
            ports.push(saved);
        }
    }
    ports
}

/// Short, stable id for a found item: `f-` and eight hex digits of its fingerprint.
pub fn found_id(fingerprint: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in fingerprint.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("f-{hash:08x}")
}

/// The integration a guided-setup kind adds.
pub fn integration_for(kind: SetupFlowKind) -> &'static str {
    match kind {
        SetupFlowKind::HomeAssistantMirror => "ha_bridge",
        SetupFlowKind::PhilipsHue => "hue",
        SetupFlowKind::LutronCaseta => "lutron",
        SetupFlowKind::HomeKitController => "homekit_controller",
        SetupFlowKind::InsteonPlm => "insteon",
        SetupFlowKind::EsphomeNode => "esphome",
        SetupFlowKind::MatterSidecar => "matter",
        SetupFlowKind::MqttBroker => "mqtt",
    }
}

/// The address an integration is configured for, to tell whether a found item is added.
fn configured_host(id: &str, config: &DaemonConfig) -> Option<String> {
    catalog::values_from_config(id, config)
        .and_then(|saved| saved.values.get("host").and_then(Value::as_str).map(str::to_string))
}

/// Turns one discovered candidate into a found item.
///
/// Discovery is unauthenticated: the name is already cleaned up by the setup engine, and the
/// address must pass the same home-network check as a typed one or the item is dropped.
/// `values` is only a prefill; it is checked again when the integration is added.
const MATTER_DEVICE_PORT: u16 = 5540;

fn is_matter_device_candidate(candidate: &DiscoveredFlowCandidate) -> bool {
    if candidate.flow_kind != SetupFlowKind::MatterSidecar {
        return false;
    }
    if candidate.port == Some(MATTER_DEVICE_PORT) {
        return true;
    }
    let instance = candidate
        .instance_name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    instance.contains("._matter._tcp") || instance.contains("._matterc._udp")
}

pub fn found_item(
    candidate: &DiscoveredFlowCandidate,
    config: &DaemonConfig,
    cidrs: &[String],
) -> Option<FoundItem> {
    if is_matter_device_candidate(candidate) {
        return None;
    }
    let integration = integration_for(candidate.flow_kind);
    let spec = catalog::spec(integration)?;
    let host_field = spec.field("host").copied().unwrap_or(catalog::FieldSpec {
        ip_only: false,
        ..*catalog::spec("hue")?.field("host")?
    });
    let address = candidate
        .addresses
        .iter()
        .find(|address| address.parse::<std::net::Ipv4Addr>().is_ok())
        .or(candidate.addresses.first())
        .or(candidate.host.as_ref())?;
    let address = catalog::check_host(&host_field, address, cidrs).ok()?;
    let mut values = FieldValues::new();
    values.insert("host".into(), Value::from(address.clone()));
    if let (Some(port), Some(_)) = (candidate.port, spec.field("port")) {
        values.insert("port".into(), Value::from(port));
    }
    // The device's own name and model, cleaned once more: they are untrusted text.
    let name = candidate
        .advertised_name
        .as_deref()
        .and_then(|name| advertised::clean(name, advertised::MAX_ADVERTISED_NAME_CHARS));
    let model = candidate
        .model
        .as_deref()
        .and_then(|model| advertised::clean(model, advertised::MAX_ADVERTISED_MODEL_CHARS));
    let already_added = configured_host(integration, config).is_some_and(|host| host == address);
    Some(FoundItem {
        found_id: found_id(&candidate.fingerprint),
        integration: integration.to_string(),
        name: name.unwrap_or_else(|| display_name(integration).to_string()),
        model,
        address,
        values,
        already_added,
        last_seen_ms: candidate.discovered_at.timestamp_millis(),
    })
}

/// Integrations that reach a device through a shared accessory protocol rather than its own.
/// A device that also announces its own integration is listed for that one alone.
const ACCESSORY_PROTOCOLS: &[&str] = &["homekit_controller", "matter"];

/// How strongly a found item speaks for its device: its own integration first, then the
/// accessory protocols in order.
fn found_rank(integration: &str) -> usize {
    ACCESSORY_PROTOCOLS
        .iter()
        .position(|id| *id == integration)
        .map_or(0, |at| at + 1)
}

/// Lists each physical device once. Announcements at one address for one integration (a
/// device announcing several services, or an old and a new announcement) become one item,
/// keeping the most recent and filling a missing model from the others. At an address where a
/// device announces its own integration, its accessory-protocol entries (HomeKit, Matter) are
/// dropped; with only accessory protocols, the first in [`ACCESSORY_PROTOCOLS`] is kept.
/// Different integrations at one address (a home server running several services) stay.
/// `items` arrive most recent first and keep that order.
pub fn one_per_device(items: Vec<FoundItem>) -> Vec<FoundItem> {
    let mut best_rank: BTreeMap<String, usize> = BTreeMap::new();
    for item in &items {
        let rank = found_rank(&item.integration);
        best_rank
            .entry(item.address.clone())
            .and_modify(|best| *best = (*best).min(rank))
            .or_insert(rank);
    }
    let mut kept: Vec<FoundItem> = Vec::new();
    for item in items {
        let rank = found_rank(&item.integration);
        let best = best_rank.get(&item.address).copied().unwrap_or(rank);
        if rank > best {
            continue;
        }
        match kept
            .iter_mut()
            .find(|seen| seen.address == item.address && seen.integration == item.integration)
        {
            Some(seen) => {
                seen.already_added |= item.already_added;
                if seen.model.is_none() {
                    seen.model = item.model;
                }
            }
            None => kept.push(item),
        }
    }
    kept
}

/// Maps a guided-setup error (`"<input>: <text>"`) to the app's field, one at a time.
fn flow_error(spec: &Spec, raw: &str) -> AdminError {
    tracing::debug!(integration = spec.id, error = %raw, "guided setup refused the values");
    if raw.starts_with("vault_unavailable") {
        return vault_off();
    }
    let input = raw.split(':').next().unwrap_or_default().trim();
    let key = match input {
        "ws_url" | "base_url" | "target" | "host" => Some("host"),
        "port" => Some("port"),
        "token" | "token_handle" => Some("token"),
        "encryption_key" | "encryption_key_handle" => Some("encryption_key"),
        "password" | "password_handle" => Some("password"),
        "username" => Some("username"),
        "setup_code" | "setup_code_handle" | "invalid_target" => {
            if input == "invalid_target" {
                Some("host")
            } else {
                Some("setup_code")
            }
        }
        _ => None,
    };
    match key.and_then(|key| spec.field(key)) {
        Some(field) if field.key == "host" => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "host_not_local",
            catalog::HOST_NOT_LOCAL_MESSAGE,
        )
        .with_field("host"),
        // The user name was left out, but a password was given: say how the two go together.
        Some(field) if field.key == "username" && raw.contains("password") => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field",
            catalog::PASSWORD_NEEDS_USER_MESSAGE,
        )
        .with_field(field.key),
        Some(field) => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field",
            format!("Check the {} and try again.", catalog::in_sentence(field.label)),
        )
        .with_field(field.key),
        None => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field",
            "The hub could not use those settings. Check them and try again.",
        ),
    }
}

/// One pairing in progress.
struct PairingSession {
    integration: &'static str,
    status: PairingState,
    /// The guided-setup flow, waiting on the button step.
    flow_id: Option<String>,
    values: Validated,
    expires_ms: i64,
    error: Option<PairingProblem>,
    done: Option<IntegrationStatus>,
}

impl PairingSession {
    fn response(&self, pairing_id: &str) -> PairingResponse {
        let step = (self.status == PairingState::Waiting)
            .then(|| catalog::spec(self.integration))
            .flatten()
            .and_then(|spec| spec.steps.first().copied())
            .map(|step| PairingStep {
                id: step.id.to_string(),
                title: step.title.to_string(),
                message: step.message.to_string(),
                physical: step.physical,
                fields: Vec::new(),
            });
        PairingResponse {
            pairing_id: pairing_id.to_string(),
            integration: match &self.done {
                Some(status) if self.status == PairingState::Done => {
                    PairingIntegration::Status(to_wire(status))
                }
                _ => PairingIntegration::Id(self.integration.to_string()),
            },
            status: self.status,
            expires_ms: self.expires_ms,
            step,
            error: self.error.clone(),
        }
    }

    fn active(&self) -> bool {
        matches!(self.status, PairingState::Waiting | PairingState::Pairing)
    }
}

pub(crate) fn to_wire(status: &IntegrationStatus) -> totem_protocol::IntegrationStatus {
    totem_protocol::IntegrationStatus {
        id: status.id.clone(),
        name: status.name.clone(),
        state: match status.state {
            IntegrationState::Starting => totem_protocol::IntegrationState::Starting,
            IntegrationState::Running => totem_protocol::IntegrationState::Running,
            IntegrationState::Failed => totem_protocol::IntegrationState::Failed,
            IntegrationState::Retrying => totem_protocol::IntegrationState::Retrying,
            IntegrationState::Stopped => totem_protocol::IntegrationState::Stopped,
        },
        message: status.message.clone(),
        since_ms: status.since_ms,
        retry_at_ms: status.retry_at_ms,
    }
}

/// What the change lock guards.
struct Books {
    /// totem.toml as loaded; never written.
    base: DaemonConfig,
    /// Integrations added from the app.
    managed: BTreeMap<String, ManagedEntry>,
}

/// State shared with the pairing tasks and the found-on-network listener.
struct Inner {
    runtime: Arc<IntegrationRuntime>,
    books: tokio::sync::Mutex<Books>,
    registry: StdMutex<FlowRegistry>,
    /// What was found, as last kept on disk. Lock order: `registry`, then this.
    found: StdMutex<FoundCache>,
    pairings: StdMutex<BTreeMap<String, PairingSession>>,
    /// Learns a printer's certificate the first time it is added (trust on first use).
    certificates: Arc<dyn crate::cert_pin::CertificateLearner>,
    /// Where the person's rooms and device names are kept, so a device renamed in its
    /// integration's settings keeps them.
    rooms: std::sync::OnceLock<Arc<crate::rooms::HubRooms>>,
}

/// Feeds the found-on-network table.
#[derive(Clone)]
pub struct FoundSink {
    inner: Arc<Inner>,
}

impl FoundSink {
    fn found(&self, payload: &DiscoveryFoundPayload) {
        if let Ok(mut registry) = self.inner.registry.lock() {
            if registry.record_candidate(payload).is_some() {
                if let Ok(mut cache) = self.inner.found.lock() {
                    cache.found(payload);
                }
            }
        }
    }

    fn lost(&self, payload: &DiscoveryLostPayload) {
        if let Ok(mut registry) = self.inner.registry.lock() {
            registry.forget_candidate(&payload.fingerprint);
            if let Ok(mut cache) = self.inner.found.lock() {
                cache.lost(&payload.fingerprint);
            }
        }
    }
}

/// File in the data folder that keeps the found-on-network table across restarts.
pub const FOUND_FILE: &str = "found-on-network.json";

/// Most entries kept; the ones seen longest ago go first.
const MAX_FOUND_KEPT: usize = 256;

/// How stale a kept entry's "last seen" may get before it is written again. Each device
/// announces itself every few minutes, so writing every announcement would rewrite the file
/// all day for nothing; an age off by at most this much is still right in what it says.
const FOUND_REFRESH: chrono::Duration = chrono::Duration::minutes(10);

/// The found-on-network table as kept on disk: every announcement still in date, by
/// fingerprint.
struct FoundCache {
    file: Option<std::path::PathBuf>,
    entries: BTreeMap<String, DiscoveryFoundPayload>,
}

impl FoundCache {
    /// Reads what was kept in `file`, leaving out what expired meanwhile. A missing or
    /// unreadable file is an empty table: the list fills again as devices announce.
    fn load(file: Option<std::path::PathBuf>, now: chrono::DateTime<chrono::Utc>) -> Self {
        let kept: Vec<DiscoveryFoundPayload> = file
            .as_ref()
            .and_then(|file| std::fs::read(file).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let entries = kept
            .into_iter()
            .filter(|payload| payload.expires_at > now)
            .map(|payload| (payload.fingerprint.clone(), payload))
            .collect();
        Self { file, entries }
    }

    fn found(&mut self, payload: &DiscoveryFoundPayload) {
        let worth_writing = match self.entries.get(&payload.fingerprint) {
            None => true,
            Some(kept) => {
                payload.last_seen - kept.last_seen >= FOUND_REFRESH
                    || kept.addresses != payload.addresses
                    || kept.port != payload.port
                    || kept.instance_name != payload.instance_name
                    || kept.matched_adapters != payload.matched_adapters
                    || payload.expires_at < kept.expires_at
            }
        };
        if !worth_writing {
            return;
        }
        self.entries.insert(payload.fingerprint.clone(), payload.clone());
        while self.entries.len() > MAX_FOUND_KEPT {
            let Some(oldest) = self
                .entries
                .values()
                .min_by_key(|payload| payload.last_seen)
                .map(|payload| payload.fingerprint.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.save();
    }

    fn lost(&mut self, fingerprint: &str) {
        if self.entries.remove(fingerprint).is_some() {
            self.save();
        }
    }

    /// Drops the entries that expired by `now` and returns their fingerprints. Only the ones
    /// kept from before a restart can get here: the hub's discovery withdraws the others.
    fn expire(&mut self, now: chrono::DateTime<chrono::Utc>) -> Vec<String> {
        let gone: Vec<String> = self
            .entries
            .values()
            .filter(|payload| payload.expires_at <= now)
            .map(|payload| payload.fingerprint.clone())
            .collect();
        for fingerprint in &gone {
            self.entries.remove(fingerprint);
        }
        if !gone.is_empty() {
            self.save();
        }
        gone
    }

    fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        let kept: Vec<&DiscoveryFoundPayload> = self.entries.values().collect();
        let written = serde_json::to_vec(&kept)
            .map_err(std::io::Error::other)
            .and_then(|bytes| write_private(file, &bytes));
        if let Err(problem) = written {
            tracing::debug!(error = %problem, "could not keep the found-on-network list");
        }
    }
}

/// Writes `bytes` to `file` in one step, readable by the hub's user only.
fn write_private(file: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let folder = file.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(folder)?;
    let temporary = folder.join(format!(".{FOUND_FILE}.tmp.{}", uuid::Uuid::now_v7()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = (|| {
        let mut out = options.open(&temporary)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        std::fs::rename(&temporary, file)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// The hub's [`IntegrationAdmin`].
pub struct HubIntegrationAdmin {
    inner: Arc<Inner>,
}

impl HubIntegrationAdmin {
    /// Builds the admin over the running integrations.
    pub(crate) fn new(
        runtime: Arc<IntegrationRuntime>,
        base: DaemonConfig,
        managed: BTreeMap<String, ManagedEntry>,
        hue_pairer: Option<Arc<dyn HuePairer>>,
        lutron_pairer: Option<Arc<dyn LutronPairer>>,
        certificates: Option<Arc<dyn crate::cert_pin::CertificateLearner>>,
    ) -> Self {
        let flows = FlowsConfig {
            allowed_cidrs: local_cidrs(&runtime.config()),
            ..FlowsConfig::default()
        };
        let mut registry = FlowRegistry::new(
            flows,
            runtime.vault().cloned(),
            hue_pairer.unwrap_or_else(|| Arc::new(RealHuePairer)),
            lutron_pairer.unwrap_or_else(|| Arc::new(RealLutronPairer)),
        );
        // What was found before a restart is listed again at once, with its age, instead of
        // an empty list until each device happens to announce itself again.
        let found = FoundCache::load(
            Some(runtime.config().daemon.data_dir.join(FOUND_FILE)),
            chrono::Utc::now(),
        );
        for payload in found.entries.values() {
            registry.record_candidate(payload);
        }
        Self {
            inner: Arc::new(Inner {
                runtime,
                books: tokio::sync::Mutex::new(Books { base, managed }),
                registry: StdMutex::new(registry),
                found: StdMutex::new(found),
                pairings: StdMutex::new(BTreeMap::new()),
                certificates: certificates
                    .unwrap_or_else(|| Arc::new(crate::cert_pin::RealCertificateLearner)),
                rooms: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Keeps the person's rooms and device names with a device renamed in its integration's
    /// settings, in `rooms`.
    #[must_use]
    pub(crate) fn with_rooms(self, rooms: Option<Arc<crate::rooms::HubRooms>>) -> Self {
        if let Some(rooms) = rooms {
            let _ = self.inner.rooms.set(rooms);
        }
        self
    }

    /// The handle [`FoundWatcher`] feeds.
    pub fn found_sink(&self) -> FoundSink {
        FoundSink {
            inner: Arc::clone(&self.inner),
        }
    }
}

fn spec_or_404(id: &str) -> AdminResult<(Spec, &'static str)> {
    let spec = catalog::spec(id).ok_or_else(unknown_integration)?;
    let id = static_id(spec.id).ok_or_else(unknown_integration)?;
    Ok((spec, id))
}

/// A part of the hub that runs on its own (device discovery): listed with the integrations,
/// set only in totem.toml, with no form of its own.
fn hub_part(id: &str) -> Option<&'static str> {
    if catalog::spec(id).is_some() {
        return None;
    }
    static_id(id)
}

/// The form of `id` for a change. A part of the hub has no settings to change: it is said
/// so, never called unknown.
fn settings_spec(id: &str) -> AdminResult<(Spec, &'static str)> {
    if catalog::spec(id).is_none() {
        if let Some(part) = static_id(id) {
            return Err(err(
                StatusCode::CONFLICT,
                "no_settings",
                format!("{} is part of the hub and has no settings to change.", display_name(part)),
            ));
        }
    }
    spec_or_404(id)
}

fn refuse_config_file(spec: &Spec) -> AdminResult<()> {
    if spec.addable() {
        return Ok(());
    }
    if spec.needs_cloud_sign_in() {
        return Err(err(
            StatusCode::CONFLICT,
            "needs_cloud_sign_in",
            spec.config_file_reason(),
        ));
    }
    Err(err(
        StatusCode::CONFLICT,
        "managed_by_config_file",
        spec.config_file_reason(),
    ))
}

fn root() -> PrincipalId {
    PrincipalId::root()
}

impl Inner {
    fn watch_only(config: &DaemonConfig) -> bool {
        config.daemon.safety_profile == SafetyProfile::SideBySideReadonly
    }

    /// The installed plugin `id`, after looking for any installed since the last look. A plugin
    /// whose id a set-up built-in integration has is never loaded.
    fn plugin(&self, books: &Books, id: &str) -> Option<Arc<crate::plugins::Installed>> {
        let plugins = self.runtime.plugins();
        plugins.scan(&|id| managed::has_section(&books.base, id) || books.managed.contains_key(id));
        plugins.get(id)
    }

    fn vault(&self) -> Option<Arc<VaultStore>> {
        self.runtime.vault().cloned()
    }

    /// The folder the vault's file is in.
    fn vault_folder(&self) -> std::path::PathBuf {
        let config = self.runtime.config();
        config
            .vault
            .as_ref()
            .and_then(|vault| vault.path.parent().map(std::path::Path::to_path_buf))
            .filter(|folder| !folder.as_os_str().is_empty())
            .unwrap_or_else(|| config.daemon.data_dir.clone())
    }

    fn section_context<'a>(config: &'a DaemonConfig, cidrs: &'a [String]) -> SectionContext<'a> {
        SectionContext {
            data_dir: &config.daemon.data_dir,
            local_cidrs: cidrs,
            watch_only: Self::watch_only(config),
        }
    }

    /// Fills missing values from a found item (they are checked again like typed ones).
    fn prefill(&self, id: &str, values: &mut FieldValues, found: Option<&str>) {
        let Some(found) = found else {
            return;
        };
        let config = self.runtime.config();
        let cidrs = local_cidrs(&config);
        let candidates = self
            .registry
            .lock()
            .map(|registry| {
                registry
                    .list(&root(), &SetupFlowListRequest::default())
                    .discovered_candidates
            })
            .unwrap_or_default();
        let Some(item) = candidates
            .iter()
            .filter(|candidate| found_id(&candidate.fingerprint) == found)
            .find_map(|candidate| found_item(candidate, &config, &cidrs))
        else {
            return;
        };
        if item.integration != id {
            return;
        }
        for (key, value) in item.values {
            values.entry(key).or_insert(value);
        }
    }

    /// Checks `id` may be added now: not already added, not refused in watch-only mode.
    fn check_addable(books: &Books, config: &DaemonConfig, spec: &Spec) -> AdminResult<()> {
        refuse_config_file(spec)?;
        if managed::has_section(&books.base, spec.id) {
            return Err(err(
                StatusCode::CONFLICT,
                "already_added",
                format!("{} is already set up in the hub's totem.toml file.", display_name(spec.id)),
            ));
        }
        if books.managed.contains_key(spec.id) || managed::has_section(config, spec.id) {
            return Err(err(
                StatusCode::CONFLICT,
                "already_added",
                format!("{} is already added. Change it from its settings.", display_name(spec.id)),
            ));
        }
        if Self::watch_only(config) && spec.controls_devices {
            return Err(watch_only());
        }
        Ok(())
    }

    fn needs_vault(spec: &Spec, values: &Validated) -> bool {
        spec.paired() || !values.secrets.is_empty()
    }

    /// Seals or keeps every secret and returns the handles the section refers to.
    ///
    /// `saved` holds the handles already in use (a change that leaves a secret out keeps it).
    fn secret_handles(
        &self,
        spec: &Spec,
        values: &Validated,
        saved: &BTreeMap<String, String>,
    ) -> AdminResult<BTreeMap<String, String>> {
        match spec.engine {
            Engine::Generic => {
                // Saved secrets of devices that are still listed stay; new ones are sealed
                // under the adapter that uses them.
                let mut handles: BTreeMap<String, String> = saved
                    .iter()
                    .filter(|(key, _)| catalog::secret_in_use(key, values))
                    .map(|(key, handle)| (key.clone(), handle.clone()))
                    .collect();
                for key in values.secrets.keys() {
                    let vault = self.vault().ok_or_else(vault_off)?;
                    let target = catalog::secret_target(spec.id, key)
                        .ok_or_else(|| internal(format!("no vault place for {key}")))?;
                    let value = catalog::secret_value(spec, key, values)
                        .ok_or_else(|| internal(format!("no value for {key}")))?;
                    totem_adapter_setup::seal_secret(
                        &Some(vault),
                        &target.owner,
                        &target.name,
                        catalog::secret_host(key, values).into_iter().collect(),
                        SecretKind::StaticToken,
                        value,
                        true,
                    )
                    .map_err(|problem| not_kept(&self.vault_folder(), problem))?;
                    handles.insert(key.clone(), target.handle);
                }
                Ok(handles)
            }
            Engine::Flow(kind) => self.run_flow(spec, kind, values, saved),
            Engine::HueLink | Engine::LutronLink | Engine::AppleHome | Engine::ConfigFile => {
                Ok(saved.clone())
            }
        }
    }

    /// Runs a guided-setup flow in one call: it checks the values again and seals secrets.
    fn run_flow(
        &self,
        spec: &Spec,
        kind: SetupFlowKind,
        values: &Validated,
        saved: &BTreeMap<String, String>,
    ) -> AdminResult<BTreeMap<String, String>> {
        let host = values.str("host").unwrap_or_default().to_string();
        let port = values.port().unwrap_or_default();
        let url_host = if host.contains(':') { format!("[{host}]") } else { host.clone() };
        let secret = |key: &str| values.secrets.get(key).map(|value| Value::from(value.as_str()));
        let handle = |key: &str| saved.get(key).map(|value| Value::from(value.as_str()));
        let mut first: BTreeMap<String, Value> = BTreeMap::new();
        let mut second: BTreeMap<String, Value> = BTreeMap::new();
        second.insert("replace_existing".into(), Value::Bool(true));
        let mut secret_key: Option<&str> = None;
        match kind {
            SetupFlowKind::HomeAssistantMirror => {
                first.insert("ws_url".into(), json!(format!("ws://{url_host}:{port}/api/websocket")));
                first.insert("read_only".into(), json!(values.toggle("watch_only").unwrap_or(true)));
                match (secret("token"), handle("token")) {
                    (Some(token), _) => second.insert("token".into(), token),
                    (None, Some(saved)) => second.insert("token_handle".into(), saved),
                    (None, None) => None,
                };
                secret_key = Some("token");
            }
            SetupFlowKind::EsphomeNode => {
                first.insert("host".into(), json!(host));
                first.insert("port".into(), json!(port));
                match (secret("encryption_key"), handle("encryption_key")) {
                    (Some(key), _) => second.insert("encryption_key".into(), key),
                    (None, Some(saved)) => second.insert("encryption_key_handle".into(), saved),
                    (None, None) => None,
                };
                secret_key = Some("encryption_key");
            }
            SetupFlowKind::MqttBroker => {
                first.insert("host".into(), json!(host));
                first.insert("port".into(), json!(port));
                if let Some(username) = values.str("username").filter(|u| !u.is_empty()) {
                    second.insert("username".into(), json!(username));
                }
                match (secret("password"), handle("password")) {
                    (Some(password), _) => second.insert("password".into(), password),
                    (None, Some(saved)) => second.insert("password_handle".into(), saved),
                    (None, None) => None,
                };
                secret_key = Some("password");
            }
            SetupFlowKind::MatterSidecar => {
                first.insert("ws_url".into(), json!(format!("ws://{url_host}:{port}/ws")));
                second.insert("confirm_connected".into(), Value::Bool(true));
            }
            SetupFlowKind::HomeKitController => {
                first.insert("target".into(), json!(format!("{url_host}:{port}")));
                match (secret("setup_code"), handle("setup_code")) {
                    (Some(code), _) => second.insert("setup_code".into(), code),
                    (None, Some(saved)) => second.insert("setup_code_handle".into(), saved),
                    (None, None) => None,
                };
                secret_key = Some("setup_code");
            }
            SetupFlowKind::PhilipsHue | SetupFlowKind::LutronCaseta | SetupFlowKind::InsteonPlm => {
                return Err(internal("this integration is not added by a form"));
            }
        }
        let mut registry = self.registry.lock().map_err(|_| internal("setup engine lock"))?;
        let started = registry.start(
            &root(),
            &SetupFlowStartRequest {
                flow_kind: Some(kind),
                candidate_fingerprint: None,
                label: Some(spec.id.to_string()),
            },
        );
        let flow_id = started
            .flow_id
            .clone()
            .ok_or_else(|| internal(started.error.clone().unwrap_or_default()))?;
        let outcome = (|| {
            for inputs in [first, second] {
                let step = registry.begin_step(
                    &root(),
                    &SetupFlowStepRequest {
                        flow_id: flow_id.clone(),
                        action: StepAction::Submit,
                        inputs,
                    },
                );
                let snapshot = step_snapshot(spec, &step)?;
                if snapshot.status == SetupFlowStatus::Completed {
                    return Ok(snapshot.vault_handles);
                }
            }
            Err(internal("guided setup did not finish"))
        })();
        if outcome.is_err() {
            let _ = registry.begin_step(
                &root(),
                &SetupFlowStepRequest {
                    flow_id,
                    action: StepAction::Cancel,
                    inputs: BTreeMap::new(),
                },
            );
        }
        let sealed = outcome?;
        let mut handles = BTreeMap::new();
        if let (Some(key), Some(handle)) = (secret_key, sealed.first()) {
            handles.insert(key.to_string(), handle.clone());
        }
        Ok(handles)
    }

    /// Writes the saved file, swaps the configuration and (re)starts or stops the integration.
    /// Saves, for every Bambu printer, the certificate it showed the first time the hub reached
    /// it: kept from the current settings for the same printer at the same address, learned
    /// with one connection otherwise. A printer the hub cannot reach is not added.
    async fn pin_certificates(
        &self,
        id: &str,
        mut section: toml::Table,
        current: &DaemonConfig,
    ) -> AdminResult<toml::Table> {
        if id != "bambu" {
            return Ok(section);
        }
        let saved: Vec<crate::cert_pin::SavedPin> = current
            .bambu
            .iter()
            .flat_map(|section| section.printers.iter())
            .filter_map(|printer| {
                let pin = printer.pinned_cert_sha256.as_deref()?.trim();
                (!pin.is_empty()).then(|| (printer.host.clone(), printer.serial.clone(), pin.to_string()))
            })
            .collect();
        let Some(toml::Value::Array(printers)) = section.get_mut("printers") else {
            return Ok(section);
        };
        for printer in printers.iter_mut() {
            let Some(table) = printer.as_table_mut() else {
                continue;
            };
            let field = |key: &str| table.get(key).and_then(toml::Value::as_str).unwrap_or_default().to_string();
            let (host, serial) = (field("host"), field("serial"));
            let port = table
                .get("port")
                .and_then(toml::Value::as_integer)
                .and_then(|port| u16::try_from(port).ok())
                .unwrap_or(totem_adapter_bambu::DEFAULT_MQTT_TLS_PORT);
            let cidrs: Vec<String> = table
                .get("allowed_cidrs")
                .and_then(toml::Value::as_array)
                .map(|list| list.iter().filter_map(|cidr| cidr.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let pin = match crate::cert_pin::saved_pin(&saved, &host, &serial) {
                Some(pin) => pin.to_string(),
                None => self.certificates.learn(&host, port, &cidrs).await.map_err(|problem| {
                    tracing::debug!(host = %host, error = %problem, "could not learn the printer's certificate");
                    err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "device_unreachable",
                        format!(
                            "The hub could not reach the printer at {host} to save its certificate. Check that it is on, in LAN mode and on this network, then try again."
                        ),
                    )
                })?,
            };
            table.remove("tls_insecure");
            table.insert("pinned_cert_sha256".into(), toml::Value::String(pin));
        }
        Ok(section)
    }

    async fn apply(
        &self,
        books: &mut Books,
        spec: &Spec,
        values: &Validated,
        handles: &BTreeMap<String, String>,
        enabled: bool,
    ) -> AdminResult<IntegrationChangeResponse> {
        let id = static_id(spec.id).ok_or_else(unknown_integration)?;
        let current = self.runtime.config();
        let cidrs = local_cidrs(&current);
        let ctx = Self::section_context(&current, &cidrs);
        let section = catalog::build_section(id, values, handles, enabled, &ctx)
            .ok_or_else(|| internal("missing value for the section"))?;
        let section = self.pin_certificates(id, section, &current).await?;
        let contents = catalog::render_managed_file(id, section, &values.names);
        let fragment = managed::parse_managed(id, &contents, |_| None).map_err(internal)?;
        let candidate = managed::with_section(&managed::without_section(&current, id), id, fragment)
            .map_err(|problem| {
                tracing::debug!(error = %problem, "the new settings were refused");
                if Self::watch_only(&current) {
                    watch_only()
                } else {
                    err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_field",
                        "The hub could not use those settings. Check them and try again.",
                    )
                }
            })?;
        if enabled && Self::watch_only(&candidate) && crate::config::first_write_adapter_section(&candidate).is_some() {
            return Err(watch_only());
        }
        let kept = managed::write_file(&current.daemon.data_dir, id, &contents)
            .map_err(|problem| not_kept(&current.daemon.data_dir, problem))?;
        self.runtime.stop(id).await;
        // Whatever it mounted goes with it: a device the new settings leave out is not left
        // listed, and a turned-off integration lists nothing. The devices that stay (renamed
        // or not: a rename keeps a device's id) mount again with the same ids when it starts.
        self.runtime.retire_things(id);
        self.runtime.swap_config(candidate);
        books.managed.insert(
            id.to_string(),
            ManagedEntry {
                enabled,
                problem: None,
                names: values.names.clone(),
            },
        );
        let status = if enabled {
            self.runtime.spawn(id);
            self.runtime.first_status(id, FIRST_STATUS_WAIT).await
        } else {
            self.runtime.set_status(id, IntegrationState::Stopped, None);
            self.runtime.first_status(id, Duration::ZERO).await
        }
        .unwrap_or_else(|| IntegrationStatus::starting(id, crate::supervise::now_ms()));
        tracing::info!(
            "{} was {} from the app or the totem command",
            display_name(id),
            if enabled { "set up" } else { "turned off" }
        );
        Ok(IntegrationChangeResponse {
            integration: to_wire(&status),
            source: SettingsSource::App,
            kept: kept.map(|copy| {
                totem_adapter_config::kept::kept_sentence(
                    &managed::managed_file(&current.daemon.data_dir, id).display().to_string(),
                    &copy.display().to_string(),
                )
            }),
        })
    }

    /// Binds each kept secret to the address its device has now. A saved password or key
    /// follows its device through any change of its settings: a device given a new address
    /// on the home network keeps using it there, rather than failing on the old binding.
    /// Returns the entries as they were, to put back if the new settings are not used.
    fn rebind_secrets(
        &self,
        spec: &Spec,
        values: &Validated,
        handles: &BTreeMap<String, String>,
    ) -> AdminResult<Vec<SecretEntry>> {
        let mut before = Vec::new();
        let Some(vault) = self.vault() else {
            return Ok(before);
        };
        if spec.engine != Engine::Generic {
            return Ok(before);
        }
        for (key, handle) in handles.iter().filter(|(key, _)| !values.secrets.contains_key(*key)) {
            let Some(host) = catalog::secret_host(key, values) else {
                continue;
            };
            for (owner, name) in Self::secret_places(spec.id, key, handle) {
                let Ok(Some(entry)) = vault.get(&owner, &name) else {
                    continue;
                };
                if entry.metadata.allows_host(&host) {
                    continue;
                }
                let moved = SecretEntry::new(
                    owner,
                    name,
                    vec![host.clone()],
                    entry.metadata.kind.clone(),
                    entry.value.clone(),
                    entry.metadata.expires_at,
                );
                if let Err(problem) = vault.put(moved) {
                    self.restore_secrets(before);
                    return Err(not_kept(&self.vault_folder(), problem));
                }
                before.push(entry);
            }
        }
        Ok(before)
    }

    /// Puts back secrets as [`Self::rebind_secrets`] found them.
    fn restore_secrets(&self, before: Vec<SecretEntry>) {
        let Some(vault) = self.vault() else {
            return;
        };
        for entry in before {
            if let Err(problem) = vault.put(entry) {
                tracing::warn!("Could not put back a saved secret: {problem}");
            }
        }
    }

    /// Whether the secret saved at `key` under `handle` can be used: it is in the vault and,
    /// when its device has an address, it may be used there. A secret that cannot be used is
    /// never reported as saved, so the settings ask for it again.
    fn secret_usable(&self, id: &str, key: &str, handle: &str, host: Option<&str>) -> bool {
        let Some(vault) = self.vault() else {
            return true;
        };
        let places = Self::secret_places(id, key, handle);
        if places.is_empty() {
            return true;
        }
        places.into_iter().any(|(owner, name)| match vault.get(&owner, &name) {
            Ok(Some(entry)) => host.is_none_or(|host| entry.metadata.allows_host(host)),
            Ok(None) => false,
            // Unreadable now: say what the settings say rather than guess.
            Err(_) => true,
        })
    }

    /// Where the secret saved at `key` under `handle` is sealed.
    fn secret_places(id: &str, key: &str, handle: &str) -> Vec<(PrincipalId, String)> {
        let mut places: Vec<(PrincipalId, String)> = Vec::new();
        // A flat handle names no owner: the place it was sealed in follows from its key.
        match catalog::secret_target(id, key).filter(|target| target.handle == handle) {
            Some(target) => {
                if let Ok(owner) = PrincipalId::new(&target.owner) {
                    places.push((owner, target.name));
                }
            }
            None => {
                if let Ok(place) = totem_adapter_setup::parse_vault_handle(handle) {
                    places.push(place);
                }
            }
        }
        places
    }

    /// Deletes vault secrets the hub sealed that the new settings no longer use.
    fn forget_secrets(&self, id: &str, old: &BTreeMap<String, String>, keep: &BTreeMap<String, String>) {
        let Some(vault) = self.vault() else {
            return;
        };
        let kept: BTreeSet<&String> = keep.values().collect();
        for (key, handle) in old.iter().filter(|(_, handle)| !kept.contains(handle)) {
            let mut places = Self::secret_places(id, key, handle);
            // A Hue pairing also sealed the bridge's streaming key next to the app key.
            if id == "hue" {
                if let Some(stem) = handle.strip_suffix(".application_key") {
                    if let Ok(place) = totem_adapter_setup::parse_vault_handle(&format!("{stem}.client_key")) {
                        places.push(place);
                    }
                }
            }
            for (owner, name) in places {
                if let Err(problem) = vault.delete(&owner, &name) {
                    tracing::warn!(
                        "Could not delete a saved secret of {}: {problem}",
                        display_name(id)
                    );
                }
            }
        }
    }

    async fn form_add(&self, id: &str, request: AddIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        {
            let books = self.books.lock().await;
            if let Some(plugin) = self.plugin(&books, id) {
                let watch = Self::watch_only(&self.runtime.config());
                return crate::plugins::manage::add(&self.runtime, &plugin, request, watch).await;
            }
        }
        let (spec, _) = spec_or_404(id)?;
        let mut books = self.books.lock().await;
        let config = self.runtime.config();
        Self::check_addable(&books, &config, &spec)?;
        if spec.paired() {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_field",
                format!("{} is added by pairing. Start the pairing instead.", display_name(spec.id)),
            ));
        }
        let mut values = request.values;
        self.prefill(spec.id, &mut values, request.found_id.as_deref());
        let cidrs = local_cidrs(&config);
        let ports = offered_serial_ports(&config);
        let validated = catalog::validate_values(
            &spec,
            &values,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &catalog::FormContext { local_cidrs: &cidrs, serial_ports: &ports },
        )
        .map_err(field_error)?;
        if Self::needs_vault(&spec, &validated) && self.vault().is_none() {
            return Err(vault_off());
        }
        let handles = self.secret_handles(&spec, &validated, &BTreeMap::new())?;
        let result = self.apply(&mut books, &spec, &validated, &handles, true).await;
        if result.is_err() {
            self.forget_secrets(spec.id, &handles, &BTreeMap::new());
        }
        result
    }

    async fn change(&self, id: &str, request: ChangeIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        {
            let books = self.books.lock().await;
            if let Some(plugin) = self.plugin(&books, id) {
                let watch = Self::watch_only(&self.runtime.config());
                return crate::plugins::manage::change(&self.runtime, &plugin, request, watch).await;
            }
        }
        let (spec, id) = settings_spec(id)?;
        let mut books = self.books.lock().await;
        if managed::has_section(&books.base, id) {
            return Err(managed_by_config_file());
        }
        refuse_config_file(&spec)?;
        if !books.managed.contains_key(id) {
            return Err(not_added(id));
        }
        if self.pairing_active(id) {
            return Err(pairing_in_progress(id));
        }
        let config = self.runtime.config();
        let mut saved = catalog::values_from_config(id, &config).unwrap_or_default();
        let names = books.managed.get(id).map(|entry| entry.names.clone()).unwrap_or_default();
        catalog::with_typed_names(&mut saved, &names);
        let enabled = request.enabled.unwrap_or(saved.enabled || books.managed.get(id).is_some_and(|entry| entry.problem.is_some()));
        if enabled && Self::watch_only(&config) && spec.controls_devices {
            return Err(watch_only());
        }
        let submitted = request.values.unwrap_or_default();
        // Secrets to forget leave the saved ones before the form is checked, so a secret the
        // form needs is asked for again rather than silently kept.
        let mut saved_handles = saved.handles.clone();
        for key in &request.clear_secrets {
            if !saved.secrets.get(key).copied().unwrap_or(false) {
                return Err(err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_field",
                    "Nothing is saved there. The settings list each saved password and key.",
                )
                .with_field(key.clone()));
            }
            saved_handles.remove(key);
        }
        // A device keeps its id through any change of its settings, a rename included, so the
        // passwords and keys saved under that id stay saved: a change neither drops them nor
        // asks for them again.
        let saved_secrets: BTreeSet<String> = saved
            .secrets
            .iter()
            .filter(|(key, present)| **present && !request.clear_secrets.contains(key))
            .map(|(key, _)| key.clone())
            .collect();
        let cidrs = local_cidrs(&config);
        let ports = offered_serial_ports(&config);
        let validated = catalog::validate_values(
            &spec,
            &submitted,
            &saved.values,
            &saved_secrets,
            &catalog::FormContext { local_cidrs: &cidrs, serial_ports: &ports },
        )
        .map_err(field_error)?;
        if !validated.secrets.is_empty() && self.vault().is_none() {
            return Err(vault_off());
        }
        let handles = if submitted.is_empty() && request.clear_secrets.is_empty() {
            saved.handles.clone()
        } else {
            self.secret_handles(&spec, &validated, &saved_handles)?
        };
        let rebound = match self.rebind_secrets(&spec, &validated, &handles) {
            Ok(rebound) => rebound,
            Err(problem) => {
                self.forget_secrets(id, &handles, &saved.handles);
                return Err(problem);
            }
        };
        let response = match self.apply(&mut books, &spec, &validated, &handles, enabled).await {
            Ok(response) => response,
            Err(problem) => {
                // The saved settings still name the old secrets, bound as they were.
                self.restore_secrets(rebound);
                self.forget_secrets(id, &handles, &saved.handles);
                return Err(problem);
            }
        };
        self.forget_secrets(id, &saved.handles, &handles);
        Ok(response)
    }

    async fn remove(&self, id: &str) -> AdminResult<RemovedIntegrationResponse> {
        {
            let books = self.books.lock().await;
            if let Some(plugin) = self.plugin(&books, id) {
                return crate::plugins::manage::remove(&self.runtime, &plugin).await;
            }
        }
        let (_, id) = spec_or_404(id)?;
        let mut books = self.books.lock().await;
        if managed::has_section(&books.base, id) {
            return Err(managed_by_config_file());
        }
        if !books.managed.contains_key(id) {
            return Err(not_added(id));
        }
        self.cancel_pairings_for(id);
        let config = self.runtime.config();
        let saved = catalog::values_from_config(id, &config).unwrap_or_default();
        self.runtime.stop(id).await;
        let forgotten = self.runtime.unmount_things(id);
        self.forget_layout_of(id, &forgotten).await;
        managed::remove_file(&config.daemon.data_dir, id).map_err(|problem| not_kept(&config.daemon.data_dir, problem))?;
        self.forget_secrets(id, &saved.handles, &BTreeMap::new());
        self.forget_pairing_slots(id, &config);
        let pairing_files: Vec<std::path::PathBuf> = match id {
            "homekit" => vec![config.homekit_pairing_store()],
            "homekit_controller" => config
                .all_homekit_controllers()
                .iter()
                .map(|section| section.pairing_store_path.clone())
                .collect(),
            _ => Vec::new(),
        };
        for file in pairing_files {
            if let Err(problem) = std::fs::remove_file(&file) {
                if problem.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        "Could not delete the pairing file of {}: {}",
                        display_name(id),
                        crate::access::plain_io(&problem)
                    );
                }
            }
        }
        self.runtime.swap_config(managed::without_section(&config, id));
        books.managed.remove(id);
        self.runtime.forget(id).await;
        tracing::info!("{} was removed from the app or the totem command", display_name(id));
        Ok(RemovedIntegrationResponse {
            id: id.to_string(),
            removed: true,
        })
    }

    /// Deletes sealed HomeKit bridge or controller pairing slots in the vault when the
    /// corresponding integration is removed, so re-adding starts with a clean identity.
    fn forget_pairing_slots(&self, id: &str, config: &DaemonConfig) {
        let Some(vault) = self.vault() else {
            return;
        };
        let slots: Vec<(PrincipalId, SlotName)> = match id {
            "homekit" => {
                let Ok(owner) = PrincipalId::new("/adapters/homekit") else {
                    return;
                };
                let Ok(slot) = SlotName::parse(BRIDGE_PAIRINGS_SECRET_NAME) else {
                    return;
                };
                vec![(owner, slot)]
            }
            "homekit_controller" => {
                let Ok(owner) = PrincipalId::new("/adapters/homekit-controller") else {
                    return;
                };
                config
                    .all_homekit_controllers()
                    .iter()
                    .map(|section| {
                        (
                            owner.clone(),
                            crate::homekit_setup::controller_pairing_slot_name(&section.owned_prefix),
                        )
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        for (owner, slot) in slots {
            if let Err(problem) = vault.delete(&owner, slot.as_str()) {
                tracing::warn!(
                    "Could not delete the saved pairings of {}: {problem}",
                    display_name(id)
                );
            }
        }
    }

    /// Forgets the names and rooms the person gave the devices at `paths`, which belonged to
    /// the integration `id` being removed: added again later, its devices are called what is
    /// typed then. Undoing a removal is what backups are for.
    async fn forget_layout_of(&self, id: &str, paths: &[totem_core::Path]) {
        let Some(rooms) = self.rooms.get() else {
            return;
        };
        let forgotten: std::collections::BTreeSet<&str> = paths.iter().map(totem_core::Path::as_str).collect();
        let mut layout = match totem_server::RoomsStore::load(rooms.as_ref()).await {
            Ok(layout) => layout,
            Err(problem) => {
                tracing::warn!("Could not forget the rooms and names of {}'s devices: {problem}", display_name(id));
                return;
            }
        };
        let before = (layout.device_rooms.len(), layout.device_names.len());
        layout.device_rooms.retain(|path, _| !forgotten.contains(path.as_str()));
        layout.device_names.retain(|path, _| !forgotten.contains(path.as_str()));
        if before == (layout.device_rooms.len(), layout.device_names.len()) {
            return;
        }
        if let Err(problem) = totem_server::RoomsStore::save(rooms.as_ref(), layout, &root()).await {
            tracing::warn!("Could not forget the rooms and names of {}'s devices: {problem}", display_name(id));
        }
    }

    fn pairing_active(&self, id: &str) -> bool {
        self.pairings.lock().is_ok_and(|pairings| {
            pairings
                .values()
                .any(|session| session.integration == id && session.active() && session.expires_ms > crate::supervise::now_ms())
        })
    }

    fn cancel_pairings_for(&self, id: &str) {
        let flows: Vec<String> = self
            .pairings
            .lock()
            .map(|mut pairings| {
                pairings
                    .values_mut()
                    .filter(|session| session.integration == id && session.active())
                    .filter_map(|session| {
                        session.status = PairingState::Cancelled;
                        session.flow_id.take()
                    })
                    .collect()
            })
            .unwrap_or_default();
        for flow_id in flows {
            self.cancel_flow(flow_id);
        }
    }

    fn cancel_flow(&self, flow_id: String) {
        if let Ok(mut registry) = self.registry.lock() {
            let _ = registry.begin_step(
                &root(),
                &SetupFlowStepRequest {
                    flow_id,
                    action: StepAction::Cancel,
                    inputs: BTreeMap::new(),
                },
            );
        }
    }

    /// Starts a bridge's button pairing (Hue or Lutron) and moves it to the button step.
    fn link_flow(&self, spec: &Spec, values: &Validated) -> AdminResult<String> {
        let host = values.str("host").unwrap_or_default();
        let url_host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        let (kind, inputs) = match spec.engine {
            Engine::LutronLink => {
                // No certificate is asked for: the hub takes the one the bridge presents.
                let mut inputs = BTreeMap::new();
                inputs.insert("host".to_string(), json!(host));
                (SetupFlowKind::LutronCaseta, inputs)
            }
            _ => {
                let mut inputs = BTreeMap::new();
                inputs.insert("base_url".to_string(), json!(format!("https://{url_host}")));
                (SetupFlowKind::PhilipsHue, inputs)
            }
        };
        let mut registry = self.registry.lock().map_err(|_| internal("setup engine lock"))?;
        let started = registry.start(
            &root(),
            &SetupFlowStartRequest {
                flow_kind: Some(kind),
                candidate_fingerprint: None,
                label: Some(spec.id.to_string()),
            },
        );
        let flow_id = started
            .flow_id
            .clone()
            .ok_or_else(|| internal(started.error.clone().unwrap_or_default()))?;
        let step = registry.begin_step(
            &root(),
            &SetupFlowStepRequest {
                flow_id: flow_id.clone(),
                action: StepAction::Submit,
                inputs,
            },
        );
        match step_snapshot(spec, &step) {
            Ok(_) => Ok(flow_id),
            Err(problem) => {
                drop(registry);
                self.cancel_flow(flow_id);
                Err(problem)
            }
        }
    }

    async fn start_pairing(self: &Arc<Self>, id: &str, request: AddIntegrationRequest) -> AdminResult<PairingResponse> {
        let (spec, id) = spec_or_404(id)?;
        if !spec.paired() {
            // Everything else is a form: add it now and report the pairing as done.
            refuse_config_file(&spec)?;
            let added = self.form_add(id, request).await?;
            let pairing_id = new_pairing_id();
            let status = from_wire(&added.integration);
            let session = PairingSession {
                integration: id,
                status: PairingState::Done,
                flow_id: None,
                values: Validated::default(),
                expires_ms: crate::supervise::now_ms() + PAIRING_TTL_MS,
                error: None,
                done: Some(status),
            };
            let response = session.response(&pairing_id);
            self.store_pairing(pairing_id, session);
            return Ok(response);
        }
        let books = self.books.lock().await;
        let config = self.runtime.config();
        Self::check_addable(&books, &config, &spec)?;
        if self.pairing_active(id) {
            return Err(pairing_in_progress(id));
        }
        if self.vault().is_none() {
            return Err(vault_off());
        }
        let mut values = request.values;
        self.prefill(id, &mut values, request.found_id.as_deref());
        let cidrs = local_cidrs(&config);
        let validated = catalog::validate_values(
            &spec,
            &values,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &catalog::FormContext { local_cidrs: &cidrs, serial_ports: &[] },
        )
        .map_err(field_error)?;
        drop(books);
        let flow_id = self.link_flow(&spec, &validated)?;
        let pairing_id = new_pairing_id();
        let session = PairingSession {
            integration: id,
            status: PairingState::Waiting,
            flow_id: Some(flow_id),
            values: validated,
            expires_ms: crate::supervise::now_ms() + PAIRING_TTL_MS,
            error: None,
            done: None,
        };
        let response = session.response(&pairing_id);
        self.store_pairing(pairing_id, session);
        Ok(response)
    }

    fn store_pairing(&self, pairing_id: String, session: PairingSession) {
        if let Ok(mut pairings) = self.pairings.lock() {
            let now = crate::supervise::now_ms();
            pairings.retain(|_, session| session.expires_ms > now || session.status == PairingState::Pairing);
            pairings.insert(pairing_id, session);
        }
    }

    fn pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        let mut pairings = self.pairings.lock().map_err(|_| internal("pairing lock"))?;
        let now = crate::supervise::now_ms();
        let expired = pairings
            .get(pairing_id)
            .is_some_and(|session| session.expires_ms <= now && session.status != PairingState::Pairing);
        if expired {
            if let Some(flow_id) = pairings.remove(pairing_id).and_then(|session| session.flow_id) {
                drop(pairings);
                self.cancel_flow(flow_id);
            }
            return Err(pairing_not_found());
        }
        pairings
            .get(pairing_id)
            .map(|session| session.response(pairing_id))
            .ok_or_else(pairing_not_found)
    }

    fn continue_pairing(self: &Arc<Self>, pairing_id: &str, request: ContinuePairingRequest) -> AdminResult<PairingResponse> {
        let current = self.pairing(pairing_id)?;
        if let Some(key) = request.values.keys().next() {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_field",
                "That setting is not part of this step. Update the app and try again.",
            )
            .with_field(key.clone()));
        }
        match current.status {
            PairingState::Waiting => {}
            PairingState::Pairing => return Err(pairing_in_progress_any()),
            _ => return Ok(current),
        }
        let mut pairings = self.pairings.lock().map_err(|_| internal("pairing lock"))?;
        let session = pairings.get_mut(pairing_id).ok_or_else(pairing_not_found)?;
        let spec = catalog::spec(session.integration).ok_or_else(unknown_integration)?;
        let flow_id = session.flow_id.clone().ok_or_else(|| internal("pairing has no flow"))?;
        let mut inputs = BTreeMap::new();
        // Continue is the physical confirmation: the person pressed the button.
        let confirm = match spec.engine {
            Engine::LutronLink => "confirm_button_press",
            _ => "confirm_link_button",
        };
        inputs.insert(confirm.to_string(), Value::Bool(true));
        inputs.insert("replace_existing".to_string(), Value::Bool(true));
        let mut step = self
            .registry
            .lock()
            .map_err(|_| internal("setup engine lock"))?
            .begin_step(
                &root(),
                &SetupFlowStepRequest {
                    flow_id: flow_id.clone(),
                    action: StepAction::Submit,
                    inputs,
                },
            );
        let Some(invocation) = step.pairing.take() else {
            let problem = step_snapshot(&spec, &step).err();
            session.status = PairingState::Failed;
            session.error = Some(PairingProblem {
                code: "pairing_failed".into(),
                message: problem.map_or_else(
                    || pairing_words(spec.engine).1.to_string(),
                    |problem| problem.message,
                ),
            });
            return Ok(session.response(pairing_id));
        };
        session.status = PairingState::Pairing;
        session.error = None;
        let response = session.response(pairing_id);
        drop(pairings);
        let inner = Arc::clone(self);
        let pairing_id = pairing_id.to_string();
        tokio::spawn(async move {
            let outcome = execute_pairing(invocation.call, invocation.cancel_rx).await;
            let completed = inner
                .registry
                .lock()
                .map(|mut registry| registry.complete_pairing(&flow_id, outcome))
                .ok();
            inner.finish_pairing(&pairing_id, completed).await;
        });
        Ok(response)
    }

    async fn finish_pairing(&self, pairing_id: &str, completed: Option<StepResponse>) {
        let snapshot = completed.and_then(|response| response.snapshot);
        let (integration, values) = match self.pairings.lock() {
            Ok(pairings) => match pairings.get(pairing_id) {
                Some(session) if session.status == PairingState::Pairing => {
                    (session.integration, session.values.clone())
                }
                _ => return,
            },
            Err(_) => return,
        };
        let Some(spec) = catalog::spec(integration) else {
            return;
        };
        let outcome: Result<IntegrationStatus, PairingProblem> = match snapshot {
            Some(snapshot) if snapshot.status == SetupFlowStatus::Completed => {
                let mut handles = BTreeMap::new();
                for (suffix, key) in [
                    (".application_key", "application_key"),
                    (".leap_ca_pem", "ca_cert"),
                    (".leap_client_cert_pem", "client_cert"),
                    (".leap_client_key_pem", "client_key"),
                ] {
                    if let Some(handle) = snapshot.vault_handles.iter().find(|handle| handle.ends_with(suffix)) {
                        handles.insert(key.to_string(), handle.clone());
                    }
                }
                let mut books = self.books.lock().await;
                let config = self.runtime.config();
                match Self::check_addable(&books, &config, &spec) {
                    Err(problem) => Err(PairingProblem {
                        code: problem.code,
                        message: problem.message,
                    }),
                    Ok(()) => match self.apply(&mut books, &spec, &values, &handles, true).await {
                        Ok(added) => Ok(from_wire(&added.integration)),
                        Err(problem) => {
                            self.forget_secrets(integration, &handles, &BTreeMap::new());
                            Err(PairingProblem {
                                code: problem.code,
                                message: problem.message,
                            })
                        }
                    },
                }
            }
            Some(snapshot) if snapshot.status == SetupFlowStatus::Cancelled => return,
            Some(snapshot) => {
                let raw = snapshot.error.unwrap_or_default();
                tracing::debug!(error = %raw, "pairing did not finish");
                if missed_the_button(spec.engine, &raw) {
                    // Ready for another press: a fresh flow waiting on the button step.
                    match self.link_flow(&spec, &values) {
                        Ok(flow_id) => {
                            if let Ok(mut pairings) = self.pairings.lock() {
                                if let Some(session) = pairings.get_mut(pairing_id) {
                                    session.status = PairingState::Waiting;
                                    session.flow_id = Some(flow_id);
                                    session.error = Some(PairingProblem {
                                        code: "button_not_pressed".into(),
                                        message: pairing_words(spec.engine).0.into(),
                                    });
                                }
                            }
                            return;
                        }
                        Err(problem) => Err(PairingProblem {
                            code: problem.code,
                            message: problem.message,
                        }),
                    }
                } else {
                    Err(PairingProblem {
                        code: "pairing_failed".into(),
                        message: pairing_words(spec.engine).1.into(),
                    })
                }
            }
            None => Err(PairingProblem {
                code: "pairing_failed".into(),
                message: pairing_words(spec.engine).1.into(),
            }),
        };
        if let Ok(mut pairings) = self.pairings.lock() {
            if let Some(session) = pairings.get_mut(pairing_id) {
                session.flow_id = None;
                match outcome {
                    Ok(status) => {
                        session.status = PairingState::Done;
                        session.done = Some(status);
                        session.error = None;
                    }
                    Err(problem) => {
                        session.status = PairingState::Failed;
                        session.error = Some(problem);
                    }
                }
            }
        }
    }

    fn cancel_pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        let mut pairings = self.pairings.lock().map_err(|_| internal("pairing lock"))?;
        let session = pairings.get_mut(pairing_id).ok_or_else(pairing_not_found)?;
        let flow = if session.active() {
            session.status = PairingState::Cancelled;
            session.error = None;
            session.flow_id.take()
        } else {
            None
        };
        let response = session.response(pairing_id);
        drop(pairings);
        if let Some(flow_id) = flow {
            self.cancel_flow(flow_id);
        }
        Ok(response)
    }
}

fn pairing_in_progress(id: &str) -> AdminError {
    err(
        StatusCode::CONFLICT,
        "pairing_in_progress",
        format!("{} is being paired right now. Finish or cancel that first.", display_name(id)),
    )
}

fn pairing_in_progress_any() -> AdminError {
    err(
        StatusCode::CONFLICT,
        "pairing_in_progress",
        "The hub is pairing right now. Wait a moment, then check again.",
    )
}

fn from_wire(status: &totem_protocol::IntegrationStatus) -> IntegrationStatus {
    IntegrationStatus {
        id: status.id.clone(),
        name: status.name.clone(),
        state: match status.state {
            totem_protocol::IntegrationState::Running => IntegrationState::Running,
            totem_protocol::IntegrationState::Failed => IntegrationState::Failed,
            totem_protocol::IntegrationState::Retrying => IntegrationState::Retrying,
            totem_protocol::IntegrationState::Stopped => IntegrationState::Stopped,
            totem_protocol::IntegrationState::Starting | totem_protocol::IntegrationState::Unknown => {
                IntegrationState::Starting
            }
        },
        message: status.message.clone(),
        since_ms: status.since_ms,
        retry_at_ms: status.retry_at_ms,
    }
}

fn new_pairing_id() -> String {
    let simple = uuid::Uuid::now_v7().simple().to_string();
    format!("p_{}", &simple[simple.len() - 12..])
}

/// Reads a guided-setup answer: the snapshot, or the field error it carries.
fn step_snapshot(spec: &Spec, step: &StepResponse) -> AdminResult<totem_adapter_setup::SetupFlowSnapshot> {
    match &step.snapshot {
        Some(snapshot) => match (&snapshot.error, snapshot.status) {
            (Some(problem), _) => Err(flow_error(spec, problem)),
            (None, SetupFlowStatus::Failed | SetupFlowStatus::Cancelled) => {
                Err(flow_error(spec, ""))
            }
            (None, _) => Ok(snapshot.clone()),
        },
        None => Err(flow_error(spec, step.error.as_deref().unwrap_or_default())),
    }
}

#[async_trait]
impl IntegrationAdmin for HubIntegrationAdmin {
    async fn catalog(&self) -> AdminResult<CatalogResponse> {
        let books = self.inner.books.lock().await;
        let config = self.inner.runtime.config();
        let watch = Inner::watch_only(&config);
        let ports = offered_serial_ports(&config);
        let integrations = catalog::catalog_ids()
            .filter_map(catalog::spec)
            .map(|spec| {
                let state = if managed::has_section(&books.base, spec.id) {
                    CatalogState::AddedInConfigFile
                } else if books.managed.contains_key(spec.id) {
                    CatalogState::Added
                } else {
                    CatalogState::NotAdded
                };
                let blocked_reason = if !spec.addable() {
                    Some(spec.config_file_reason().to_string())
                } else if watch && spec.controls_devices {
                    Some(catalog::WATCH_ONLY_MESSAGE.to_string())
                } else {
                    None
                };
                CatalogEntry {
                    id: spec.id.to_string(),
                    name: display_name(spec.id).to_string(),
                    category: spec.category.to_string(),
                    summary: spec.summary.to_string(),
                    connection: spec.connection,
                    add: spec.add_method(),
                    state,
                    allowed: blocked_reason.is_none(),
                    blocked_reason,
                    fields: spec.fields.iter().map(|field| field.form_field_with(&ports)).collect(),
                    steps: spec.steps.iter().map(catalog::StepSpec::catalog_step).collect(),
                }
            })
            .collect::<Vec<CatalogEntry>>();
        // Installed plugins, each with the form its manifest derives. A plugin with the id of a
        // built-in device integration that is not set up takes its place.
        let plugins = self.inner.runtime.plugins();
        plugins.scan(&|id| managed::has_section(&books.base, id) || books.managed.contains_key(id));
        let installed = plugins.all();
        let mut integrations: Vec<CatalogEntry> = integrations
            .into_iter()
            .filter(|entry| !installed.iter().any(|plugin| plugin.id == entry.id))
            .collect();
        for plugin in installed {
            let state = if plugins.settings(plugin.id).is_some() {
                CatalogState::Added
            } else {
                CatalogState::NotAdded
            };
            integrations.push(crate::plugins::catalog_entry(&plugin, state, watch));
        }
        Ok(CatalogResponse { integrations })
    }

    async fn found(&self) -> AdminResult<FoundResponse> {
        let config = self.inner.runtime.config();
        let cidrs = local_cidrs(&config);
        let candidates = self
            .inner
            .registry
            .lock()
            .map(|mut registry| {
                let expired = self
                    .inner
                    .found
                    .lock()
                    .map(|mut cache| cache.expire(chrono::Utc::now()))
                    .unwrap_or_default();
                for fingerprint in expired {
                    registry.forget_candidate(&fingerprint);
                }
                registry
                    .list(&root(), &SetupFlowListRequest::default())
                    .discovered_candidates
            })
            .unwrap_or_default();
        let mut found: Vec<FoundItem> = candidates
            .iter()
            .filter_map(|candidate| found_item(candidate, &config, &cidrs))
            .collect();
        found.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms).then_with(|| a.found_id.cmp(&b.found_id)));
        found.dedup_by(|a, b| a.found_id == b.found_id);
        Ok(FoundResponse {
            found: one_per_device(found),
        })
    }

    async fn settings(&self, id: &str) -> AdminResult<IntegrationSettings> {
        {
            let books = self.inner.books.lock().await;
            if let Some(plugin) = self.inner.plugin(&books, id) {
                return crate::plugins::manage::settings(&self.inner.runtime, &plugin);
            }
        }
        let config = self.inner.runtime.config();
        // A part of the hub has no form: its settings are what totem.toml says, none here.
        if let Some(part) = hub_part(id) {
            let running = self
                .inner
                .runtime
                .first_status(part, Duration::ZERO)
                .await
                .is_some_and(|status| status.state != IntegrationState::Stopped);
            return Ok(IntegrationSettings {
                id: part.to_owned(),
                source: SettingsSource::ConfigFile,
                enabled: running,
                values: FieldValues::new(),
                secrets: BTreeMap::new(),
            });
        }
        let (spec, id) = spec_or_404(id)?;
        let books = self.inner.books.lock().await;
        let source = if managed::has_section(&books.base, id) {
            SettingsSource::ConfigFile
        } else if books.managed.contains_key(id) {
            SettingsSource::App
        } else if !spec.addable() {
            // Only totem.toml can set it up; when it is there, the hub runs it.
            let status = self.inner.runtime.first_status(id, Duration::ZERO).await;
            let Some(status) = status else {
                return Err(not_added(id));
            };
            return Ok(IntegrationSettings {
                id: id.to_string(),
                source: SettingsSource::ConfigFile,
                enabled: status.state != IntegrationState::Stopped,
                values: FieldValues::new(),
                secrets: BTreeMap::new(),
            });
        } else {
            return Err(not_added(id));
        };
        let mut saved = catalog::values_from_config(id, &config).unwrap_or_default();
        let names = books.managed.get(id).map(|entry| entry.names.clone()).unwrap_or_default();
        catalog::with_typed_names(&mut saved, &names);
        let enabled = match source {
            SettingsSource::ConfigFile => managed::section_enabled(&config, id),
            SettingsSource::App => saved.enabled,
        };
        let mut values: FieldValues = saved
            .values
            .into_iter()
            .filter(|(key, _)| spec.field(key).is_some_and(|field| field.kind != totem_protocol::FieldKind::Secret))
            .collect();
        // Every helper is listed, also those the form does not make (written in totem.toml):
        // read-only here, never sent back as settings to change.
        if id == "helpers" {
            values.extend(catalog::helpers_beyond_the_form(&config));
        }
        // A secret counts as saved only while it can be used: in the vault, and allowed at the
        // address its device has.
        let usable = |key: &str, host: Option<&str>| {
            saved.secrets.get(key).copied().unwrap_or(false)
                && saved
                    .handles
                    .get(key)
                    .is_none_or(|handle| self.inner.secret_usable(id, key, handle, host))
        };
        // The guided setups bind what they seal their own way; only the hub's own sealing is
        // checked against the address.
        let generic = spec.engine == Engine::Generic;
        let top_host = values.get("host").and_then(Value::as_str).filter(|_| generic);
        let mut secrets = BTreeMap::new();
        for field in spec.fields {
            match field.kind {
                totem_protocol::FieldKind::Secret => {
                    let saved = usable(field.key, top_host);
                    secrets.insert(field.key.to_string(), SecretState { saved });
                    // A user name kept sealed with this secret is saved exactly when it is.
                    if let catalog::Seal::WithUser(user) = field.seal {
                        secrets.insert(user.to_string(), SecretState { saved });
                    }
                }
                // One entry per secret of every listed device, by its id: `devices.kitchen.password`,
                // only for the secrets its type takes.
                totem_protocol::FieldKind::Group => {
                    let items = values.get(field.key).and_then(Value::as_array).cloned().unwrap_or_default();
                    for item in items.iter().filter_map(Value::as_object) {
                        let Some(device) = item
                            .get(catalog::ITEM_ID_KEY)
                            .or_else(|| item.get("name"))
                            .and_then(Value::as_str)
                        else {
                            continue;
                        };
                        let host = item.get("host").and_then(Value::as_str).filter(|_| generic);
                        for sub in field.items.iter().filter(|sub| sub.kind == totem_protocol::FieldKind::Secret) {
                            if !catalog::applies(sub, field, item) {
                                continue;
                            }
                            let key = format!("{}.{device}.{}", field.key, sub.key);
                            let saved = usable(&key, host);
                            secrets.insert(key, SecretState { saved });
                            if let catalog::Seal::WithUser(user) = sub.seal {
                                secrets.insert(format!("{}.{device}.{user}", field.key), SecretState { saved });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(IntegrationSettings {
            id: id.to_string(),
            source,
            enabled,
            values,
            secrets,
        })
    }

    async fn add(&self, id: &str, request: AddIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        self.inner.form_add(id, request).await
    }

    async fn change(&self, id: &str, request: ChangeIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        self.inner.change(id, request).await
    }

    async fn remove(&self, id: &str) -> AdminResult<RemovedIntegrationResponse> {
        self.inner.remove(id).await
    }

    async fn start_pairing(&self, id: &str, request: AddIntegrationRequest) -> AdminResult<PairingResponse> {
        self.inner.start_pairing(id, request).await
    }

    async fn pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        self.inner.pairing(pairing_id)
    }

    async fn continue_pairing(&self, pairing_id: &str, request: ContinuePairingRequest) -> AdminResult<PairingResponse> {
        self.inner.continue_pairing(pairing_id, request)
    }

    async fn cancel_pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        self.inner.cancel_pairing(pairing_id)
    }

    async fn homekit_pairing(&self) -> AdminResult<HomekitPairingResponse> {
        let config = self.inner.runtime.config();
        let Some(section) = config.homekit.as_ref().filter(|section| section.enabled) else {
            return Err(not_added("homekit"));
        };
        let configured = section.setup_code.trim().to_string();
        let code = if crate::config::is_vault_handle(&configured) {
            crate::runtime::resolve_config_secret(
                self.inner.runtime.vault(),
                "homekit.setup_code",
                "/adapters/homekit",
                &configured,
            )
            .map_err(internal)?
        } else {
            configured
        };
        let store = config.homekit_pairing_store();
        let vault = self.inner.runtime.vault().cloned();
        let details = tokio::task::spawn_blocking(move || {
            crate::homekit_setup::load_pairing_details(&store, &code, vault.as_ref())
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        Ok(HomekitPairingResponse {
            setup_code: details.setup_code,
            setup_uri: details.setup_uri.ok_or_else(|| internal("no setup link"))?,
            paired: details.paired,
            locked: details.locked,
        })
    }
}

/// Listens for `discovery.found@1` / `discovery.lost@1` and keeps the found table.
pub struct FoundWatcher {
    manifest: AdapterManifest,
    sink: FoundSink,
}

impl FoundWatcher {
    /// Builds the listener over `sink`.
    pub fn new(sink: FoundSink) -> Result<Self, CoreError> {
        let principal = PrincipalId::new(FOUND_WATCHER_PRINCIPAL)?;
        let discovery = TotemPath::new(DISCOVERY_PRINCIPAL)?;
        let discovery_glob = PathGlob::new(format!("{DISCOVERY_PRINCIPAL}/**"))?;
        let mut bus_grants = Vec::new();
        for schema in [discovery_found(), discovery_lost()] {
            for target in [
                GrantTarget::ExactPath(discovery.clone()),
                GrantTarget::PathGlob(discovery_glob.clone()),
            ] {
                bus_grants.push(
                    Grant::new(
                        principal.clone(),
                        BusAction::Receive,
                        target,
                        SchemaPattern::Exact(schema.clone()),
                        GrantEffect::Allow,
                        PrincipalId::root(),
                    )
                    .with_follow_new(true),
                );
            }
        }
        Ok(Self {
            manifest: AdapterManifest {
                name: "totem-integration-admin".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                principal,
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: TotemPath::new(FOUND_WATCHER_PRINCIPAL)?,
                is_policy_adapter: false,
                schemas_emitted: Vec::new(),
                schemas_accepted: Vec::new(),
                bus_grants,
                sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
            },
            sink,
        })
    }
}

#[async_trait]
impl Adapter for FoundWatcher {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        let trusted = PrincipalId::new(DISCOVERY_PRINCIPAL)?;
        let subscribe = |target: GrantTarget, schema| {
            ctx.subscribe_observer(
                RouteFilter::new(target, SchemaPattern::Exact(schema)).with_retained(true),
                DeliveryClass::Latest { capacity: 256 },
            )
        };
        let exact = GrantTarget::ExactPath(TotemPath::new(DISCOVERY_PRINCIPAL)?);
        let glob = GrantTarget::PathGlob(PathGlob::new(format!("{DISCOVERY_PRINCIPAL}/**"))?);
        let found_exact = subscribe(exact.clone(), discovery_found());
        let found_glob = subscribe(glob.clone(), discovery_found());
        let lost_exact = subscribe(exact, discovery_lost());
        let lost_glob = subscribe(glob, discovery_lost());
        loop {
            let delivery = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                maybe = found_exact.recv() => maybe,
                maybe = found_glob.recv() => maybe,
                maybe = lost_exact.recv() => maybe,
                maybe = lost_glob.recv() => maybe,
            };
            let Some(delivery) = delivery else {
                return Ok(());
            };
            let event = delivery.event;
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            if event.emitter != trusted {
                tracing::debug!(emitter = %event.emitter, "ignoring discovery from an untrusted part");
                continue;
            }
            if event.schema == discovery_found() {
                match serde_json::from_value::<DiscoveryFoundPayload>(event.payload) {
                    Ok(payload) => self.sink.found(&payload),
                    Err(problem) => tracing::debug!(error = %problem, "ignoring an unreadable discovery"),
                }
            } else if let Ok(payload) = serde_json::from_value::<DiscoveryLostPayload>(event.payload) {
                self.sink.lost(&payload);
            }
        }
    }
}

pub use totem_protocol::{
    ErrorLogSettingsRequest, ErrorLogSettingsResponse, ErrorLogsClearResponse, ErrorLogsQuery,
    ErrorLogsResponse,
};

/// Hub-side backing implementation of [`totem_server::ErrorLogAdmin`] over
/// [`crate::error_log::LocalErrorLogStore`].
pub(crate) struct HubErrorLogAdmin {
    store: Arc<crate::error_log::LocalErrorLogStore>,
}

impl HubErrorLogAdmin {
    /// Wraps `store` for the hub HTTP admin API.
    pub(crate) fn new(store: Arc<crate::error_log::LocalErrorLogStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl totem_server::ErrorLogAdmin for HubErrorLogAdmin {
    async fn read_recent(&self, limit: Option<usize>) -> AdminResult<ErrorLogsResponse> {
        let limit = limit.unwrap_or(crate::error_log::DEFAULT_READ_LIMIT);
        let store = Arc::clone(&self.store);
        let (snapshot, text) = tokio::task::spawn_blocking(move || {
            let snapshot = store.read_recent(limit)?;
            let text = crate::error_log::format_export_text(&snapshot, limit);
            Ok::<_, crate::error_log::ErrorLogError>((snapshot, text))
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;

        Ok(ErrorLogsResponse {
            enabled: snapshot.enabled,
            path: snapshot.path,
            bytes: snapshot.bytes,
            total_entries: snapshot.total_entries,
            entries: snapshot.entries,
            text,
        })
    }

    async fn set_enabled(&self, enabled: bool) -> AdminResult<ErrorLogSettingsResponse> {
        let store = Arc::clone(&self.store);
        let updated = tokio::task::spawn_blocking(move || store.set_enabled(enabled))
            .await
            .map_err(internal)?
            .map_err(|err| not_kept(self.store.logs_dir(), err))?;

        Ok(ErrorLogSettingsResponse { enabled: updated })
    }

    async fn clear(&self) -> AdminResult<ErrorLogsClearResponse> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.clear())
            .await
            .map_err(internal)?
            .map_err(|err| not_kept(self.store.logs_dir(), err))?;

        Ok(ErrorLogsClearResponse {
            cleared: true,
            bytes: 0,
        })
    }
}

/// Path for hub-side active Matter commissionable discovery.
pub const MATTER_DISCOVER_PATH: &str = "/v1/admin/matter/discover";

const MATTERC_SERVICE_LOWER: &str = "_matterc._udp.local";
const MATTERC_SUBTYPE_SUFFIX: &str = "._sub._matterc._udp.local";
const DEFAULT_MATTER_PORT: u16 = 5540;
const MDNS_PORT: u16 = 5353;
const MDNS_MULTICAST_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(224, 0, 0, 251);
const MDNS_MULTICAST_V6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_SRV: u16 = 33;
const DEFAULT_MATTER_DISCOVER_TIMEOUT_MS: u64 = 3_000;
const MIN_MATTER_DISCOVER_TIMEOUT_MS: u64 = 200;
const MAX_MATTER_DISCOVER_TIMEOUT_MS: u64 = 10_000;
const MAX_MATTER_DISCRIMINATOR: u16 = 4095;
const MAX_MDNS_INSTANCES: usize = 256;
const MAX_MDNS_HOSTS: usize = 256;
const MAX_MDNS_FOLLOWUP_QUERIES: usize = 64;
const MAX_MDNS_PACKETS: usize = 4096;

const BLOCKED_METADATA_V4: [std::net::Ipv4Addr; 3] = [
    std::net::Ipv4Addr::new(169, 254, 169, 254),
    std::net::Ipv4Addr::new(169, 254, 170, 2),
    std::net::Ipv4Addr::new(169, 254, 170, 23),
];
const BLOCKED_METADATA_V6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// State shared with the Matter commissionable discovery middleware.
#[derive(Clone)]
pub(crate) struct MatterDiscoverState {
    pub(crate) grants: Arc<totem_core::GrantTable>,
}

/// Query parameters for `GET /v1/admin/matter/discover`.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatterDiscoverQuery {
    /// Optional 12-bit Matter discriminator (`0..=4095`).
    pub discriminator: Option<u16>,
    /// Discovery listen window in milliseconds (default 3000, clamped 200..=10000).
    pub timeout_ms: Option<u64>,
}

/// One commissionable Matter node returned by `GET /v1/admin/matter/discover`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MatterDiscoveredNode {
    pub instance: String,
    pub host: String,
    pub addresses: Vec<String>,
    pub port: u16,
    pub discriminator: u16,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub commissioning_mode: u8,
    pub device_name: Option<String>,
}

/// Response body returned by `GET /v1/admin/matter/discover`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MatterDiscoverResponse {
    pub nodes: Vec<MatterDiscoveredNode>,
    pub warnings: Vec<String>,
}

fn api_error_response(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    (
        status,
        axum::Json(totem_protocol::ApiErrorResponse {
            code: code.to_string(),
            message: message.into(),
        }),
    )
        .into_response()
}

/// Middleware serving owner/admin-authenticated `GET /v1/admin/matter/discover`.
///
/// Runs inside `DaemonHttpAdapter` after `authorize_request` so root tokens and
/// durable principal tokens have already been translated into verified capability tokens.
pub(crate) async fn handle_matter_discover_middleware(
    axum::extract::State(state): axum::extract::State<MatterDiscoverState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{header, HeaderValue, Method};
    use axum::response::IntoResponse as _;

    if request.uri().path() != MATTER_DISCOVER_PATH {
        return next.run(request).await;
    }

    if request.method() != Method::GET {
        let mut response = api_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "That route does not accept this method.",
        );
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET"));
        return response;
    }

    let Some(raw_auth) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return api_error_response(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "This route needs an access token. Send it in the Authorization header as: Bearer <token>.",
        );
    };

    let Some(bearer) = raw_auth
        .strip_prefix("Bearer ")
        .or_else(|| raw_auth.strip_prefix("bearer "))
        .map(str::trim)
    else {
        return api_error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_authorization",
            "Send the access token in the Authorization header as: Bearer <token>.",
        );
    };

    let Ok(token) = totem_core::StreamCapabilityToken::decode_bearer(bearer) else {
        return api_error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "That access token is not valid. Check it, or sign in again.",
        );
    };

    if state.grants.verify_stream_token(&token).is_err() {
        return api_error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "That access token is not valid. Check it, or sign in again.",
        );
    }

    if !state.grants.acts_as_owner(&token.principal) {
        tracing::info!("refused a Matter discovery request from a non-admin token");
        return api_error_response(
            StatusCode::FORBIDDEN,
            "root_only",
            "Only the hub's owner or an admin can scan for Matter devices. Sign in as one, or ask the hub owner.",
        );
    }

    let query = match axum::extract::Query::<MatterDiscoverQuery>::try_from_uri(request.uri()) {
        Ok(axum::extract::Query(params)) => params,
        Err(rejection) => {
            return api_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                format!("Invalid query parameters: {rejection}"),
            );
        }
    };

    if let Some(discriminator) = query.discriminator {
        if discriminator > MAX_MATTER_DISCRIMINATOR {
            return api_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_discriminator",
                "Discriminator must be between 0 and 4095.",
            );
        }
    }

    let timeout_ms = query
        .timeout_ms
        .unwrap_or(DEFAULT_MATTER_DISCOVER_TIMEOUT_MS)
        .clamp(MIN_MATTER_DISCOVER_TIMEOUT_MS, MAX_MATTER_DISCOVER_TIMEOUT_MS);

    let response =
        discover_matter_commissionable(query.discriminator, Duration::from_millis(timeout_ms))
            .await;
    (StatusCode::OK, axum::Json(response)).into_response()
}

fn push_unique_warning(warnings: &mut Vec<String>, message: String) {
    if !warnings.contains(&message) {
        warnings.push(message);
    }
}

fn is_allowed_matter_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !BLOCKED_METADATA_V4.contains(&v4)
                && (v4.is_loopback() || v4.is_private() || v4.is_link_local())
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_matter_local_ip(std::net::IpAddr::V4(mapped));
            }
            if v6 == BLOCKED_METADATA_V6 {
                return false;
            }
            if v6.is_loopback() {
                return true;
            }
            let first = v6.segments()[0];
            let is_link_local = (first & 0xffc0) == 0xfe80;
            let is_ula = (first & 0xfe00) == 0xfc00;
            is_link_local || is_ula
        }
    }
}

fn matter_address_priority(ip: std::net::IpAddr) -> u8 {
    match ip {
        std::net::IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => 0,
        std::net::IpAddr::V4(v4) if v4.is_private() => 1,
        std::net::IpAddr::V4(v4) if v4.is_loopback() => 2,
        std::net::IpAddr::V6(v6) if v6.is_loopback() => 3,
        std::net::IpAddr::V4(v4) if v4.is_link_local() => 4,
        std::net::IpAddr::V6(_) => 5,
        std::net::IpAddr::V4(_) => 6,
    }
}

/// Builds a standard RFC 6762 DNS-SD query for `qname` and `qtype`.
pub fn build_matter_mdns_query(qname: &str, qtype: u16, unicast_response: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in qname.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    let qclass: u16 = if unicast_response { 0x8001 } else { 0x0001 };
    pkt.extend_from_slice(&qclass.to_be_bytes());
    pkt
}

#[derive(Debug, Default)]
struct PendingMatterService {
    port: Option<u16>,
    target_host: Option<String>,
    txt_entries: Vec<(String, String)>,
    has_txt: bool,
}

/// Stateful accumulator merging `_matterc._udp` PTR, SRV, TXT, A, and AAAA records across packets.
#[derive(Debug, Default)]
pub struct MatterMdnsAccumulator {
    instances: BTreeSet<String>,
    services: BTreeMap<String, PendingMatterService>,
    host_ips: BTreeMap<String, BTreeSet<std::net::IpAddr>>,
}

impl MatterMdnsAccumulator {
    /// Creates an empty accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses one raw mDNS UDP datagram and merges any `_matterc._udp` records into state.
    pub fn feed_packet(&mut self, packet: &[u8]) {
        if packet.len() < 12 {
            return;
        }
        let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
        let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
        let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;

        let mut pos = 12usize;
        for _ in 0..qdcount {
            let Some((_, next)) = read_dns_name(packet, pos) else {
                return;
            };
            if next.saturating_add(4) > packet.len() {
                return;
            }
            pos = next + 4;
        }

        let instance_suffix = format!(".{MATTERC_SERVICE_LOWER}");
        let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
        for _ in 0..total_rrs {
            let Some((raw_name, next)) = read_dns_name(packet, pos) else {
                return;
            };
            if next.saturating_add(10) > packet.len() {
                return;
            }
            let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
            let ttl = u32::from_be_bytes([
                packet[next + 4],
                packet[next + 5],
                packet[next + 6],
                packet[next + 7],
            ]);
            let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
            let rdata_start = next + 10;
            let rdata_end = rdata_start.saturating_add(rdlen);
            if rdata_end > packet.len() {
                return;
            }
            pos = rdata_end;

            if ttl == 0 {
                continue;
            }

            let norm_name = normalize_dns_name(&raw_name);
            match rtype {
                DNS_TYPE_PTR => {
                    if norm_name == MATTERC_SERVICE_LOWER
                        || norm_name.ends_with(MATTERC_SUBTYPE_SUFFIX)
                    {
                        if let Some((target, _)) = read_dns_name(packet, rdata_start) {
                            let norm_target = normalize_dns_name(&target);
                            if norm_target.ends_with(&instance_suffix)
                                && !norm_target.ends_with(MATTERC_SUBTYPE_SUFFIX)
                                && (self.instances.contains(&norm_target)
                                    || self.instances.len() < MAX_MDNS_INSTANCES)
                            {
                                self.instances.insert(norm_target.clone());
                                self.services.entry(norm_target).or_default();
                            }
                        }
                    }
                }
                DNS_TYPE_SRV => {
                    if norm_name.ends_with(&instance_suffix)
                        && !norm_name.ends_with(MATTERC_SUBTYPE_SUFFIX)
                        && rdlen >= 6
                        && (self.instances.contains(&norm_name)
                            || self.instances.len() < MAX_MDNS_INSTANCES)
                    {
                        let port =
                            u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
                        if let Some((target, _)) = read_dns_name(packet, rdata_start + 6) {
                            self.instances.insert(norm_name.clone());
                            let svc = self.services.entry(norm_name).or_default();
                            svc.port = Some(port);
                            svc.target_host = Some(normalize_dns_name(&target));
                        }
                    }
                }
                DNS_TYPE_TXT => {
                    if norm_name.ends_with(&instance_suffix)
                        && !norm_name.ends_with(MATTERC_SUBTYPE_SUFFIX)
                        && (self.instances.contains(&norm_name)
                            || self.instances.len() < MAX_MDNS_INSTANCES)
                    {
                        let entries = parse_txt_rdata(&packet[rdata_start..rdata_end]);
                        self.instances.insert(norm_name.clone());
                        let svc = self.services.entry(norm_name).or_default();
                        svc.txt_entries = entries;
                        svc.has_txt = true;
                    }
                }
                DNS_TYPE_A if rdlen == 4 => {
                    let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        packet[rdata_start],
                        packet[rdata_start + 1],
                        packet[rdata_start + 2],
                        packet[rdata_start + 3],
                    ));
                    if is_allowed_matter_local_ip(ip)
                        && (self.host_ips.contains_key(&norm_name)
                            || self.host_ips.len() < MAX_MDNS_HOSTS)
                    {
                        self.host_ips.entry(norm_name).or_default().insert(ip);
                    }
                }
                DNS_TYPE_AAAA if rdlen == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                    let raw = std::net::Ipv6Addr::from(octets);
                    let normalized = match raw.to_ipv4_mapped() {
                        Some(v4) => std::net::IpAddr::V4(v4),
                        None => std::net::IpAddr::V6(raw),
                    };
                    if is_allowed_matter_local_ip(normalized)
                        && (self.host_ips.contains_key(&norm_name)
                            || self.host_ips.len() < MAX_MDNS_HOSTS)
                    {
                        self.host_ips
                            .entry(norm_name)
                            .or_default()
                            .insert(normalized);
                    }
                }
                _ => {}
            }
        }
    }

    fn unresolved_instances(&self) -> Vec<String> {
        self.instances
            .iter()
            .filter(|name| {
                self.services
                    .get(*name)
                    .is_none_or(|s| s.target_host.is_none() || !s.has_txt)
            })
            .cloned()
            .collect()
    }

    fn unresolved_hosts(&self) -> Vec<String> {
        self.services
            .values()
            .filter_map(|s| s.target_host.as_ref())
            .filter(|host| self.host_ips.get(*host).is_none_or(BTreeSet::is_empty))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Produces resolved `_matterc._udp` nodes matching the optional `discriminator` filter.
    pub fn nodes(&self, discriminator_filter: Option<u16>) -> Vec<MatterDiscoveredNode> {
        let mut out = Vec::new();
        for (instance, svc) in &self.services {
            if !svc.has_txt {
                continue;
            }
            let Ok(txt) = totem_matter::discovery::CommissionableTxt::parse(
                svc.txt_entries
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            ) else {
                continue;
            };
            let discriminator = txt.discriminator.get();
            if discriminator_filter.is_some_and(|want| want != discriminator) {
                continue;
            }

            let mut ips: Vec<std::net::IpAddr> = svc
                .target_host
                .as_ref()
                .and_then(|host| self.host_ips.get(host))
                .map(|set| set.iter().copied().collect())
                .unwrap_or_default();
            ips.sort_by_key(|ip| (matter_address_priority(*ip), ip.to_string()));
            ips.dedup();
            let addresses = ips.into_iter().map(|ip| ip.to_string()).collect();

            let port = svc
                .port
                .filter(|&p| p != 0)
                .unwrap_or(DEFAULT_MATTER_PORT);
            let commissioning_mode = match txt.commissioning_mode {
                totem_matter::discovery::CommissioningMode::Disabled => 0,
                totem_matter::discovery::CommissioningMode::Basic => 1,
                totem_matter::discovery::CommissioningMode::Enhanced => 2,
            };
            let vendor_id = txt.vendor_product.map(|vp| vp.vendor_id.get());
            let product_id = txt
                .vendor_product
                .and_then(|vp| vp.product_id.map(|p| p.get()));
            let device_name = txt.device_name.map(|n| n.as_str().to_string());

            out.push(MatterDiscoveredNode {
                instance: instance.clone(),
                host: svc.target_host.clone().unwrap_or_default(),
                addresses,
                port,
                discriminator,
                vendor_id,
                product_id,
                commissioning_mode,
                device_name,
            });
        }
        out.sort_by(|a, b| {
            (a.discriminator, a.instance.as_str()).cmp(&(b.discriminator, b.instance.as_str()))
        });
        out
    }
}

fn normalize_dns_name(raw: &str) -> String {
    raw.trim_end_matches('.').to_ascii_lowercase()
}

fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next_after_name: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            let end = next_after_name.unwrap_or(pos + 1);
            return Some((labels.join("."), end));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() || jumps >= 32 {
                return None;
            }
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(packet[pos + 1]);
            if ptr >= packet.len() {
                return None;
            }
            if next_after_name.is_none() {
                next_after_name = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = usize::from(len);
        let label_start = pos + 1;
        let label_end = label_start.checked_add(label_len)?;
        if label_end > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[label_start..label_end]).ok()?;
        labels.push(label.to_string());
        pos = label_end;
    }
}

fn parse_txt_rdata(rdata: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        let end = pos.saturating_add(len);
        if end > rdata.len() {
            break;
        }
        if let Ok(entry) = std::str::from_utf8(&rdata[pos..end]) {
            if let Some((k, v)) = entry.split_once('=') {
                out.push((k.to_string(), v.to_string()));
            }
        }
        pos = end;
    }
    out
}

fn active_ipv6_interfaces(warnings: &mut Vec<String>) -> Vec<(u32, String)> {
    let ifaces = match if_addrs::get_if_addrs() {
        Ok(list) => list,
        Err(err) => {
            push_unique_warning(
                warnings,
                format!("Could not enumerate network interfaces for IPv6 mDNS: {err}"),
            );
            return Vec::new();
        }
    };
    let mut by_scope: BTreeMap<u32, String> = BTreeMap::new();
    for iface in ifaces {
        if iface.is_loopback() || !iface.is_oper_up() {
            continue;
        }
        if !matches!(iface.addr, if_addrs::IfAddr::V6(_)) {
            continue;
        }
        if let Some(scope_id) = iface.index.filter(|&id| id != 0) {
            by_scope.entry(scope_id).or_insert(iface.name);
        }
    }
    by_scope.into_iter().collect()
}

async fn send_matter_mdns_query(
    sock_v4: Option<&tokio::net::UdpSocket>,
    sock_v6: Option<&tokio::net::UdpSocket>,
    v6_interfaces: &[(u32, String)],
    qname: &str,
    qtype: u16,
    warnings: &mut Vec<String>,
) {
    let pkt = build_matter_mdns_query(qname, qtype, true);
    if let Some(s4) = sock_v4 {
        let target_v4 = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            MDNS_MULTICAST_V4,
            MDNS_PORT,
        ));
        if let Err(err) = s4.send_to(&pkt, target_v4).await {
            push_unique_warning(
                warnings,
                format!("IPv4 mDNS query to {target_v4} failed: {err}"),
            );
        }
    }
    if let Some(s6) = sock_v6 {
        for (scope_id, iface_name) in v6_interfaces {
            let target_v6 = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                MDNS_MULTICAST_V6,
                MDNS_PORT,
                0,
                *scope_id,
            ));
            if let Err(err) = s6.send_to(&pkt, target_v6).await {
                push_unique_warning(
                    warnings,
                    format!(
                        "IPv6 mDNS query on interface {iface_name} (scope {scope_id}) failed: {err}"
                    ),
                );
            }
        }
    }
}

/// Runs bounded active `_matterc._udp.local.` mDNS discovery over IPv4 multicast and each
/// active non-loopback IPv6 interface with its real `sin6_scope_id`.
pub async fn discover_matter_commissionable(
    discriminator: Option<u16>,
    timeout: Duration,
) -> MatterDiscoverResponse {
    let mut warnings = Vec::new();

    let mut sock_v4 = match tokio::net::UdpSocket::bind(std::net::SocketAddr::V4(
        std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0),
    ))
    .await
    {
        Ok(sock) => Some(sock),
        Err(err) => {
            push_unique_warning(
                &mut warnings,
                format!("Could not bind IPv4 UDP socket for Matter mDNS discovery: {err}"),
            );
            None
        }
    };

    let mut sock_v6 = match tokio::net::UdpSocket::bind(std::net::SocketAddr::V6(
        std::net::SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, 0, 0, 0),
    ))
    .await
    {
        Ok(sock) => Some(sock),
        Err(err) => {
            push_unique_warning(
                &mut warnings,
                format!("Could not bind IPv6 UDP socket for Matter mDNS discovery: {err}"),
            );
            None
        }
    };

    if sock_v4.is_none() && sock_v6.is_none() {
        return MatterDiscoverResponse {
            nodes: Vec::new(),
            warnings,
        };
    }

    let v6_interfaces = if sock_v6.is_some() {
        active_ipv6_interfaces(&mut warnings)
    } else {
        Vec::new()
    };

    send_matter_mdns_query(
        sock_v4.as_ref(),
        sock_v6.as_ref(),
        &v6_interfaces,
        MATTERC_SERVICE_LOWER,
        DNS_TYPE_PTR,
        &mut warnings,
    )
    .await;

    let subtype_qname = discriminator.map(|d| format!("_L{d}{MATTERC_SUBTYPE_SUFFIX}"));
    if let Some(ref sub) = subtype_qname {
        send_matter_mdns_query(
            sock_v4.as_ref(),
            sock_v6.as_ref(),
            &v6_interfaces,
            sub,
            DNS_TYPE_PTR,
            &mut warnings,
        )
        .await;
    }

    let mut acc = MatterMdnsAccumulator::new();
    let mut queried_instances: BTreeSet<String> = BTreeSet::new();
    let mut queried_hosts: BTreeSet<String> = BTreeSet::new();
    let mut buf4 = vec![0u8; 4096];
    let mut buf6 = vec![0u8; 4096];
    let mut packets_seen = 0usize;

    let start = tokio::time::Instant::now();
    let deadline = start + timeout;
    let deadline_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline_sleep);

    let mut requery_armed = timeout >= Duration::from_millis(800);
    let requery_sleep = tokio::time::sleep_until(start + timeout / 2);
    tokio::pin!(requery_sleep);

    loop {
        if (sock_v4.is_none() && sock_v6.is_none()) || packets_seen >= MAX_MDNS_PACKETS {
            break;
        }

        let received_len = tokio::select! {
            _ = &mut deadline_sleep => break,
            _ = &mut requery_sleep, if requery_armed => {
                requery_armed = false;
                send_matter_mdns_query(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &v6_interfaces,
                    MATTERC_SERVICE_LOWER,
                    DNS_TYPE_PTR,
                    &mut warnings,
                ).await;
                if let Some(ref sub) = subtype_qname {
                    send_matter_mdns_query(
                        sock_v4.as_ref(),
                        sock_v6.as_ref(),
                        &v6_interfaces,
                        sub,
                        DNS_TYPE_PTR,
                        &mut warnings,
                    ).await;
                }
                continue;
            }
            res = async {
                match sock_v4.as_ref() {
                    Some(s) => s.recv_from(&mut buf4).await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok((len, _)) => Some((true, len)),
                    Err(err) => {
                        push_unique_warning(
                            &mut warnings,
                            format!("IPv4 mDNS receive failed: {err}"),
                        );
                        sock_v4 = None;
                        None
                    }
                }
            }
            res = async {
                match sock_v6.as_ref() {
                    Some(s) => s.recv_from(&mut buf6).await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok((len, _)) => Some((false, len)),
                    Err(err) => {
                        push_unique_warning(
                            &mut warnings,
                            format!("IPv6 mDNS receive failed: {err}"),
                        );
                        sock_v6 = None;
                        None
                    }
                }
            }
        };

        let Some((is_v4, len)) = received_len else {
            continue;
        };
        packets_seen += 1;
        let slice = if is_v4 { &buf4[..len] } else { &buf6[..len] };
        acc.feed_packet(slice);

        for inst in acc.unresolved_instances() {
            if queried_instances.len() >= MAX_MDNS_FOLLOWUP_QUERIES {
                break;
            }
            if queried_instances.insert(inst.clone()) {
                send_matter_mdns_query(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &v6_interfaces,
                    &inst,
                    DNS_TYPE_SRV,
                    &mut warnings,
                )
                .await;
                send_matter_mdns_query(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &v6_interfaces,
                    &inst,
                    DNS_TYPE_TXT,
                    &mut warnings,
                )
                .await;
            }
        }

        for host in acc.unresolved_hosts() {
            if queried_hosts.len() >= MAX_MDNS_FOLLOWUP_QUERIES {
                break;
            }
            if queried_hosts.insert(host.clone()) {
                send_matter_mdns_query(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &v6_interfaces,
                    &host,
                    DNS_TYPE_A,
                    &mut warnings,
                )
                .await;
                send_matter_mdns_query(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &v6_interfaces,
                    &host,
                    DNS_TYPE_AAAA,
                    &mut warnings,
                )
                .await;
            }
        }
    }

    MatterDiscoverResponse {
        nodes: acc.nodes(discriminator),
        warnings,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_password_without_a_user_name_says_a_password_needs_one() {
        let spec = crate::catalog::spec("mqtt").expect("mqtt");
        let refused = super::flow_error(&spec, "username: a username is required when a password is supplied");
        assert_eq!(refused.field.as_deref(), Some("username"));
        assert_eq!(
            refused.message,
            "A password needs a user name. Give the user name too, or leave the password out."
        );
    }

    #[test]
    fn a_part_of_the_hub_has_no_settings_rather_than_being_unknown() {
        let refused = super::settings_spec("discovery").expect_err("no settings");
        assert_eq!(refused.code, "no_settings");
        assert_eq!(refused.message, "Device discovery is part of the hub and has no settings to change.");
        let unknown = super::settings_spec("toaster").expect_err("unknown");
        assert_eq!(unknown.code, "unknown_integration");
        assert!(super::settings_spec("helpers").is_ok());
    }

    use super::*;
    use chrono::Utc;

    fn config() -> DaemonConfig {
        DaemonConfig::from_toml_str_with_env(
            "[daemon]\ndata_dir = \"/tmp/t\"\nstate_db = \"/tmp/t/state.db\"\n\
             [mqtt]\nenabled = true\nhost = \"192.168.1.20\"\n",
            |_| None,
        )
        .unwrap()
    }

    fn candidate(kind: SetupFlowKind, name: &str, addresses: &[&str]) -> DiscoveredFlowCandidate {
        DiscoveredFlowCandidate {
            fingerprint: format!("fp-{name}"),
            flow_kind: kind,
            adapter_id: "x".into(),
            display_name: "Rule name".into(),
            instance_name: name.into(),
            advertised_name: Some(name.into()),
            model: None,
            host: None,
            addresses: addresses.iter().map(|a| (*a).to_string()).collect(),
            port: Some(1883),
            suggested_endpoint: None,
            unverified: true,
            discovered_at: Utc::now(),
        }
    }

    fn item(integration: &str, address: &str, name: &str, model: Option<&str>) -> FoundItem {
        FoundItem {
            found_id: format!("f-{integration}-{name}"),
            integration: integration.into(),
            name: name.into(),
            model: model.map(str::to_string),
            address: address.into(),
            values: FieldValues::new(),
            already_added: false,
            last_seen_ms: 0,
        }
    }

    #[test]
    fn each_physical_device_is_found_once() {
        let listed = one_per_device(vec![
            // A bridge that also announces HomeKit and Matter is listed for its own integration.
            item("hue", "192.168.1.10", "Hall bridge", None),
            item("homekit_controller", "192.168.1.10", "Hall bridge", Some("BSB002")),
            item("matter", "192.168.1.10", "Matter", None),
            // An accessory seen over both accessory protocols is listed once.
            item("matter", "192.168.1.11", "Matter", None),
            item("homekit_controller", "192.168.1.11", "Porch light", Some("Lantern")),
            // Two announcements of one ESPHome node merge, keeping the model.
            item("esphome", "192.168.1.12", "Garage sensor", None),
            item("esphome", "192.168.1.12", "Garage sensor", Some("esp32")),
            // A home server running two services keeps both.
            item("mqtt", "192.168.1.13", "MQTT", None),
            item("ha_bridge", "192.168.1.13", "Home Assistant", None),
        ]);
        let summary: Vec<(&str, &str, Option<&str>)> = listed
            .iter()
            .map(|found| (found.integration.as_str(), found.address.as_str(), found.model.as_deref()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("hue", "192.168.1.10", None),
                ("homekit_controller", "192.168.1.11", Some("Lantern")),
                ("esphome", "192.168.1.12", Some("esp32")),
                ("mqtt", "192.168.1.13", None),
                ("ha_bridge", "192.168.1.13", None),
            ]
        );
    }

    #[test]
    fn a_found_device_reads_as_its_own_name_and_model_not_the_matching_rule() {
        let config = config();
        let cidrs = default_local_cidrs();
        let mut accessory = candidate(SetupFlowKind::HomeKitController, "Porch\u{202E} light", &["192.168.1.30"]);
        accessory.display_name = "HomeKit Accessory Protocol".into();
        accessory.model = Some("Lantern\u{7} 2".into());
        let found = found_item(&accessory, &config, &cidrs).unwrap();
        assert_eq!(found.name, "Porch light");
        assert_eq!(found.model.as_deref(), Some("Lantern 2"));

        let mut node = candidate(SetupFlowKind::MatterSidecar, "", &["192.168.1.31"]);
        node.display_name = "Matter Operational Node".into();
        node.advertised_name = None;
        let found = found_item(&node, &config, &cidrs).unwrap();
        assert_eq!(found.name, display_name("matter"));
        assert_ne!(found.name, "Matter Operational Node");
    }

    #[test]
    fn matter_operational_and_commissionable_port_5540_candidates_are_not_offered_as_sidecar() {
        let config = config();
        let cidrs = default_local_cidrs();

        let mut operational = candidate(
            SetupFlowKind::MatterSidecar,
            "0123456789ABCDEF-00000000000000A1._matter._tcp.local",
            &["192.168.1.31"],
        );
        operational.port = Some(5540);
        assert!(
            found_item(&operational, &config, &cidrs).is_none(),
            "_matter._tcp operational node must not be offered as a Matter sidecar"
        );

        let mut commissionable = candidate(
            SetupFlowKind::MatterSidecar,
            "3840._matterc._udp.local",
            &["192.168.1.32"],
        );
        commissionable.port = Some(5540);
        assert!(
            found_item(&commissionable, &config, &cidrs).is_none(),
            "_matterc._udp commissionable device must not be offered as a Matter sidecar"
        );

        let mut bare_device_port = candidate(
            SetupFlowKind::MatterSidecar,
            "Matter Lamp",
            &["192.168.1.33"],
        );
        bare_device_port.port = Some(5540);
        assert!(
            found_item(&bare_device_port, &config, &cidrs).is_none(),
            "port 5540 Matter device must not be offered as a Matter sidecar"
        );
    }

    #[test]
    fn found_items_are_local_cleaned_and_joined_to_the_config() {
        let config = config();
        let cidrs = default_local_cidrs();
        let item = found_item(
            &candidate(SetupFlowKind::MqttBroker, "Broker\u{7}\nIn Hall", &["fe80::1", "192.168.1.20"]),
            &config,
            &cidrs,
        )
        .unwrap();
        assert_eq!(item.integration, "mqtt");
        assert_eq!(item.name, "Broker In Hall");
        assert_eq!(item.address, "192.168.1.20");
        assert!(item.already_added);
        assert_eq!(item.values["host"], json!("192.168.1.20"));
        assert_eq!(item.values["port"], json!(1883));
        assert!(item.found_id.starts_with("f-") && item.found_id.len() == 10);

        // An announcement pointing outside the home network is dropped, not prefilled.
        for address in ["203.0.113.9", "169.254.169.254", "evil.example.com"] {
            assert!(found_item(&candidate(SetupFlowKind::PhilipsHue, "Hue", &[address]), &config, &cidrs).is_none(), "{address}");
        }
        let hue = found_item(&candidate(SetupFlowKind::PhilipsHue, "", &["192.168.1.10"]), &config, &cidrs).unwrap();
        assert_eq!(hue.name, "Philips Hue");
        assert!(!hue.values.contains_key("port"), "Hue has no port field");
        assert!(!hue.already_added);
    }

    #[test]
    fn setup_errors_map_to_app_fields_without_internal_words() {
        let mqtt = catalog::spec("mqtt").unwrap();
        let host = flow_error(&mqtt, "host: '203.0.113.1' is not a local address, localhost or a .local name");
        assert_eq!((host.code.as_str(), host.field.as_deref()), ("host_not_local", Some("host")));
        let password = flow_error(&mqtt, "password: must not contain control characters");
        assert_eq!(password.field.as_deref(), Some("password"));
        assert_eq!(password.message, "Check the password and try again.");
        let other = flow_error(&mqtt, "invalid_flow_state: something");
        assert_eq!(other.field, None);
        assert_eq!(flow_error(&mqtt, totem_adapter_setup::VAULT_UNAVAILABLE).code, "vault_off");
        for error in [host, password, other] {
            for word in ["flow", "vault_", "adapter", "secret://"] {
                assert!(!error.message.contains(word), "{}", error.message);
            }
        }
    }

    #[test]
    fn pairing_ids_and_found_ids_are_short_and_stable() {
        assert_eq!(found_id("abc"), found_id("abc"));
        assert_ne!(found_id("abc"), found_id("abd"));
        let id = new_pairing_id();
        assert!(id.starts_with("p_") && id.len() == 14);
    }

    fn push_dns_name(buf: &mut Vec<u8>, name: &str) {
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
    }

    fn push_dns_rr(buf: &mut Vec<u8>, name: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
        push_dns_name(buf, name);
        buf.extend_from_slice(&rtype.to_be_bytes());
        buf.extend_from_slice(&0x0001u16.to_be_bytes());
        buf.extend_from_slice(&ttl.to_be_bytes());
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(rdata);
    }

    struct MattercPacketFixture<'a> {
        ptr_owner: &'a str,
        instance: &'a str,
        host: &'a str,
        port: u16,
        txt_items: &'a [&'a str],
        ipv4s: &'a [std::net::Ipv4Addr],
        ipv6s: &'a [std::net::Ipv6Addr],
        ttl: u32,
    }

    fn build_matterc_response_packet(f: &MattercPacketFixture<'_>) -> Vec<u8> {
        let full_instance = format!("{}._matterc._udp.local", f.instance);
        let answer_count = 3usize + f.ipv4s.len() + f.ipv6s.len();
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0x00, 0x00, 0x84, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&(answer_count as u16).to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

        let mut ptr_rdata = Vec::new();
        push_dns_name(&mut ptr_rdata, &full_instance);
        push_dns_rr(&mut pkt, f.ptr_owner, DNS_TYPE_PTR, f.ttl, &ptr_rdata);

        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&f.port.to_be_bytes());
        push_dns_name(&mut srv_rdata, f.host);
        push_dns_rr(&mut pkt, &full_instance, DNS_TYPE_SRV, f.ttl, &srv_rdata);

        let mut txt_rdata = Vec::new();
        for item in f.txt_items {
            txt_rdata.push(item.len() as u8);
            txt_rdata.extend_from_slice(item.as_bytes());
        }
        push_dns_rr(&mut pkt, &full_instance, DNS_TYPE_TXT, f.ttl, &txt_rdata);

        for ip in f.ipv4s {
            push_dns_rr(&mut pkt, f.host, DNS_TYPE_A, f.ttl, &ip.octets());
        }
        for ip in f.ipv6s {
            push_dns_rr(&mut pkt, f.host, DNS_TYPE_AAAA, f.ttl, &ip.octets());
        }
        pkt
    }

    #[test]
    fn matter_mdns_accumulator_parses_records_strips_non_local_ips_and_serializes_dto() {
        let query = build_matter_mdns_query("_matterc._udp.local", DNS_TYPE_PTR, true);
        assert!(query.len() > 12);

        let pkt = build_matterc_response_packet(&MattercPacketFixture {
            ptr_owner: "_matterc._udp.local",
            instance: "3840-bulb",
            host: "matter-bulb.local",
            port: 5540,
            txt_items: &["D=3840", "VP=4937+1", "CM=2", "DN=Kitchen Bulb"],
            ipv4s: &[
                std::net::Ipv4Addr::new(192, 168, 1, 42),
                std::net::Ipv4Addr::new(8, 8, 8, 8),
                std::net::Ipv4Addr::new(169, 254, 169, 254),
            ],
            ipv6s: &[
                "fd11:22::1".parse().unwrap(),
                "fe80::1".parse().unwrap(),
                "2001:4860:4860::8888".parse().unwrap(),
                "fd00:ec2::254".parse().unwrap(),
            ],
            ttl: 120,
        });

        let mut acc = MatterMdnsAccumulator::new();
        acc.feed_packet(&pkt);
        let nodes = acc.nodes(None);
        assert_eq!(nodes.len(), 1);
        let node = &nodes[0];
        assert_eq!(node.instance, "3840-bulb._matterc._udp.local");
        assert_eq!(node.host, "matter-bulb.local");
        assert_eq!(node.port, 5540);
        assert_eq!(node.discriminator, 3840);
        assert_eq!(node.vendor_id, Some(4937));
        assert_eq!(node.product_id, Some(1));
        assert_eq!(node.commissioning_mode, 2);
        assert_eq!(node.device_name.as_deref(), Some("Kitchen Bulb"));
        assert_eq!(
            node.addresses,
            vec![
                "fd11:22::1".to_string(),
                "192.168.1.42".to_string(),
                "fe80::1".to_string(),
            ]
        );

        let dto = MatterDiscoverResponse {
            nodes,
            warnings: vec![],
        };
        let encoded = serde_json::to_value(&dto).expect("serialize MatterDiscoverResponse");
        assert_eq!(
            encoded,
            json!({
                "nodes": [
                    {
                        "instance": "3840-bulb._matterc._udp.local",
                        "host": "matter-bulb.local",
                        "addresses": ["fd11:22::1", "192.168.1.42", "fe80::1"],
                        "port": 5540,
                        "discriminator": 3840,
                        "vendor_id": 4937,
                        "product_id": 1,
                        "commissioning_mode": 2,
                        "device_name": "Kitchen Bulb"
                    }
                ],
                "warnings": []
            })
        );
    }

    #[test]
    fn matter_mdns_accumulator_filters_by_discriminator_and_accepts_subtypes() {
        let mut acc = MatterMdnsAccumulator::new();
        acc.feed_packet(&build_matterc_response_packet(&MattercPacketFixture {
            ptr_owner: "_L3840._sub._matterc._udp.local",
            instance: "node-a",
            host: "node-a.local",
            port: 5540,
            txt_items: &["D=3840", "VP=4937+1", "CM=2", "DN=Lamp A"],
            ipv4s: &[std::net::Ipv4Addr::new(192, 168, 1, 50)],
            ipv6s: &[],
            ttl: 120,
        }));
        acc.feed_packet(&build_matterc_response_packet(&MattercPacketFixture {
            ptr_owner: "_matterc._udp.local",
            instance: "node-b",
            host: "node-b.local",
            port: 5541,
            txt_items: &["D=1234", "VP=4937", "CM=1"],
            ipv4s: &[std::net::Ipv4Addr::new(192, 168, 1, 51)],
            ipv6s: &[],
            ttl: 120,
        }));
        // Goodbye packet (ttl = 0) must be ignored.
        acc.feed_packet(&build_matterc_response_packet(&MattercPacketFixture {
            ptr_owner: "_matterc._udp.local",
            instance: "node-gone",
            host: "gone.local",
            port: 5540,
            txt_items: &["D=999", "CM=1"],
            ipv4s: &[std::net::Ipv4Addr::new(192, 168, 1, 52)],
            ipv6s: &[],
            ttl: 0,
        }));

        let all = acc.nodes(None);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].discriminator, 1234);
        assert_eq!(all[0].vendor_id, Some(4937));
        assert_eq!(all[0].product_id, None);
        assert_eq!(all[0].device_name, None);
        assert_eq!(all[1].discriminator, 3840);

        let only_3840 = acc.nodes(Some(3840));
        assert_eq!(only_3840.len(), 1);
        assert_eq!(only_3840[0].instance, "node-a._matterc._udp.local");

        let none = acc.nodes(Some(2222));
        assert!(none.is_empty());
    }

    #[test]
    fn matter_mdns_accumulator_ignores_truncated_and_looping_packets() {
        let mut acc = MatterMdnsAccumulator::new();
        acc.feed_packet(&[]);
        acc.feed_packet(&[0u8; 8]);
        // Compression pointer loop pointing back to offset 12.
        let looping = vec![
            0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
        ];
        acc.feed_packet(&looping);
        // Missing D= key in TXT must not produce a node.
        acc.feed_packet(&build_matterc_response_packet(&MattercPacketFixture {
            ptr_owner: "_matterc._udp.local",
            instance: "bad-txt",
            host: "bad.local",
            port: 5540,
            txt_items: &["VP=4937+1", "CM=1"],
            ipv4s: &[std::net::Ipv4Addr::new(192, 168, 1, 60)],
            ipv6s: &[],
            ttl: 120,
        }));
        assert!(acc.nodes(None).is_empty());
    }
}
