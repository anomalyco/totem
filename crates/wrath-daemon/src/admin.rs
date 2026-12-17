//! The hub side of adding, changing and removing integrations from the app.
//!
//! [`HubIntegrationAdmin`] implements `wrath_server::IntegrationAdmin`. It checks a form
//! against the catalog ([`crate::catalog`]), seals any secret in the vault, writes the
//! section as the integration's saved file ([`crate::managed`]), swaps the configuration
//! and starts (or stops) the integration under the hub's normal supervision, which then
//! publishes `integration.status@1` for it.
//!
//! One actor serializes changes and publishes immutable views. wrath.toml is never written, and no route
//! returns a secret: settings report only whether one is saved.
//!
//! Pairing (Philips Hue's link button) and the found-on-network table use the guided
//! setup engine ([`wrath_adapter_setup::FlowRegistry`]) directly, so `[setup]` can stay
//! off. [`FoundWatcher`] feeds the table from `discovery.found@1` / `discovery.lost@1`,
//! which are not retained, so the table is also kept in a file in the data folder: after a
//! restart it shows what was found before, with its age, until each entry expires.

use crate::driver::BuiltinIntegration;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_discovery::schemas::{discovery_found, discovery_lost};
use wrath_adapter_discovery::{DiscoveryFoundPayload, DiscoveryLostPayload};
use wrath_adapter_homekit::{SlotName, BRIDGE_PAIRINGS_SECRET_NAME};
use wrath_adapter_setup::{
    advertised, default_local_cidrs, execute_pairing, DiscoveredFlowCandidate, FlowRegistry, FlowsConfig,
    PairingOutcome, RealHuePairer, RealLutronPairer, SetupFlowKind, SetupFlowListRequest,
    SetupFlowSnapshot, SetupFlowStartRequest, SetupFlowStatus, SetupFlowStepRequest, StepAction, StepResponse,
};
use wrath_adapter_vault::{
    OAuthBroker, OAuthCredential, SecretEntry, SecretKey, SecretKind, SecretValue, VaultError, VaultStore,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Grant, GrantEffect, GrantTarget, Path as WrathPath, PathGlob, PrincipalId, PrincipalKind,
    RouteFilter, SandboxCapability, SchemaPattern, SubscriberClass,
};
use wrath_protocol::{
    AddIntegrationRequest, CatalogEntry, CatalogResponse, CatalogState, ChangeIntegrationRequest,
    ContinuePairingRequest, FieldValues, FoundItem, FoundResponse, HomekitPairingResponse,
    IntegrationChangeResponse, IntegrationSettings, PairingIntegration,
    PairingProblem, PairingResponse, PairingState, PairingStep, RemovedIntegrationResponse,
    SecretState, SettingsSource,
};
use wrath_server::{AdminError, AdminResult, IntegrationAdmin};

use crate::catalog::{self, Engine, FieldError, SectionContext, Spec, Validated};
use crate::config::{DaemonConfig, SafetyProfile};
use crate::integrations::{display_name, static_id, IntegrationPhase, IntegrationState, IntegrationStatus};
use crate::managed::{self, ManagedEntry};
use crate::runtime::IntegrationRuntime;

/// How long an add or change waits for the integration's first start attempt.
const FIRST_STATUS_WAIT: Duration = Duration::from_secs(10);

/// How long a pairing is kept.
const PAIRING_TTL_MS: i64 = 15 * 60 * 1000;

/// Principal of the found-on-network listener.
pub const FOUND_WATCHER_PRINCIPAL: &str = "/adapters/integration-admin";

/// Discovery facts are trusted only from the hub's own discovery.
pub(crate) const DISCOVERY_PRINCIPAL: &str = "/adapters/discovery";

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

/// Undo the vault side of a settings change unless the managed file commits.
pub(crate) struct VaultEdit<'a> {
    pub(crate) store: &'a Arc<VaultStore>,
    undo: Vec<(SecretKey, Option<SecretEntry>)>,
    pub(crate) grant: Option<(SecretKey, Option<OAuthCredential>)>,
}

impl<'a> VaultEdit<'a> {
    pub(crate) fn new(store: &'a Arc<VaultStore>) -> Self {
        Self { store, undo: Vec::new(), grant: None }
    }

    pub(crate) fn put(&mut self, entry: SecretEntry, prior: Option<SecretEntry>) -> Result<(), VaultError> {
        let key = SecretKey::new(entry.metadata.adapter_id.clone(), &entry.metadata.secret_name);
        self.store.put(entry)?;
        self.undo.push((key, prior));
        Ok(())
    }

    pub(crate) fn delete(&mut self, key: SecretKey) -> Result<(), VaultError> {
        if let Some(prior) = self.store.get(&key.adapter_id, &key.secret_name)? {
            self.store.delete(&key.adapter_id, &key.secret_name)?;
            self.undo.push((key, Some(prior)));
        }
        Ok(())
    }

    pub(crate) fn commit(mut self) {
        self.undo.clear();
        self.grant = None;
    }
}

impl Drop for VaultEdit<'_> {
    fn drop(&mut self) {
        if let Some((key, prior)) = self.grant.take() {
            let broker = OAuthBroker::disabled(Arc::clone(self.store));
            let result = match prior {
                Some(grant) => broker.register(key.adapter_id, key.secret_name, grant),
                None => broker.revoke(&key.adapter_id, &key.secret_name).map(|_| ()),
            };
            if let Err(problem) = result {
                tracing::warn!("Could not put back a saved sign-in: {problem}");
            }
        }
        for (key, prior) in self.undo.drain(..).rev() {
            let result = match prior {
                Some(entry) => self.store.put(entry),
                None => self.store.delete(&key.adapter_id, &key.secret_name).map(|_| ()),
            };
            if let Err(problem) = result {
                tracing::warn!("Could not put back a saved secret: {problem}");
            }
        }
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
        "The hub's vault is turned off, so it can't keep this password or key. Turn on [vault] in wrath.toml, then restart the hub.",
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
/// keeping the most recent and filling missing names and models from the others. Where a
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
                if seen.name == display_name(&seen.integration) {
                    seen.name = item.name;
                }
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

/// Only live sessions own a guided setup flow.
enum PairingPhase {
    Waiting { flow_id: String, error: Option<PairingProblem> },
    Pairing { flow_id: String },
    Done { status: wrath_protocol::IntegrationStatus },
    Failed { error: PairingProblem },
    Cancelled,
}

struct PairingSession {
    integration: &'static str,
    values: Validated,
    expires_ms: i64,
    phase: PairingPhase,
}

impl PairingSession {
    fn response(&self, pairing_id: &str) -> PairingResponse {
        let id = || PairingIntegration::Id(self.integration.to_string());
        let (status, integration, error) = match &self.phase {
            PairingPhase::Waiting { error, .. } => (PairingState::Waiting, id(), error.clone()),
            PairingPhase::Pairing { .. } => (PairingState::Pairing, id(), None),
            PairingPhase::Done { status } => (
                PairingState::Done,
                PairingIntegration::Status(status.clone()),
                None,
            ),
            PairingPhase::Failed { error } => (PairingState::Failed, id(), Some(error.clone())),
            PairingPhase::Cancelled => (PairingState::Cancelled, id(), None),
        };
        let step = (status == PairingState::Waiting)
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
            integration,
            status,
            expires_ms: self.expires_ms,
            step,
            error,
        }
    }

    fn active(&self) -> bool {
        matches!(self.phase, PairingPhase::Waiting { .. } | PairingPhase::Pairing { .. })
    }

    fn expired(&self, now: i64) -> bool {
        self.expires_ms <= now && !matches!(self.phase, PairingPhase::Pairing { .. })
    }

    fn pairing_flow(&self, flow: &str) -> bool {
        matches!(&self.phase, PairingPhase::Pairing { flow_id } if flow_id == flow)
    }
}

#[derive(Clone)]
pub(crate) struct Books {
    base: Arc<DaemonConfig>,
    pub(crate) managed: BTreeMap<String, ManagedEntry>,
    pub(crate) known: managed::KnownFiles,
}

impl Books {
    pub(crate) fn scan(&self, plugins: &crate::plugins::Plugins, config: &DaemonConfig) {
        plugins.scan(&|id| managed::has_native_section(config, id)
            || (self.managed.contains_key(id) && !config.integrations.contains_key(id)));
    }
}

#[derive(Clone)]
pub(crate) struct AdminSnapshot {
    edit_epoch: u64,
    editing: Option<IntegrationSettings>,
    pub(crate) books: Arc<Books>,
    config: Arc<DaemonConfig>,
    candidates: Vec<(chrono::DateTime<chrono::Utc>, DiscoveredFlowCandidate)>,
}

impl AdminSnapshot {
    pub(crate) fn channel(base: DaemonConfig, merge: managed::MergeReport) -> watch::Sender<Arc<Self>> {
        watch::channel(Arc::new(Self {
            books: Arc::new(Books { base: Arc::new(base), managed: merge.managed, known: merge.known }),
            config: Arc::new(merge.config),
            candidates: Vec::new(), editing: None, edit_epoch: 0,
        })).0
    }

    pub(crate) fn notes(&self, store: &wrath_adapter_config::ConfigStore) -> Vec<String> {
        crate::hand_files::status_notes(&self.config, Some(store), &self.books.known)
    }

    fn found_items(&self) -> impl Iterator<Item = FoundItem> + '_ {
        let now = chrono::Utc::now();
        let cidrs = local_cidrs(&self.config);
        self.candidates.iter().filter(move |(expires, _)| *expires > now)
            .filter_map(move |(_, candidate)| found_item(candidate, &self.config, &cidrs))
    }
}

type Reply<T> = oneshot::Sender<AdminResult<T>>;

enum AdminCmd {
    Add(String, AddIntegrationRequest, Reply<IntegrationChangeResponse>),
    Change(String, ChangeIntegrationRequest, Reply<IntegrationChangeResponse>),
    Remove(String, Reply<RemovedIntegrationResponse>),
    Start(String, AddIntegrationRequest, Reply<PairingResponse>),
    Pairing(String, Reply<PairingResponse>),
    Continue(String, ContinuePairingRequest, Reply<PairingResponse>),
    Completed(String, String, Box<PairingOutcome>),
    Cancel(String, Reply<PairingResponse>),
    Found(Box<DiscoveryFoundPayload>),
    Lost(String),
}

struct AdminActor {
    runtime: Arc<IntegrationRuntime>,
    books: Arc<Books>,
    published: watch::Sender<Arc<AdminSnapshot>>,
    registry: FlowRegistry,
    found: FoundCache,
    pairings: BTreeMap<String, PairingSession>,
    pending: tokio::task::JoinSet<()>,
    commands: mpsc::WeakSender<AdminCmd>,
    certificates: Arc<dyn crate::cert_pin::CertificateLearner>,
    rooms: Option<Arc<wrath_server::RoomsActor>>,
    stop: watch::Receiver<bool>,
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
    file: std::path::PathBuf,
    entries: BTreeMap<String, DiscoveryFoundPayload>,
}

impl FoundCache {
    /// Reads what was kept in `file`, leaving out what expired meanwhile. A missing or
    /// unreadable file is an empty table: the list fills again as devices announce.
    fn load(file: std::path::PathBuf, registry: &mut FlowRegistry) -> Self {
        let now = chrono::Utc::now();
        let kept: Vec<DiscoveryFoundPayload> = std::fs::read(&file).ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let entries = kept
            .into_iter()
            .filter(|payload| payload.expires_at > now)
            .filter_map(|payload| Some((registry.record_candidate(&payload)?.fingerprint, payload)))
            .collect();
        Self { file, entries }
    }

    fn found(&mut self, fingerprint: String, payload: DiscoveryFoundPayload) {
        let worth_writing = match self.entries.get(&fingerprint) {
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
            if let Some(kept) = self.entries.get_mut(&fingerprint) {
                kept.expires_at = payload.expires_at;
            }
            return;
        }
        self.entries.insert(fingerprint, payload);
        while self.entries.len() > MAX_FOUND_KEPT {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, payload)| payload.last_seen)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.save();
    }

    fn lost(&mut self, fingerprint: &str) {
        // The registry normalizes keys; the lost announcement carries the original.
        let before = self.entries.len();
        self.entries.retain(|key, entry| key != fingerprint && entry.fingerprint != fingerprint);
        if self.entries.len() != before {
            self.save();
        }
    }

    fn save(&mut self) {
        let now = chrono::Utc::now();
        self.entries.retain(|_, payload| payload.expires_at > now);
        let kept: Vec<&DiscoveryFoundPayload> = self.entries.values().collect();
        let written = serde_json::to_vec(&kept)
            .map_err(std::io::Error::other)
            .and_then(|bytes| managed::write_private(&self.file, &bytes));
        if let Err(problem) = written {
            tracing::debug!(error = %problem, "could not keep the found-on-network list");
        }
    }
}

/// The hub's [`IntegrationAdmin`].
pub struct HubIntegrationAdmin {
    commands: mpsc::Sender<AdminCmd>,
    snapshots: watch::Receiver<Arc<AdminSnapshot>>,
    runtime: Arc<IntegrationRuntime>,
}

impl HubIntegrationAdmin {
    pub(crate) async fn new(
        runtime: Arc<IntegrationRuntime>,
        published: watch::Sender<Arc<AdminSnapshot>>,
        options: &crate::runtime::DaemonOptions,
        rooms: Option<Arc<wrath_server::RoomsActor>>,
        stop: watch::Receiver<bool>,
    ) -> std::io::Result<(Self, oneshot::Receiver<()>)> {
        let books = published.borrow().books.clone();
        let mut registry = FlowRegistry::new(
            FlowsConfig { allowed_cidrs: local_cidrs(&runtime.config()), ..Default::default() },
            runtime.vault().cloned(),
            options.hue_pairer.clone().unwrap_or_else(|| Arc::new(RealHuePairer)),
            options.lutron_pairer.clone().unwrap_or_else(|| Arc::new(RealLutronPairer)),
        );
        let certificates = options.certificate_learner.clone()
            .unwrap_or_else(|| Arc::new(crate::cert_pin::RealCertificateLearner));
        let (commands, inbox) = mpsc::channel(64);
        let mailbox = commands.downgrade();
        let mut snapshots = published.subscribe();
        let handle = tokio::runtime::Handle::current();
        let worker = runtime.clone();
        // File, vault and plugin operations are synchronous. Keep them ordered on one
        // dedicated thread, leaving both Tokio workers and the blocking pool free.
        let (done, finished) = oneshot::channel();
        std::thread::Builder::new().name("integration-admin".into()).spawn(move || {
            let found = FoundCache::load(books.base.daemon.data_dir.join(FOUND_FILE), &mut registry);
            let actor = AdminActor {
                runtime: worker, books, published, registry, found, certificates, rooms, stop,
                pairings: BTreeMap::new(), pending: tokio::task::JoinSet::new(), commands: mailbox,
            };
            handle.block_on(actor.run(inbox));
            let _ = done.send(());
        })?;
        // Include discoveries kept across restarts in the first HTTP response.
        snapshots.changed().await.map_err(std::io::Error::other)?;
        Ok((Self { commands, snapshots, runtime }, finished))
    }

    async fn request<T>(&self, command: impl FnOnce(Reply<T>) -> AdminCmd) -> AdminResult<T> {
        let (reply, result) = oneshot::channel();
        self.commands.send(command(reply)).await.map_err(internal)?;
        result.await.map_err(internal)?
    }

    async fn read<T: Send + 'static>(
        &self,
        read: impl Fn(&AdminSnapshot, &IntegrationRuntime) -> AdminResult<T> + Send + 'static,
    ) -> AdminResult<T> {
        let snapshots = self.snapshots.clone();
        let runtime = self.runtime.clone();
        tokio::task::spawn_blocking(move || loop {
            let snapshot = snapshots.borrow().clone();
            let result = read(&snapshot, &runtime);
            // A rollback can restore the same config and clear editing before
            // this read returns. Retry that race, but not a discovery update.
            let current = snapshots.borrow();
            if Arc::ptr_eq(&snapshot.config, &current.config) && snapshot.edit_epoch == current.edit_epoch {
                return result;
            }
        }).await.map_err(internal)?
    }
}

impl AdminActor {
    fn publish(&self) {
        let candidates = self.registry.list(&root(), &SetupFlowListRequest::default())
            .discovered_candidates.into_iter().filter_map(|candidate| {
                Some((self.found.entries.get(&candidate.fingerprint)?.expires_at, candidate))
            }).collect();
        let edit_epoch = self.published.borrow().edit_epoch;
        self.published.send_replace(Arc::new(AdminSnapshot {
            books: self.books.clone(), config: self.runtime.config(), candidates, editing: None, edit_epoch,
        }));
    }

    fn reply_edit<T>(&self, tx: Reply<T>, result: AdminResult<T>) {
        // Built-ins publish their new config before the first start attempt.
        // Clear the saved view on rollback and plugin edits before replying.
        if self.published.borrow().editing.is_some() {
            self.publish();
        }
        let _ = tx.send(result);
    }

    async fn run(mut self, mut inbox: mpsc::Receiver<AdminCmd>) {
        self.publish();
        let mut stop = self.stop.clone();
        loop {
            let command = tokio::select! {
                biased;
                _ = stop.changed() => break,
                Some(_) = self.pending.join_next(), if !self.pending.is_empty() => continue,
                command = inbox.recv() => command,
            };
            let Some(command) = command else { break };
            // Keep the last committed view while a change is updating the
            // vault, files and runtime. No secret values enter the snapshot.
            if let AdminCmd::Change(id, ..) | AdminCmd::Remove(id, ..) = &command {
                let snapshot = self.published.borrow().clone();
                if let Ok(settings) = snapshot.settings(&self.runtime, id) {
                    drop(snapshot);
                    self.published.send_modify(|s| {
                        let view = Arc::make_mut(s);
                        view.edit_epoch = view.edit_epoch.wrapping_add(1);
                        view.editing = Some(settings);
                    });
                }
            }
            match command {
                AdminCmd::Add(id, request, tx) => _ = tx.send(self.form_add(&id, request).await),
                AdminCmd::Change(id, request, tx) => {
                    let result = self.change(&id, request).await;
                    self.reply_edit(tx, result);
                }
                AdminCmd::Remove(id, tx) => {
                    let result = self.remove(&id).await;
                    self.reply_edit(tx, result);
                }
                AdminCmd::Start(id, request, tx) => _ = tx.send(self.start_pairing(&id, request).await),
                AdminCmd::Pairing(id, tx) => _ = tx.send(self.pairing(&id)),
                AdminCmd::Continue(id, request, tx) => _ = tx.send(self.continue_pairing(&id, request)),
                AdminCmd::Cancel(id, tx) => _ = tx.send(self.cancel_pairing(&id)),
                AdminCmd::Completed(id, flow, outcome) => {
                    self.finish_pairing(&id, &flow, *outcome).await;
                }
                AdminCmd::Found(payload) => {
                    if let Some(candidate) = self.registry.record_candidate(&payload) {
                        self.found.found(candidate.fingerprint, *payload);
                        self.publish();
                    }
                }
                AdminCmd::Lost(id) => {
                    self.registry.forget_candidate(&id);
                    self.found.lost(&id);
                    self.publish();
                }
            }
        }
        drop(inbox);
        self.pending.shutdown().await;
    }
}

fn spec_or_404(id: &str) -> AdminResult<(Spec, &'static str)> {
    let spec = catalog::spec(id).ok_or_else(unknown_integration)?;
    let id = static_id(spec.id).ok_or_else(unknown_integration)?;
    Ok((spec, id))
}

/// A part of the hub that runs on its own (device discovery): listed with the integrations,
/// set only in wrath.toml, with no form of its own.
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

impl AdminActor {
    fn watch_only(config: &DaemonConfig) -> bool {
        config.daemon.safety_profile == SafetyProfile::SideBySideReadonly
    }

    /// The installed plugin `id`, after looking for any installed since the last look. A plugin
    /// whose id a set-up built-in integration has is never loaded.
    fn plugin(&self, id: &str) -> Option<Arc<crate::plugins::Installed>> {
        self.books.scan(self.runtime.plugins(), &self.runtime.config());
        self.runtime.plugins().get(id)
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
            current_homekit_ip: config.homekit.as_ref().map(|section| section.bind_addr.ip()),
            watch_only: Self::watch_only(config),
        }
    }

    /// Fills missing values from a found item (they are checked again like typed ones).
    fn prefill(&self, id: &str, values: &mut FieldValues, found: Option<&str>) {
        let Some(found) = found else {
            return;
        };
        let snapshot = self.published.borrow().clone();
        let Some(item) = snapshot.found_items().find(|item| item.found_id == found) else {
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
                format!("{} is already set up in the hub's wrath.toml file.", display_name(spec.id)),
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
        &mut self,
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
                    let target = catalog::secret_target(spec.id, key)
                        .ok_or_else(|| internal(format!("no vault place for {key}")))?;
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
        &mut self,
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
        let step = self.start_flow(spec, kind, first)?;
        let completed = if step.status == SetupFlowStatus::Completed {
            step
        } else {
            let result = self.submit(spec, step.flow_id, second)?;
            if result.status != SetupFlowStatus::Completed {
                self.cancel_flow(result.flow_id);
                return Err(internal("guided setup did not finish"));
            }
            result
        };
        let mut handles = BTreeMap::new();
        if let (Some(key), Some(handle)) = (secret_key, completed.vault_handles.into_iter().next()) {
            handles.insert(key.to_string(), handle);
        }
        Ok(handles)
    }

    fn start_flow(&mut self, spec: &Spec, kind: SetupFlowKind, inputs: BTreeMap<String, Value>) -> AdminResult<SetupFlowSnapshot> {
        let started = self.registry.start(
            &root(),
            &SetupFlowStartRequest {
                flow_kind: Some(kind),
                candidate_fingerprint: None,
                label: Some(spec.id.to_string()),
            },
        );
        let id = started.flow_id.ok_or_else(|| internal(started.error.unwrap_or_default()))?;
        self.submit(spec, id, inputs)
    }

    fn submit(&mut self, spec: &Spec, flow_id: String, inputs: BTreeMap<String, Value>) -> AdminResult<SetupFlowSnapshot> {
        let step = self.registry.begin_step(
            &root(),
            &SetupFlowStepRequest { flow_id: flow_id.clone(), action: StepAction::Submit, inputs },
        );
        step_snapshot(spec, step).inspect_err(|_| self.cancel_flow(flow_id))
    }

    async fn apply(
        &mut self,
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
        let contents = catalog::render_managed_file(id, section, &values.names);
        let fragment = managed::parse_managed(&current.daemon.data_dir, id, &contents, |_| None).map_err(internal)?;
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
        let mut edit = self.runtime.vault().map(VaultEdit::new);
        if let Some(edit) = edit.as_mut() {
            self.store_secrets(spec, values, handles, edit)?;
        }
        let kept = Arc::make_mut(&mut self.books).known.write_file(&current.daemon.data_dir, id, &contents)
            .map_err(|problem| not_kept(&current.daemon.data_dir, problem))?;
        if let Some(edit) = edit {
            edit.commit();
        }
        self.runtime.stop(id).await;
        // Whatever it mounted goes with it: a device the new settings leave out is not left
        // listed, and a turned-off integration lists nothing. The devices that stay (renamed
        // or not: a rename keeps a device's id) mount again with the same ids when it starts.
        self.runtime.retire_things(id);
        self.runtime.swap_config(candidate).await;
        Arc::make_mut(&mut self.books).managed.insert(
            id.to_string(),
            ManagedEntry {
                enabled,
                problem: None,
                names: values.names.clone(),
            },
        );
        self.publish();
        let status = if enabled {
            self.runtime.spawn(id);
            self.runtime.first_status(id, FIRST_STATUS_WAIT).await
        } else {
            self.runtime.set_status(id, IntegrationPhase::Stopped);
            self.runtime.status(id)
        }
        .unwrap_or_else(|| IntegrationStatus::starting(id, crate::supervise::now_ms()));
        tracing::info!(
            "{} was {} from the app or the wrath command",
            display_name(id),
            if enabled { "set up" } else { "turned off" }
        );
        Ok(IntegrationChangeResponse {
            integration: status.into(),
            source: SettingsSource::App,
            kept: kept.map(|copy| {
                wrath_adapter_config::kept::kept_sentence(
                    &managed::managed_file(&current.daemon.data_dir, id).display().to_string(),
                    &copy.display().to_string(),
                )
            }),
        })
    }

    // Only after certificate and section validation may the live vault change.
    // Remember both overwritten entries and previously empty slots until the
    // managed file commits, including replacements at an unchanged handle.
    fn store_secrets(
        &self,
        spec: &Spec,
        values: &Validated,
        handles: &BTreeMap<String, String>,
        edit: &mut VaultEdit<'_>,
    ) -> AdminResult<()> {
        if spec.engine != Engine::Generic {
            return Ok(());
        }
        for (key, handle) in handles {
            let host = catalog::secret_host(key, values);
            let Some((owner, name)) = Self::secret_place(spec.id, key, handle) else {
                if values.secrets.contains_key(key) {
                    return Err(internal(format!("no vault place for {key}")));
                }
                continue;
            };
            let prior = edit.store.get(&owner, &name).map_err(|e| not_kept(&self.vault_folder(), e))?;
            let entry = if values.secrets.contains_key(key) {
                let value = catalog::secret_value(spec, key, values)
                    .ok_or_else(|| internal(format!("no value for {key}")))?;
                SecretEntry::new(owner.clone(), &name, host.into_iter().collect(),
                    SecretKind::StaticToken, SecretValue::new(value.as_bytes()), None)
            } else {
                let (Some(old), Some(host)) = (&prior, host) else { continue };
                if old.metadata.allows_host(&host) {
                    continue;
                }
                SecretEntry::new(owner.clone(), &name, vec![host],
                    old.metadata.kind.clone(), old.value.clone(), old.metadata.expires_at)
            };
            edit.put(entry, prior).map_err(|e| not_kept(&self.vault_folder(), e))?;
        }
        Ok(())
    }

    /// Whether the secret saved at `key` under `handle` can be used: it is in the vault and,
    /// when its device has an address, it may be used there. A secret that cannot be used is
    /// never reported as saved, so the settings ask for it again.
    fn secret_usable(runtime: &IntegrationRuntime, id: &str, key: &str, handle: &str, host: Option<&str>) -> bool {
        let Some(vault) = runtime.vault() else {
            return true;
        };
        let Some((owner, name)) = Self::secret_place(id, key, handle) else {
            return true;
        };
        match vault.get(&owner, &name) {
            Ok(Some(entry)) => host.is_none_or(|host| entry.metadata.allows_host(host)),
            Ok(None) => false,
            // Unreadable now: say what the settings say rather than guess.
            Err(_) => true,
        }
    }

    /// Where the secret saved at `key` under `handle` is sealed.
    fn secret_place(id: &str, key: &str, handle: &str) -> Option<(PrincipalId, String)> {
        // A flat handle names no owner: the place it was sealed in follows from its key.
        match catalog::secret_target(id, key).filter(|target| target.handle == handle) {
            Some(target) => Some((PrincipalId::new(&target.owner).ok()?, target.name)),
            None => wrath_adapter_setup::parse_vault_handle(handle).ok(),
        }
    }

    /// Deletes vault secrets the hub sealed that the new settings no longer use.
    fn forget_secrets(&self, id: &str, old: &BTreeMap<String, String>, keep: &BTreeMap<String, String>) {
        let Some(vault) = self.vault() else {
            return;
        };
        let kept: BTreeSet<&String> = keep.values().collect();
        for (key, handle) in old.iter().filter(|(_, handle)| !kept.contains(handle)) {
            let place = Self::secret_place(id, key, handle);
            // A Hue pairing also sealed the bridge's streaming key and TLS certificate next to
            // the app key.
            let mut paired = Vec::new();
            if id == BuiltinIntegration::Hue.id() {
                if let Some(stem) = handle.strip_suffix(".application_key") {
                    for suffix in [".client_key", ".bridge_cert_pem"] {
                        if let Ok(secret) =
                            wrath_adapter_setup::parse_vault_handle(&format!("{stem}{suffix}"))
                        {
                            paired.push(secret);
                        }
                    }
                }
            }
            for (owner, name) in place.into_iter().chain(paired) {
                if let Err(problem) = vault.delete(&owner, &name) {
                    tracing::warn!(
                        "Could not delete a saved secret of {}: {problem}",
                        display_name(id)
                    );
                }
            }
        }
    }

    async fn form_add(&mut self, id: &str, request: AddIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        let watch = Self::watch_only(&self.runtime.config());
        if let Some(plugin) = self.plugin(id) {
            let reserved = crate::plugins::local::reservation(&plugin);
            if let Some(name) = reserved {
                if !self.runtime.plugins().claim_builtin(name) {
                    return Err(plugin_conflict());
                }
            }
            let result = crate::plugins::manage::add(
                &self.runtime,
                Arc::make_mut(&mut self.books),
                &plugin,
                request,
                watch,
                self.certificates.as_ref(),
                self.stop.clone(),
            )
            .await;
            if result.is_err() {
                if let Some(name) = reserved {
                    self.runtime.plugins().release_builtin(name);
                }
            }
            self.publish();
            return result;
        }
        let (spec, _) = spec_or_404(id)?;
        let config = self.runtime.config();
        Self::check_addable(&self.books, &config, &spec)?;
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
        if !self.runtime.plugins().claim_builtin(spec.id) {
            return Err(plugin_conflict());
        }
        let handles = self.secret_handles(&spec, &validated, &BTreeMap::new()).inspect_err(|_| {
            self.runtime.plugins().release_builtin(spec.id);
        })?;
        let result = self.apply(&spec, &validated, &handles, true).await;
        if result.is_err() {
            self.runtime.plugins().release_builtin(spec.id);
            if spec.engine != Engine::Generic {
                self.forget_secrets(spec.id, &handles, &BTreeMap::new());
            }
        }
        result
    }

    async fn change(&mut self, id: &str, request: ChangeIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        if let Some(plugin) = self.plugin(id) {
            let watch = Self::watch_only(&self.runtime.config());
            if self.books.base.integrations.contains_key(id) {
                return Err(managed_by_config_file());
            }
            let result = crate::plugins::manage::change(
                &self.runtime,
                Arc::make_mut(&mut self.books),
                &plugin,
                request,
                watch,
                self.certificates.as_ref(),
                self.stop.clone(),
            )
            .await;
            self.publish();
            return result;
        }
        let (spec, id) = settings_spec(id)?;
        if managed::has_section(&self.books.base, id) {
            return Err(managed_by_config_file());
        }
        refuse_config_file(&spec)?;
        let saved_entry = self.books.managed.get(id).ok_or_else(|| not_added(id))?;
        if self.pairing_active(id) {
            return Err(pairing_in_progress(id));
        }
        let config = self.runtime.config();
        let mut saved = catalog::values_from_config(id, &config).unwrap_or_default();
        catalog::with_typed_names(&mut saved, &saved_entry.names);
        let enabled = request.enabled.unwrap_or(saved.enabled || saved_entry.problem.is_some());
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
        let response = self.apply(&spec, &validated, &handles, enabled).await.inspect_err(|_| {
            if spec.engine != Engine::Generic {
                self.forget_secrets(id, &handles, &saved.handles);
            }
        })?;
        self.forget_secrets(id, &saved.handles, &handles);
        Ok(response)
    }

    async fn remove(&mut self, id: &str) -> AdminResult<RemovedIntegrationResponse> {
        if let Some(plugin) = self.plugin(id) {
            if self.books.base.integrations.contains_key(id) {
                return Err(managed_by_config_file());
            }
            let result = crate::plugins::manage::remove(
                &self.runtime,
                Arc::make_mut(&mut self.books),
                &plugin,
                self.rooms.as_deref(),
            )
            .await;
            if result.is_ok() {
                self.runtime.plugins().release_builtin(id);
            }
            self.publish();
            return result;
        }
        let (_, id) = spec_or_404(id)?;
        let books = &self.books;
        if managed::has_section(&books.base, id) {
            return Err(managed_by_config_file());
        }
        if !books.managed.contains_key(id) {
            return Err(not_added(id));
        }
        let config = self.runtime.config();
        let saved = catalog::values_from_config(id, &config).unwrap_or_default();
        Arc::make_mut(&mut self.books).known.remove_file(&config.daemon.data_dir, id)
            .map_err(|problem| not_kept(&config.daemon.data_dir, problem))?;
        self.cancel_pairings_for(id);
        self.runtime.unmount_things(id, self.rooms.as_deref()).await;
        self.forget_secrets(id, &saved.handles, &BTreeMap::new());
        self.forget_pairing_slots(id, &config);
        let pairing_files: Vec<std::path::PathBuf> = match BuiltinIntegration::parse(id) {
            Some(BuiltinIntegration::HomeKit) => vec![config.homekit_pairing_store()],
            Some(BuiltinIntegration::HomeKitController) => config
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
        self.runtime.swap_config(managed::without_section(&config, id)).await;
        Arc::make_mut(&mut self.books).managed.remove(id);
        self.publish();
        self.runtime.forget(id).await;
        self.runtime.plugins().release_builtin(id);
        tracing::info!("{} was removed from the app or the wrath command", display_name(id));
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
        let slots: Vec<(PrincipalId, SlotName)> = match BuiltinIntegration::parse(id) {
            Some(BuiltinIntegration::HomeKit) => {
                let Ok(owner) = PrincipalId::new("/adapters/homekit") else {
                    return;
                };
                let Ok(slot) = SlotName::parse(BRIDGE_PAIRINGS_SECRET_NAME) else {
                    return;
                };
                vec![(owner, slot)]
            }
            Some(BuiltinIntegration::HomeKitController) => {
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

    fn pairing_active(&self, id: &str) -> bool {
        let now = crate::supervise::now_ms();
        self.pairings.values().any(|session| {
            session.integration == id && session.active() && !session.expired(now)
        })
    }

    fn cancel_pairings_for(&mut self, id: &str) {
        let ids: Vec<_> = self.pairings.iter()
            .filter(|(_, session)| session.integration == id && session.active())
            .map(|(id, _)| id.clone()).collect();
        for id in ids {
            let _ = self.cancel_pairing(&id);
        }
    }

    fn cancel_flow(&mut self, flow_id: String) {
        self.registry.begin_step(
            &root(),
            &SetupFlowStepRequest { flow_id, action: StepAction::Cancel, inputs: BTreeMap::new() },
        );
    }

    /// Starts a bridge's button pairing (Hue or Lutron) and moves it to the button step.
    fn link_flow(&mut self, spec: &Spec, values: &Validated) -> AdminResult<String> {
        let host = values.str("host").unwrap_or_default();
        let url_host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        let (kind, key, value) = match spec.engine {
            Engine::LutronLink => (SetupFlowKind::LutronCaseta, "host", json!(host)),
            _ => (SetupFlowKind::PhilipsHue, "base_url", json!(format!("https://{url_host}"))),
        };
        Ok(self.start_flow(spec, kind, BTreeMap::from([(key.to_string(), value)]))?.flow_id)
    }

    async fn start_pairing(&mut self, id: &str, request: AddIntegrationRequest) -> AdminResult<PairingResponse> {
        let (spec, id) = spec_or_404(id)?;
        self.expire_pairings(crate::supervise::now_ms());
        let (phase, values) = if spec.paired() {
            let config = self.runtime.config();
            Self::check_addable(&self.books, &config, &spec)?;
            if self.pairing_active(id) {
                return Err(pairing_in_progress(id));
            }
            if self.vault().is_none() {
                return Err(vault_off());
            }
            let mut values = request.values;
            self.prefill(id, &mut values, request.found_id.as_deref());
            let validated = catalog::validate_values(
                &spec,
                &values,
                &BTreeMap::new(),
                &BTreeSet::new(),
                &catalog::FormContext { local_cidrs: &local_cidrs(&config), serial_ports: &[] },
            )
            .map_err(field_error)?;
            let flow_id = self.link_flow(&spec, &validated)?;
            (PairingPhase::Waiting { flow_id, error: None }, validated)
        } else {
            refuse_config_file(&spec)?;
            let added = self.form_add(id, request).await?;
            (PairingPhase::Done { status: added.integration }, Validated::default())
        };
        let now = crate::supervise::now_ms();
        let pairing_id = new_pairing_id();
        let session = PairingSession {
            integration: id,
            phase,
            values,
            expires_ms: now + PAIRING_TTL_MS,
        };
        let response = session.response(&pairing_id);
        self.pairings.insert(pairing_id, session);
        Ok(response)
    }

    fn expire_pairings(&mut self, now: i64) {
        let expired: Vec<_> = self.pairings.iter()
            .filter(|(_, session)| session.expired(now))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(PairingSession { phase: PairingPhase::Waiting { flow_id, .. }, .. }) =
                self.pairings.remove(&id)
            {
                self.cancel_flow(flow_id);
            }
        }
    }

    fn pairing(&mut self, pairing_id: &str) -> AdminResult<PairingResponse> {
        self.expire_pairings(crate::supervise::now_ms());
        self.pairings.get(pairing_id)
            .map(|session| session.response(pairing_id))
            .ok_or_else(pairing_not_found)
    }

    fn continue_pairing(&mut self, pairing_id: &str, request: ContinuePairingRequest) -> AdminResult<PairingResponse> {
        self.expire_pairings(crate::supervise::now_ms());
        let session = self.pairings.get_mut(pairing_id).ok_or_else(pairing_not_found)?;
        if let Some(key) = request.values.keys().next() {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_field",
                "That setting is not part of this step. Update the app and try again.",
            )
            .with_field(key.clone()));
        }
        let flow_id = match &session.phase {
            PairingPhase::Waiting { flow_id, .. } => flow_id.clone(),
            PairingPhase::Pairing { .. } => return Err(pairing_in_progress_any()),
            _ => return Ok(session.response(pairing_id)),
        };
        let spec = catalog::spec(session.integration).ok_or_else(unknown_integration)?;
        let mut inputs = BTreeMap::new();
        // Continue is the physical confirmation: the person pressed the button.
        let confirm = match spec.engine {
            Engine::LutronLink => "confirm_button_press",
            _ => "confirm_link_button",
        };
        inputs.insert(confirm.to_string(), Value::Bool(true));
        inputs.insert("replace_existing".to_string(), Value::Bool(true));
        let mut step = self.registry.begin_step(
            &root(),
            &SetupFlowStepRequest { flow_id: flow_id.clone(), action: StepAction::Submit, inputs },
        );
        let Some(invocation) = step.pairing.take() else {
            let problem = step_snapshot(&spec, step).err();
            session.phase = PairingPhase::Failed {
                error: PairingProblem {
                    code: "pairing_failed".into(),
                    message: problem.map_or_else(
                        || pairing_words(spec.engine).1.to_string(),
                        |problem| problem.message,
                    ),
                },
            };
            let response = session.response(pairing_id);
            self.cancel_flow(flow_id);
            return Ok(response);
        };
        if !self.runtime.plugins().claim_builtin(session.integration) {
            self.registry.abort_pairing(&flow_id);
            return Err(plugin_conflict());
        }
        session.phase = PairingPhase::Pairing { flow_id: flow_id.clone() };
        let response = session.response(pairing_id);

        let pairing_id = pairing_id.to_string();
        let commands = self.commands.clone();
        self.pending.spawn(async move {
            let outcome = execute_pairing(invocation.call, invocation.cancel_rx).await;
            if let Some(tx) = commands.upgrade() {
                let _ = tx.send(AdminCmd::Completed(pairing_id, flow_id, Box::new(outcome))).await;
            }
        });
        Ok(response)
    }

    async fn finish_pairing(&mut self, pairing_id: &str, flow: &str, outcome: PairingOutcome) {
        // Drop late results before the registry can save any credentials.
        let Some(session) = self.pairings.get(pairing_id).filter(|s| s.pairing_flow(flow)) else {
            return;
        };
        let snapshot = self.registry.complete_pairing(flow, outcome).snapshot;
        let (integration, values) = (session.integration, session.values.clone());
        let Some(spec) = catalog::spec(integration) else {
            return;
        };
        let problem = |err: AdminError| PairingProblem { code: err.code, message: err.message };
        let outcome = match snapshot {
            Some(snapshot) if snapshot.status == SetupFlowStatus::Completed => {
                let mut handles = BTreeMap::new();
                for (suffix, key) in [
                    (".application_key", "application_key"),
                    (".bridge_cert_pem", "pinned_ca"),
                    (".leap_ca_pem", "ca_cert"),
                    (".leap_client_cert_pem", "client_cert"),
                    (".leap_client_key_pem", "client_key"),
                ] {
                    if let Some(handle) = snapshot.vault_handles.iter().find(|handle| handle.ends_with(suffix)) {
                        handles.insert(key.to_string(), handle.clone());
                    }
                }
                match Self::check_addable(&self.books, &self.runtime.config(), &spec) {
                    Err(err) => Err(problem(err)),
                    Ok(()) => self.apply(&spec, &values, &handles, true).await
                        .map(|added| added.integration)
                        .map_err(|err| {
                            self.forget_secrets(integration, &handles, &BTreeMap::new());
                            problem(err)
                        }),
                }
            }
            snapshot => {
                let raw = snapshot.and_then(|s| s.error).unwrap_or_default();
                tracing::debug!(error = %raw, "pairing did not finish");
                if missed_the_button(spec.engine, &raw) {
                    // Ready for another press: a fresh flow waiting on the button step.
                    match self.link_flow(&spec, &values) {
                        Ok(flow_id) => {
                            self.runtime.plugins().release_builtin(integration);
                            if let Some(session) = self.pairings.get_mut(pairing_id) {
                                session.phase = PairingPhase::Waiting {
                                    flow_id,
                                    error: Some(PairingProblem {
                                        code: "button_not_pressed".into(),
                                        message: pairing_words(spec.engine).0.into(),
                                    }),
                                };
                            }
                            return;
                        }
                        Err(err) => Err(problem(err)),
                    }
                } else {
                    Err(PairingProblem {
                        code: "pairing_failed".into(),
                        message: pairing_words(spec.engine).1.into(),
                    })
                }
            }
        };
        if let Some(session) = self.pairings.get_mut(pairing_id) {
            session.phase = match outcome {
                Ok(status) => PairingPhase::Done { status },
                Err(error) => {
                    self.runtime.plugins().release_builtin(integration);
                    PairingPhase::Failed { error }
                }
            };
        }
    }

    fn cancel_pairing(&mut self, pairing_id: &str) -> AdminResult<PairingResponse> {
        let session = self.pairings.get_mut(pairing_id).ok_or_else(pairing_not_found)?;
        let flow = match &session.phase {
            PairingPhase::Waiting { flow_id, .. } => flow_id.clone(),
            PairingPhase::Pairing { flow_id } => {
                self.runtime.plugins().release_builtin(session.integration);
                flow_id.clone()
            }
            _ => return Ok(session.response(pairing_id)),
        };
        session.phase = PairingPhase::Cancelled;
        let response = session.response(pairing_id);
        self.cancel_flow(flow);
        Ok(response)
    }
}

fn plugin_conflict() -> AdminError {
    err(StatusCode::CONFLICT, "already_added", "A plugin has this name. Reload the catalog and try again.")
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

fn new_pairing_id() -> String {
    let simple = uuid::Uuid::now_v7().simple().to_string();
    format!("p_{}", &simple[simple.len() - 12..])
}

/// Reads a guided-setup answer: the snapshot, or the field error it carries.
fn step_snapshot(spec: &Spec, step: StepResponse) -> AdminResult<SetupFlowSnapshot> {
    match step.snapshot {
        Some(snapshot) => match (&snapshot.error, snapshot.status) {
            (Some(problem), _) => Err(flow_error(spec, problem)),
            (None, SetupFlowStatus::Failed | SetupFlowStatus::Cancelled) => {
                Err(flow_error(spec, ""))
            }
            (None, _) => Ok(snapshot),
        },
        None => Err(flow_error(spec, step.error.as_deref().unwrap_or_default())),
    }
}

impl AdminSnapshot {
    fn catalog(&self, runtime: &IntegrationRuntime) -> AdminResult<CatalogResponse> {
        let books = &self.books;
        let watch = AdminActor::watch_only(&self.config);
        let ports = offered_serial_ports(&self.config);
        let mut integrations = catalog::catalog_specs()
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
        // Installed and bundled plugins share one form per id. A plugin with the id of a
        // built-in device integration that is not set up takes its place.
        let plugins = runtime.plugins();
        books.scan(plugins, &self.config);
        let offered = crate::driver::IntegrationRegistry::new(plugins).catalog(&self.config, &books.base, watch);
        integrations.retain(|entry| !offered.iter().any(|plugin| plugin.id == entry.id));
        integrations.extend(offered);
        Ok(CatalogResponse { integrations })
    }

    fn settings(&self, runtime: &IntegrationRuntime, id: &str) -> AdminResult<IntegrationSettings> {
        if let Some(saved) = self.editing.as_ref().filter(|saved| saved.id == id) {
            return Ok(saved.clone());
        }
        let books = &self.books;
        books.scan(runtime.plugins(), &self.config);
        if let Some(plugin) = runtime.plugins().get(id) {
            let source = if books.base.integrations.contains_key(id) {
                SettingsSource::ConfigFile
            } else {
                SettingsSource::App
            };
            return crate::plugins::manage::settings(runtime, &plugin, source);
        }
        let config = &self.config;
        let no_form = |id: &'static str, enabled| Ok(IntegrationSettings {
            id: id.to_owned(),
            source: SettingsSource::ConfigFile,
            enabled,
            values: FieldValues::new(),
            secrets: BTreeMap::new(),
        });
        if let Some(part) = hub_part(id) {
            return no_form(part, runtime.status(part).is_some_and(|status| status.state() != IntegrationState::Stopped));
        }
        let (spec, id) = spec_or_404(id)?;
        let source = if managed::has_section(&books.base, id) {
            SettingsSource::ConfigFile
        } else if books.managed.contains_key(id) {
            SettingsSource::App
        } else if !spec.addable() {
            // Only wrath.toml can set it up; when it is there, the hub runs it.
            let status = runtime.status(id).ok_or_else(|| not_added(id))?;
            return no_form(id, status.state() != IntegrationState::Stopped);
        } else {
            return Err(not_added(id));
        };
        let mut saved = catalog::values_from_config(id, config).unwrap_or_default();
        let names = books.managed.get(id).map(|entry| entry.names.clone()).unwrap_or_default();
        catalog::with_typed_names(&mut saved, &names);
        let enabled = match source {
            SettingsSource::ConfigFile => managed::section_enabled(config, id),
            SettingsSource::App => saved.enabled,
        };
        let mut values: FieldValues = saved
            .values
            .into_iter()
            .filter(|(key, _)| spec.field(key).is_some_and(|field| field.kind != wrath_protocol::FieldKind::Secret))
            .collect();
        // Every helper is listed, also those the form does not make (written in wrath.toml):
        // read-only here, never sent back as settings to change.
        if id == BuiltinIntegration::Helpers.id() {
            values.extend(catalog::helpers_beyond_the_form(config));
        }
        // A secret counts as saved only while it can be used: in the vault, and allowed at the
        // address its device has.
        let usable = |key: &str, host: Option<&str>| {
            saved.secrets.get(key).copied().unwrap_or(false)
                && saved
                    .handles
                    .get(key)
                    .is_none_or(|handle| AdminActor::secret_usable(runtime, id, key, handle, host))
        };
        // The guided setups bind what they seal their own way; only the hub's own sealing is
        // checked against the address.
        let generic = spec.engine == Engine::Generic;
        let top_host = values.get("host").and_then(Value::as_str).filter(|_| generic);
        let mut secrets = BTreeMap::new();
        for field in spec.fields {
            match field.kind {
                wrath_protocol::FieldKind::Secret => {
                    let saved = usable(field.key, top_host);
                    secrets.insert(field.key.to_string(), SecretState { saved });
                    // A user name kept sealed with this secret is saved exactly when it is.
                    if let catalog::Seal::WithUser(user) = field.seal {
                        secrets.insert(user.to_string(), SecretState { saved });
                    }
                }
                // One entry per secret of every listed device, by its id: `devices.kitchen.password`,
                // only for the secrets its type takes.
                wrath_protocol::FieldKind::Group => {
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
                        for sub in field.items.iter().filter(|sub| sub.kind == wrath_protocol::FieldKind::Secret) {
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
}

#[async_trait]
impl IntegrationAdmin for HubIntegrationAdmin {
    async fn catalog(&self) -> AdminResult<CatalogResponse> {
        self.read(AdminSnapshot::catalog).await
    }

    async fn settings(&self, id: &str) -> AdminResult<IntegrationSettings> {
        let id = id.to_owned();
        self.read(move |snapshot, runtime| snapshot.settings(runtime, &id)).await
    }

    async fn found(&self) -> AdminResult<FoundResponse> {
        let snapshot = self.snapshots.borrow().clone();
        let mut found: Vec<_> = snapshot.found_items().collect();
        found.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms).then_with(|| a.found_id.cmp(&b.found_id)));
        found.dedup_by(|a, b| a.found_id == b.found_id);
        Ok(FoundResponse {
            found: one_per_device(found),
        })
    }

    async fn add(&self, id: &str, request: AddIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        self.request(|tx| AdminCmd::Add(id.to_owned(), request, tx)).await
    }

    async fn change(&self, id: &str, request: ChangeIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        self.request(|tx| AdminCmd::Change(id.to_owned(), request, tx)).await
    }

    async fn remove(&self, id: &str) -> AdminResult<RemovedIntegrationResponse> {
        self.request(|tx| AdminCmd::Remove(id.to_owned(), tx)).await
    }

    async fn start_pairing(&self, id: &str, request: AddIntegrationRequest) -> AdminResult<PairingResponse> {
        self.request(|tx| AdminCmd::Start(id.to_owned(), request, tx)).await
    }

    async fn pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        self.request(|tx| AdminCmd::Pairing(pairing_id.to_owned(), tx)).await
    }

    async fn continue_pairing(&self, pairing_id: &str, request: ContinuePairingRequest) -> AdminResult<PairingResponse> {
        self.request(|tx| AdminCmd::Continue(pairing_id.to_owned(), request, tx)).await
    }

    async fn cancel_pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        self.request(|tx| AdminCmd::Cancel(pairing_id.to_owned(), tx)).await
    }

    async fn homekit_pairing(&self) -> AdminResult<HomekitPairingResponse> {
        self.read(|snapshot, runtime| {
            let config = &snapshot.config;
            let Some(section) = config.homekit.as_ref().filter(|section| section.enabled) else {
                return Err(not_added("homekit"));
            };
            let configured = section.setup_code.trim().to_string();
            let code = if crate::config::is_vault_handle(&configured) {
                crate::runtime::resolve_config_secret(
                    runtime.vault(),
                    "homekit.setup_code",
                    "/adapters/homekit",
                    &configured,
                )
                .map_err(internal)?
            } else {
                configured
            };
            let store = config.homekit_pairing_store();
            let details = crate::homekit_setup::load_pairing_details(&store, &code, runtime.vault()).map_err(internal)?;
            Ok(HomekitPairingResponse {
                setup_code: details.setup_code,
                setup_uri: details.setup_uri.ok_or_else(|| internal("no setup link"))?,
                paired: details.paired,
                locked: details.locked,
            })
        }).await
    }
}

// A trailing ** includes the prefix itself. Keep found and lost on the
// same FIFO so a withdrawal cannot overtake the sighting it supersedes.
pub(crate) fn discovery_filter() -> RouteFilter {
    let glob = PathGlob::new(format!("{DISCOVERY_PRINCIPAL}/**")).expect("static discovery path");
    RouteFilter::new(GrantTarget::PathGlob(glob), SchemaPattern::Any)
}

/// Listens for `discovery.found@1` / `discovery.lost@1` and keeps the found table.
pub struct FoundWatcher {
    manifest: AdapterManifest,
    commands: mpsc::Sender<AdminCmd>,
}

impl FoundWatcher {
    /// Feeds discovery changes to the admin actor.
    pub(crate) fn new(admin: &HubIntegrationAdmin) -> Result<Self, CoreError> {
        let principal = PrincipalId::new(FOUND_WATCHER_PRINCIPAL)?;
        let target = discovery_filter().target;
        let bus_grants = [discovery_found(), discovery_lost()].into_iter().map(|schema| {
            Grant::new(principal.clone(), BusAction::Receive, target.clone(),
                SchemaPattern::Exact(schema), GrantEffect::Allow, PrincipalId::root())
                .with_follow_new(true)
        }).collect();
        Ok(Self {
            manifest: AdapterManifest {
                name: "wrath-integration-admin".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                principal,
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: WrathPath::new(FOUND_WATCHER_PRINCIPAL)?,
                is_policy_adapter: false,
                schemas_emitted: Vec::new(),
                schemas_accepted: Vec::new(),
                bus_grants,
                sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
            },
            commands: admin.commands.clone(),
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
        let events = ctx.subscribe_observer(discovery_filter(), DeliveryClass::Latest { capacity: 512 });
        loop {
            let delivery = tokio::select! {
                _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
                item = events.recv() => item,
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
            let command = if event.schema == discovery_found() {
                serde_json::from_value(event.payload).map(|payload| AdminCmd::Found(Box::new(payload)))
            } else if event.schema == discovery_lost() {
                serde_json::from_value::<DiscoveryLostPayload>(event.payload)
                    .map(|payload| AdminCmd::Lost(payload.fingerprint))
            } else {
                continue;
            };
            match command {
                Ok(command) => tokio::select! {
                    _ = shutdown.changed() => return Ok(()),
                    result = self.commands.send(command) => if result.is_err() { return Ok(()); },
                },
                Err(problem) => tracing::debug!(error = %problem, "ignoring an unreadable discovery"),
            }
        }
    }
}

pub use wrath_protocol::{
    ErrorLogSettingsRequest, ErrorLogSettingsResponse, ErrorLogsClearResponse, ErrorLogsQuery,
    ErrorLogsResponse,
};

#[async_trait]
impl wrath_server::ErrorLogAdmin for crate::error_log::LocalErrorLogStore {
    async fn read_recent(&self, limit: Option<usize>) -> AdminResult<ErrorLogsResponse> {
        self.read_recent(limit.unwrap_or(crate::error_log::DEFAULT_READ_LIMIT))
            .await
            .map_err(internal)
    }

    async fn set_enabled(&self, enabled: bool) -> AdminResult<ErrorLogSettingsResponse> {
        self.set_enabled(enabled)
            .await
            .map(|enabled| ErrorLogSettingsResponse { enabled })
            .map_err(|err| not_kept(self.logs_dir(), err))
    }

    async fn clear(&self) -> AdminResult<ErrorLogsClearResponse> {
        self.clear().await.map_err(|err| not_kept(self.logs_dir(), err))?;
        Ok(ErrorLogsClearResponse {
            cleared: true,
            bytes: 0,
        })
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

    #[tokio::test]
    async fn queued_cancel_precedes_bridge_credentials_returned_during_tls() {
        use crate::runtime::{DaemonOptions, DaemonRuntime};
        use tokio::sync::Notify;
        use wrath_adapter_setup::{HueCredentials, HuePairer};

        #[derive(Default)]
        struct Gate { learning: Notify, paired: Notify, finish: Notify, release: Notify }

        #[async_trait]
        impl HuePairer for Gate {
            async fn pair(&self, _: wrath_adapter_hue::HuePairingConfig, _: watch::Receiver<bool>)
                -> Result<HueCredentials, String> {
                self.finish.notified().await;
                self.paired.notify_one();
                Ok(HueCredentials::new("fixture-key", None))
            }
        }
        #[async_trait]
        impl crate::cert_pin::CertificateLearner for Gate {
            async fn learn(&self, _: &str, _: u16, _: &[String]) -> Result<String, String> {
                self.learning.notify_one();
                self.release.notified().await;
                Err("offline".into())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let config = DaemonConfig::from_toml_str_with_env(&format!(r#"
            [daemon]
            data_dir = "{0}"
            state_db = "{0}/state.db"
            bind_addr = "127.0.0.1:0"
            root_token = "${{ROOT}}"
            [vault]
            enabled = true
            path = "{0}/vault.bin"
            passphrase = "${{KEY}}"
        "#, dir.path().display()), |_| Some("fixture-token-0123456789abcdef0123456789".into())).unwrap();
        let gate = Arc::new(Gate::default());
        let daemon = DaemonRuntime::start_with_options(config, DaemonOptions {
            hue_pairer: Some(gate.clone()), certificate_learner: Some(gate.clone()), ..Default::default()
        }).await.unwrap();
        let admin = daemon.admin.upgrade().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let request = |values| serde_json::from_value(json!({"values": values})).unwrap();
            let id = admin.start_pairing("hue", request(json!({"host":"127.0.0.1"}))).await.unwrap().pairing_id;
            admin.continue_pairing(&id, Default::default()).await.unwrap();
            let (reply, add) = oneshot::channel();
            admin.commands.send(AdminCmd::Add("bambu".into(), request(json!({"devices":[{
                "name":"X1","host":"192.168.1.42","serial":"01S00A000000001","access_code":"test1234"
            }]})), reply)).await.unwrap();
            gate.learning.notified().await;
            let (reply, cancel) = oneshot::channel();
            admin.commands.send(AdminCmd::Cancel(id.clone(), reply)).await.unwrap();
            gate.finish.notify_one();
            gate.paired.notified().await;
            gate.release.notify_one();
            assert!(add.await.unwrap().is_err());
            assert_eq!(cancel.await.unwrap().unwrap().status, PairingState::Cancelled);
            assert_eq!(admin.pairing(&id).await.unwrap().status, PairingState::Cancelled);
            let owner = PrincipalId::new("/adapters/hue").unwrap();
            assert!(daemon.vault_store().unwrap().list_metadata(Some(&owner)).unwrap().is_empty());
            assert!(!dir.path().join("integrations/hue.toml").exists());
            daemon.shutdown().await.unwrap();
        }).await.unwrap();
    }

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
            discovered_at: chrono::DateTime::<Utc>::UNIX_EPOCH,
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
        assert_eq!(flow_error(&mqtt, wrath_adapter_setup::VAULT_UNAVAILABLE).code, "vault_off");
        for error in [host, password, other] {
            for word in ["flow", "vault_", "adapter", "secret://"] {
                assert!(!error.message.contains(word), "{}", error.message);
            }
        }
    }

    #[test]
    fn pairing_responses_only_include_details_of_the_current_phase() {
        let problem = PairingProblem {
            code: "button_not_pressed".into(),
            message: "Press the button again.".into(),
        };
        let mut session = PairingSession {
            integration: "hue",
            values: Validated::default(),
            expires_ms: 100,
            phase: PairingPhase::Waiting { flow_id: "second".into(), error: Some(problem.clone()) },
        };
        let waiting = session.response("test");
        assert_eq!(waiting.status, PairingState::Waiting);
        assert!(waiting.step.is_some());
        assert_eq!(waiting.error, Some(problem.clone()));
        assert!(session.expired(100));

        session.phase = PairingPhase::Pairing { flow_id: "second".into() };
        assert!(!session.expired(100));
        assert!(session.pairing_flow("second"));
        assert!(!session.pairing_flow("first"));
        let pairing = session.response("test");
        assert!(pairing.error.is_none() && pairing.step.is_none());

        session.phase = PairingPhase::Failed { error: problem.clone() };
        let failed = session.response("test");
        assert!(!session.active());
        assert_eq!(failed.status, PairingState::Failed);
        assert_eq!(failed.error, Some(problem));
        assert!(failed.step.is_none());

        let status: wrath_protocol::IntegrationStatus = IntegrationStatus::starting("hue", 20).into();
        session.phase = PairingPhase::Done { status: status.clone() };
        let done = session.response("test");
        assert_eq!(done.status, PairingState::Done);
        assert_eq!(done.integration, PairingIntegration::Status(status));
        assert!(done.error.is_none() && done.step.is_none());

        session.phase = PairingPhase::Cancelled;
        assert!(!session.pairing_flow("second"));
        let cancelled = session.response("test");
        assert_eq!(cancelled.integration, PairingIntegration::Id("hue".into()));
        assert!(cancelled.error.is_none() && cancelled.step.is_none());
    }

    #[test]
    fn pairing_ids_and_found_ids_are_short_and_stable() {
        assert_eq!(found_id("abc"), found_id("abc"));
        assert_ne!(found_id("abc"), found_id("abd"));
        let id = new_pairing_id();
        assert!(id.starts_with("p_") && id.len() == 14);
    }
}
