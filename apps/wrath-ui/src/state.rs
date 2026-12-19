//! Pure functional state machine for `wrath-ui`.
//!
//! `update(&mut State, Msg) -> Vec<Effect>` contains zero I/O or rendering calls so the exact
//! same transitions run natively, on `wasm32`, and in headless unit tests.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use rune::{AppHandle, ColorScheme, TextEdit, Tx};
use serde_json::{Value, json};

use crate::client::{ConnectionConfig, ServerSnapshot, run_effects};
use crate::connection::{
    DEFAULT_HUB_URL, SavedConnection, display_host, normalize_address, reconnect_delay_ms,
};
use crate::error_logs::{ErrorLogsAction, ErrorLogsState};
use crate::fixtures::build_preview_bundle;
use crate::devices::format::{self, TempUnit};
use crate::devices::command::CoverMove;
use crate::hub_error::{HubError, Plain, describe};
use crate::integrations::{HubInfo, INTEGRATION_PATH_PREFIX, INTEGRATION_STATUS_SCHEMA};
use crate::protocol::{
    ApprovalDecisionRequest, Causality, Event, EventKind, FLOW_LIST_REQUEST_SCHEMA,
    FLOW_LIST_RESPONSE_SCHEMA, FLOW_MANAGEMENT_PATH, FLOW_REMOVE_REQUEST_SCHEMA,
    FLOW_REMOVE_RESPONSE_SCHEMA, FLOW_SIMULATE_REQUEST_SCHEMA, FLOW_SIMULATE_RESPONSE_SCHEMA,
    FLOW_UPSERT_REQUEST_SCHEMA, FLOW_UPSERT_RESPONSE_SCHEMA, Grant, GrantApprovalPayload,
    GrantAskPayload, MAX_DRY_RUN_EVENTS, Origin, Provenance, SCENE_ACTIVATE_REQUEST_SCHEMA,
    SCENE_ACTIVATE_RESPONSE_SCHEMA, SCENE_CAPTURE_REQUEST_SCHEMA, SCENE_CAPTURE_RESPONSE_SCHEMA,
    SCENE_LIST_REQUEST_SCHEMA, SCENE_LIST_RESPONSE_SCHEMA, SCENE_REMOVE_REQUEST_SCHEMA,
    SCENE_REMOVE_RESPONSE_SCHEMA, SafetyClass, SchemaDescriptor,
    StreamControl, SubmitRequestBody, ThingId, ThingRecord, human_schema_label,
    is_management_traffic,
};
pub use wrath_routines::build::{
    PARSED_COLOUR_SCHEMA, compilable_schemas, overlay_parsed_routine, resolve_action,
    routine_action_from_emit,
};
pub use wrath_routines::names::{
    format_time_12h, human_room_name, human_thing_name, is_controllable_thing, is_home_thing,
    lowercase_first, parent_prefix, room_clause, thing_label_for_path,
};
pub(crate) use wrath_routines::names::normalize_brightness_unit;
use wrath_routines::names::{humanise_id, str_field};
pub use wrath_routines::spec::{
    ActionKind, ConditionMode, DEFAULT_REQUEST_DEADLINE_MS, MAX_HOLD_MINUTES, MAX_ROUTINE_ACTIONS, MAX_ROUTINE_CONDITIONS,
    RoutineAction, RoutineCondition, RoutineSpec, TriggerKind,
};
use wrath_routines::spec::MAX_DESCRIBED_ACTIONS;

/// The routine builder reads the home's devices and scenes from the app's state.
impl wrath_routines::Home for State {
    fn things(&self) -> &[ThingRecord] {
        &self.things
    }

    fn knows_scenes(&self) -> bool {
        !self.scenes.is_empty()
    }

    fn has_scene(&self, id: &str) -> bool {
        self.scenes.iter().any(|scene| scene.id == id)
    }

    /// What the person set, as the hub keeps it, so routines name the rooms and devices every
    /// other place shows.
    fn layout(&self) -> &wrath_routines::rooms::HomeLayout {
        self.rooms.layout.room_index.as_ref().map_or(&self.rooms.layout.home, |i| &i.layout)
    }

    /// Connected to a hub, the devices are the hub's whole list (each connection reads it
    /// afresh), so a routine needing an integration the hub lacks is refused when it is saved,
    /// with what to add, just as `wrath routines add` refuses it. The demo home is made up.
    fn lists_every_device(&self) -> bool {
        self.connection.is_connected()
    }
}

/// How long a change to a garage door, cover or lock may take to be confirmed once it is sent:
/// an adapter's own confirmation (at most 60 s) plus slack. The same number as
/// `wrath_protocol::deadlines::SAFETY_CONFIRM_BUDGET_MS`; the app does not depend on
/// `wrath-protocol`, so that crate's test reads this line to keep the two equal.
pub const SAFETY_CONFIRM_BUDGET_MS: u64 = 90_000;
/// Deadline for a cover move.
///
/// A safety-critical cover adapter confirms the door's end state before it answers, so the bus
/// deadline has to outlast that confirmation rather than just the HTTP round trip. With the
/// ordinary five second deadline every real door move would be cut short and answered with a
/// `confirmation_timeout`, so covers get the whole safety budget.
pub const COVER_REQUEST_DEADLINE_MS: u64 = SAFETY_CONFIRM_BUDGET_MS;
/// Maximum retained events kept in the in-memory live stream ring buffer.
pub const MAX_EVENTS: usize = 500;
/// Status shown when the hub refuses this token the routines (a guest's).
const ROUTINES_NOT_ALLOWED: &str = "This access token can't see or change routines. Ask the person who runs the hub.";
/// Status shown when a routine could only be kept on this computer.
const LOCAL_ONLY_STATUS: &str = "Saved on this computer only. None of its devices are on the hub yet.";
/// Limits for thermostat steppers in degrees Celsius.
pub(crate) const THERMOSTAT_STEPPER: wrath_traits::Bounds = wrath_traits::Bounds { min: 10., max: 30. };
/// State updates a committed compare-and-set stays authoritative for before the server wins
/// again. At ~60 updates/second this is roughly a 1.5 s settle window.
pub const CAS_SETTLE_TICKS: u32 = 90;
/// How close a server-reported level must be to the committed target to count as confirmation.
pub const CAS_TOLERANCE: f32 = 0.02;
/// State updates an armed lock confirmation stays valid for before it disarms itself.
pub const LOCK_CONFIRM_TICKS: u32 = 300;
/// Spatial layout mode for the Home view (`Grid` default, or single-column `List`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HomeLayout {
    #[default]
    Grid,
    List,
}

impl HomeLayout {
    pub const ALL: [HomeLayout; 2] = [HomeLayout::Grid, HomeLayout::List];

    pub fn label(self) -> &'static str {
        match self {
            Self::Grid => "Grid",
            Self::List => "List",
        }
    }
}

/// Primary workspace sections (4 clean top-level rail items + dedicated Requests view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    Home,
    Requests,
    Timeline,
    Routines,
    System,
}

impl Section {
    /// The 4 clean items displayed in the primary left rail.
    pub const RAIL: [Section; 4] = [
        Section::Home,
        Section::Timeline,
        Section::Routines,
        Section::System,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Requests => "Approvals",
            Self::Timeline => "Activity",
            Self::Routines => "Routines",
            Self::System => "Settings",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Home => "nav-home",
            Self::Requests => "nav-requests",
            Self::Timeline => "nav-timeline",
            Self::Routines => "nav-routines",
            Self::System => "nav-settings",
        }
    }
}

/// Sub-tabs inside Settings. Raw paths, schemas and grants live under Developer only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SystemTab {
    #[default]
    Integrations,
    Rooms,
    General,
    About,
    Developer,
}

impl SystemTab {
    pub const ALL: [SystemTab; 5] = [
        SystemTab::Integrations,
        SystemTab::Rooms,
        SystemTab::General,
        SystemTab::About,
        SystemTab::Developer,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Integrations => "Integrations",
            Self::Rooms => "Rooms",
            Self::General => "General",
            Self::About => "About",
            Self::Developer => "Developer",
        }
    }
}

/// Collapsible tables under Settings › Developer, all closed by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DevPanel {
    Parts,
    Paths,
    Grants,
}

/// Only an offline session can own a retry timer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconnectSchedule {
    None,
    Scheduled { attempt: u32, delay_ms: u64, generation: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectAttempt {
    Automatic { attempt: u32, previous_problem: Option<Plain> },
    Manual { local_hub: Option<String> },
    ReadingLocalToken { url: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Demo,
    SignedOut { notice: Option<String>, local_hub: Option<String> },
    Connecting(ConnectAttempt),
    Connected {
        bus_id: String,
        principal: String,
        grant_epoch: u64,
        hub_info: Option<HubInfo>,
    },
    Offline { problem: Plain, schedule: ReconnectSchedule },
}

impl SessionState {
    pub fn signed_out() -> Self {
        Self::SignedOut { notice: None, local_hub: None }
    }

    pub fn connecting() -> Self {
        Self::Connecting(ConnectAttempt::Automatic { attempt: 0, previous_problem: None })
    }

    pub fn is_demo(&self) -> bool {
        matches!(self, Self::Demo)
    }

    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }

    pub fn form_open(&self) -> bool {
        matches!(self, Self::SignedOut { .. }) || self.submitting()
    }

    pub fn submitting(&self) -> bool {
        matches!(self, Self::Connecting(ConnectAttempt::Manual { .. } | ConnectAttempt::ReadingLocalToken { .. }))
    }

    pub fn notice(&self) -> Option<&str> {
        match self {
            Self::SignedOut { notice, .. } => notice.as_deref(),
            _ => None,
        }
    }

    pub fn local_hub(&self) -> Option<&str> {
        match self {
            Self::SignedOut { local_hub, .. } | Self::Connecting(ConnectAttempt::Manual { local_hub }) => local_hub.as_deref(),
            Self::Connecting(ConnectAttempt::ReadingLocalToken { url }) => Some(url),
            _ => None,
        }
    }

    pub fn problem(&self) -> Option<&Plain> {
        match self {
            Self::Offline { problem, .. } => Some(problem),
            Self::Connecting(ConnectAttempt::Automatic { previous_problem, .. }) => previous_problem.as_ref(),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::SignedOut { .. } => "Not connected",
            Self::Connecting(_) => "Connecting",
            Self::Connected { .. } => "Connected",
            Self::Demo => "Demo home",
            Self::Offline { .. } => "Offline",
        }
    }
}

/// Sub-tabs inside the Routines view (routine list and captured scenes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RoutinesTab {
    #[default]
    Routines,
    Scenes,
}

impl RoutinesTab {
    pub const ALL: [RoutinesTab; 2] = [
        RoutinesTab::Routines,
        RoutinesTab::Scenes,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Routines => "Routines",
            Self::Scenes => "Scenes",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Routines => "routines-tab-routines",
            Self::Scenes => "routines-tab-scenes",
        }
    }
}

/// Timeline filter pills.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventFilter {
    #[default]
    All,
    Activity,
    Requests,
}

impl EventFilter {
    pub const ALL: [EventFilter; 3] = [
        EventFilter::All,
        EventFilter::Activity,
        EventFilter::Requests,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Activity => "Device changes",
            Self::Requests => "Requests",
        }
    }
}

/// Previous value saved before an optimistic write so failures roll back cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimisticRollback {
    pub path: String,
    pub schema: String,
    pub previous: Option<Value>,
    /// The value this client wrote optimistically, so a rollback can be skipped when the server
    /// has already reported something newer.
    pub optimistic: Option<Value>,
}

/// Pending human approval (`grant.ask@1`) enriched with plain-English headline and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApproval {
    pub ask: GrantAskPayload,
    pub provenance: Provenance,
    /// `None` when neither this app nor the hub saw the exact request; Allow stays disabled.
    pub payload: Option<Value>,
    /// What the change does, in words ("Unlock"), shown on the card before Allow.
    pub change: Option<String>,
    pub headline: String,
    pub submitting: bool,
    /// When it stops waiting, in Unix milliseconds, when the hub said.
    pub expires_ms: Option<u64>,
    /// Asked for by this app's own token: it waits for someone else to answer.
    pub asked_by_me: bool,
}

impl PendingApproval {
    /// Why it asks, in the hub's words; nothing from the hub's insides.
    pub fn reason_line(&self) -> &str {
        let reason = self.ask.reason.trim();
        if crate::hub_error::plain_server_message(reason).is_some() { reason } else { "" }
    }

    /// What Allow would change, in words, when the headline doesn't already say it
    /// ("wants to unlock Front Lock" needs no "Unlock" under it; "wants to update Lamp" does).
    pub fn change_line(&self) -> Option<&str> {
        self.payload.as_ref()?;
        let change = self.change.as_deref().filter(|c| !c.trim().is_empty())?;
        (!self.headline.to_lowercase().contains(&change.to_lowercase())).then_some(change)
    }
}

/// Resolved approval entry retained for the current session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedApproval {
    pub approval_id: String,
    pub headline: String,
    pub room: String,
    pub approved: bool,
    pub decided_at: String,
}

/// One real, discovered Thing offered as a routine target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutineTargetOption {
    /// `"{Room} {Name}"` display label.
    pub label: String,
    /// Authoritative Thing path.
    pub path: String,
    /// Accepted schemas that justify offering this target for the chosen action kind.
    pub schemas: Vec<String>,
}

/// Interactive Routine builder panel state.
pub struct RoutineBuilderState {
    pub open: bool,
    pub editing_id: Option<String>,
    pub name: TextEdit,
    /// Message body for the primary action, kept for callers that only edit one notification.
    pub notify_text: TextEdit,
    /// One message body per `THEN` action, so every row in the cascade owns its own text.
    pub notify_texts: Vec<TextEdit>,
    pub spec: RoutineSpec,
    /// Natural-language prompt bar contents.
    pub prompt: TextEdit,
    /// The live `FlowSpec` this draft was derived from, when editing a hub routine.
    pub base_raw: Option<Value>,
    /// The spec derived from [`Self::base_raw`] at open time. Saving compares against it and
    /// re-emits every clause the person did not change byte-for-byte.
    pub base_spec: Option<RoutineSpec>,
}

impl RoutineBuilderState {
    /// Rebuilds [`Self::notify_texts`] from the cascade, one editor per action.
    ///
    /// Editor text is copied into the spec first, so a reseed never discards what the person
    /// typed; the reseed itself is unconditional, so text can never leak between routines.
    pub fn sync_notify_texts(&mut self) {
        self.flush_notify_texts();
        self.notify_texts = self
            .spec
            .actions()
            .iter()
            .map(|action| TextEdit::new(&action.notify_message))
            .collect();
        self.notify_text = self
            .notify_texts
            .first()
            .cloned()
            .unwrap_or_else(|| TextEdit::new(""));
    }

    /// Drops the editor that belonged to the removed cascade row, keeping every other row's text.
    pub fn remove_notify_text(&mut self, index: usize) {
        self.flush_notify_texts();
        if index < self.notify_texts.len() {
            self.notify_texts.remove(index);
        }
        self.notify_text = self
            .notify_texts
            .first()
            .cloned()
            .unwrap_or_else(|| TextEdit::new(""));
    }

    /// Copies every edited message body back into its action.
    pub fn flush_notify_texts(&mut self) {
        for (index, message) in self.notify_texts.iter().enumerate() {
            let trimmed = message.text.trim().to_owned();
            if index == 0 {
                self.spec.notify_message = trimmed;
            } else if let Some(action) = self.spec.then_more.get_mut(index - 1) {
                action.notify_message = trimmed;
            }
        }
        self.notify_text = self
            .notify_texts
            .first()
            .cloned()
            .unwrap_or_else(|| TextEdit::new(""));
    }
}

/// A clause in a natural-language proposal preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalClauseKind {
    When,
    OnlyIf,
    Then,
}

/// How a proposed clause differs from the current draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalChange {
    Add,
    Change,
    Unchanged,
    /// A clause the sentence would remove.
    Remove,
}

/// One line in the proposal preview diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalItem {
    pub kind: ProposalClauseKind,
    pub change: ProposalChange,
    pub label: String,
    pub detail: Option<String>,
}

/// A pending natural-language proposal.
///
/// Nothing is mutated while a proposal is on screen: the candidate is a separate value, and
/// applying it is an explicit act. A proposal goes stale the moment the draft changes, and a
/// stale proposal can be discarded but never applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutineProposal {
    /// The sentence the proposal came from.
    pub sentence: String,
    /// The full routine this proposal would produce if applied.
    pub candidate: RoutineSpec,
    /// Clause-by-clause diff against the pinned draft.
    pub items: Vec<ProposalItem>,
    /// Phrases the parser could not resolve, phrased as questions.
    pub unresolved: Vec<String>,
    /// The open questions with the answers a person can tap; answering removes one.
    pub questions: Vec<crate::routine_edit::ProposalQuestion>,
    /// How many actions the sentence (and its answers) produced; the first replaces the draft's.
    pub parsed_actions: usize,
    /// `false` when nothing in the sentence became a trigger, condition or action.
    pub understood: bool,
    /// `true` when the draft changed after this proposal was built.
    pub stale: bool,
}

impl Default for RoutineBuilderState {
    fn default() -> Self {
        let spec = RoutineSpec::default();
        let notify_text = TextEdit::new(&spec.notify_message);
        Self {
            open: false,
            editing_id: None,
            name: TextEdit::new(""),
            notify_text,
            notify_texts: vec![TextEdit::new(&spec.notify_message)],
            spec,
            prompt: TextEdit::new(""),
            base_raw: None,
            base_spec: None,
        }
    }
}

/// Routine (Flow) row displayed in the Routines view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSummary {
    pub id: String,
    pub name: String,
    pub trigger_summary: String,
    pub action_summary: String,
    pub active: bool,
    pub spec: Option<RoutineSpec>,
    /// Server-provided flow specification JSON; `None` for offline preview fixtures and
    /// routines that only ever lived on this computer.
    pub raw_spec: Option<Value>,
    /// How its last run went, in the hub's words ("Ran.", "Didn't finish: ..."), when it ran.
    pub last_run: Option<LastRun>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LastRun {
    RanAt(u64),
    Message(String),
}

impl LastRun {
    pub fn words(&self, now_ms: u64) -> String {
        let minutes = match self {
            Self::RanAt(at) => now_ms.saturating_sub(*at) / 60_000,
            Self::Message(message) => return message.clone(),
        };
        match minutes {
            0 => "Last ran just now".to_owned(),
            1..60 => format!("Last ran {minutes}m ago"),
            60..1440 => format!("Last ran {}h ago", minutes / 60),
            _ => format!("Last ran {}d ago", minutes / 1440),
        }
    }
}

/// A routine removed optimistically, retained so a failed removal can restore it in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedFlow {
    pub index: usize,
    pub summary: FlowSummary,
}

/// Scene row displayed in the Routines -> Scenes sub-view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneSummary {
    pub id: String,
    pub name: String,
    pub entries: usize,
    pub captured_at: Option<String>,
    pub raw: Value,
}

/// One captured `(path, schema, payload)` entry inside a Scene.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SceneEntryView {
    pub target_path: String,
    pub schema: String,
    pub payload: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SceneSetting {
    Power(bool),
    Brightness(u8),
    KeepBrightness,
    Exclude,
}

impl SceneEntryView {
    /// `"{Room} {Name}"` label for the entry's device, with the room it is in and the name the
    /// person gave it.
    pub fn label(&self, state: &State) -> String {
        state.device_label(&self.target_path)
    }

    /// Plain-English target state this entry would restore (`"On"`, `"72%"`, `"Locked"`).
    pub fn state_label(&self, unit: TempUnit) -> String {
        crate::protocol::summarize_payload(&self.schema, &self.payload, unit)
    }
}

/// A scene removed optimistically, retained so a failed removal can restore it in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedScene {
    pub index: usize,
    pub summary: SceneSummary,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConfirmStep {
    #[default]
    Idle,
    Armed,
}

/// The name remains on State for the text input binding. A new capture
/// reserves its request id before any settings are chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneDraft {
    pub id: String,
    pub entries: Vec<SceneEntryView>,
    pub excluded: BTreeSet<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SceneInspector {
    #[default]
    Closed,
    Creating(SceneDraft),
    Viewing { draft: SceneDraft, delete: ConfirmStep },
    Recapturing(SceneDraft),
}

impl SceneInspector {
    pub fn viewing(scene: &SceneSummary) -> Self {
        Self::Viewing {
            draft: SceneDraft {
                id: scene.id.clone(),
                entries: scene_entry_views(&scene.raw),
                excluded: BTreeSet::new(),
            },
            delete: ConfirmStep::Idle,
        }
    }

    pub fn draft(&self) -> Option<&SceneDraft> {
        match self {
            Self::Closed => None,
            Self::Creating(draft) | Self::Viewing { draft, .. } | Self::Recapturing(draft) => Some(draft),
        }
    }

    pub fn saved_id(&self) -> Option<&str> {
        match self {
            Self::Viewing { draft, .. } | Self::Recapturing(draft) => Some(&draft.id),
            _ => None,
        }
    }

    pub fn creating(&self) -> bool {
        matches!(self, Self::Creating(_))
    }

    pub fn recapturing(&self) -> bool {
        matches!(self, Self::Recapturing(_))
    }

    pub fn delete_armed(&self) -> bool {
        matches!(self, Self::Viewing { delete: ConfirmStep::Armed, .. })
    }

    pub fn setting(&self, path: &str, schema: &str) -> Option<&Value> {
        self.draft()?.setting(path, schema)
    }
}

impl SceneDraft {
    fn exclude(&mut self, path: &str, all_settings: bool) {
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.target_path == path && (all_settings || entry.schema == "brightness@1") {
                self.excluded.insert(index);
            }
        }
    }

    pub fn setting(&self, path: &str, schema: &str) -> Option<&Value> {
        self.entries.iter().enumerate().find(|(i, entry)| {
            entry.target_path == path && entry.schema == schema && !self.excluded.contains(i)
        }).map(|(_, entry)| &entry.payload)
    }

}

/// The exact `scene.capture.request@1` payload an inspector edit would send.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SceneEditPlan<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub entries: Vec<&'a SceneEntryView>,
}

/// One `(path, schemas)` row owned by an adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterPathRow {
    pub path: String,
    pub schemas: Vec<String>,
}

/// In-flight compare-and-set tracking for one `(path, schema)`.
///
/// While an entry exists, incoming `Fact` events for that key are treated as stale
/// intermediates and ignored, so a slider never snaps back mid-drag or while the server is
/// still settling a committed change. An entry clears as soon as the server confirms the
/// target within [`CAS_TOLERANCE`], rejects the change, or the settle window runs out.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingSet {
    /// The level or position this client asked for, in `[0.0, 1.0]`.
    pub target: f32,
    /// `true` while the person still holds the slider.
    pub dragging: bool,
    /// Remaining state updates the entry stays authoritative for once committed.
    pub settle_ticks: u32,
    /// The newest server payload that was suppressed while this hold was open.
    ///
    /// A suppressed fact is the server's real answer, so it is applied the moment the hold ends
    /// rather than discarded. Without this a device that clamps or stops short would leave the
    /// control pinned to a value the hub never reported.
    pub last_suppressed: Option<Value>,
    /// The value this client wrote optimistically, so a rollback can tell whether the server has
    /// since spoken.
    pub optimistic: Option<Value>,
}

/// Armed two-step confirmation for a lock change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockConfirm {
    pub path: String,
    /// The `locked` value that will be requested if the person confirms.
    pub target_locked: bool,
    /// The lock state observed when the strip opened; a change since then cancels the request.
    pub observed_locked: Option<bool>,
    /// Remaining state updates before the strip disarms itself.
    pub ticks_left: u32,
}

/// Armed two-step confirmation for a cover move.
///
/// `cover@1` is a `SafetyClass::Critical` schema just like `lock@1`, so a garage door gets the
/// same deliberate second step rather than opening on one stray click.
#[derive(Debug, Clone, PartialEq)]
pub struct CoverConfirm {
    pub path: String,
    /// The position that will be requested if the person confirms, in `[0.0, 1.0]`.
    pub target_position: f32,
    /// The position observed when the strip opened; a change since then cancels the request.
    pub observed_position: Option<f32>,
    /// Remaining state updates before the strip disarms itself.
    pub ticks_left: u32,
}

/// One action a dry-run would have emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunAction {
    pub step: String,
    pub kind: String,
    pub target_path: String,
    pub schema: String,
    pub payload: Value,
    pub deadline_ms: Option<u64>,
    pub at_ms: u64,
    pub at_timestamp: Option<String>,
    /// Human provenance summary (never raw JSON).
    pub provenance: String,
    pub unresolved: bool,
}

/// One condition/transform trace line produced by a dry-run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunTrace {
    pub at_ms: u64,
    pub stage: String,
    pub detail: String,
    pub outcome: bool,
}

/// One trigger the dry-run suppressed, with the reason it was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunSuppressed {
    pub at_ms: u64,
    pub event_id: String,
    pub reason: String,
}

/// Complete result of one dry-run simulation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DryRunReport {
    pub flow_id: String,
    pub actions: Vec<DryRunAction>,
    pub traces: Vec<DryRunTrace>,
    pub suppressed: Vec<DryRunSuppressed>,
    pub events_considered: usize,
    pub triggers_matched: usize,
    pub truncated: bool,
    pub error: Option<String>,
}

/// Replay of the saved routine open in the editor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DryRunState {
    #[default]
    Idle,
    Running,
    Done(DryRunReport),
    Failed(String),
}

impl DryRunState {
    pub fn running(&self) -> bool {
        matches!(self, Self::Running)
    }

    pub fn report(&self) -> Option<&DryRunReport> {
        match self {
            Self::Done(report) => Some(report),
            _ => None,
        }
    }

    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Failed(message) => Some(message),
            _ => None,
        }
    }
}

/// The Connect screen: where a person enters the hub's address and access token.
pub struct ConnectForm {
    pub address: TextEdit,
    pub token: TextEdit,
    /// `true` for the web app served by the hub: the address is the page's own, so only the
    /// access token is asked for.
    pub fixed_address: bool,
    /// Height still visible above the software keyboard in a browser.
    pub visible_height: Option<f32>,
    /// `true` while the iOS camera QR scanner sheet is open.
    pub scanning: bool,
}

impl ConnectForm {
    fn new(address: &str) -> Self {
        Self {
            address: TextEdit::new(address),
            token: TextEdit::new(""),
            fixed_address: false,
            visible_height: None,
            scanning: false,
        }
    }
}

impl State {
    fn looks_for_local_hub(&self) -> bool {
        !cfg!(any(target_arch = "wasm32", target_os = "ios")) && matches!(self.connection, SessionState::SignedOut { .. }) && !self.connect.fixed_address
    }

    pub fn can_submit(&self) -> bool {
        matches!(self.connection, SessionState::SignedOut { .. })
            && !self.connect.address.text.trim().is_empty()
            && !self.connect.token.text.trim().is_empty()
    }
}

/// Adapter health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterHealthKind {
    Running,
    Degraded,
    Stopped,
}

impl AdapterHealthKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Degraded => "Degraded",
            Self::Stopped => "Stopped",
        }
    }
}

/// Adapter row displayed in the System -> Adapters view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterSummary {
    pub name: String,
    pub principal: String,
    pub mounted_paths: usize,
    pub sandbox: String,
    pub grants: usize,
    pub health: AdapterHealthKind,
}

/// Configured Home / Wrath hub profile shown in the sidebar Home Switcher.
#[derive(Clone, PartialEq, Eq)]
pub struct HomeProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    pub token: Option<String>,
}

impl std::fmt::Debug for HomeProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HomeProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// One room entry in the left-rail ROOMS list: a room from the hub, or "No room" last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomNode {
    /// What [`State::selected_room`] holds when this entry is selected: the room's id, or
    /// [`crate::rooms::NO_ROOM_KEY`].
    pub key: String,
    pub label: String,
    pub count: usize,
}

/// Side effects emitted by [`update`] and executed by the platform transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    LoadStatistics { path: String, bucket: &'static str, metric: Option<&'static str>, generation: u64 },
    LoadCameraSnapshot { path: String, device_id: String, generation: u64 },
    Bootstrap,
    StartSse,
    SendRequest {
        body: SubmitRequestBody,
        rollback: Option<OptimisticRollback>,
    },
    /// Same transport as [`Effect::SendRequest`], but failures arrive as
    /// [`Msg::ManagementRequestFailed`] so they never raise the global error banner.
    SendManagementRequest {
        body: SubmitRequestBody,
    },
    SubmitApproval {
        approval_id: String,
        body: ApprovalDecisionRequest,
    },
    /// Delivers [`Msg::ReconnectDue`] with `generation` after `delay_ms`.
    ScheduleReconnect {
        delay_ms: u64,
        generation: u64,
    },
    /// Reads `GET /v1/approvals`: who asked for each waiting change, and what it changes, in
    /// the hub's words. Delivers [`Msg::ApprovalsLoaded`].
    LoadApprovals,
    /// Delivers [`Msg::ClockTick`] after `delay_ms`.
    ScheduleClock {
        delay_ms: u64,
    },
    /// Keeps the working connection for the next launch.
    SaveConnection(SavedConnection),
    /// Removes the saved connection (sign out).
    ForgetConnection,
    /// Keeps the display preferences (temperature unit) for the next launch.
    SavePreferences(crate::connection::Preferences),
    /// One call to the hub's integration routes (Settings > Integrations).
    Admin(crate::manage::AdminCall),
    /// Reads `GET /v1/admin/error-logs` (Settings > General).
    LoadErrorLogs { generation: u64 },
    /// Updates `PUT /v1/admin/error-logs/settings` (Settings > General).
    SetErrorLogsEnabled { enabled: bool, generation: u64 },
    /// Clears `DELETE /v1/admin/error-logs` (Settings > General).
    ClearErrorLogs { generation: u64 },
    /// Desktop only: asks whether a hub answers on this computer, at the address its own
    /// configuration names (127.0.0.1:8787 by default). Delivers [`Msg::LocalHubFound`].
    FindLocalHub,
    /// Desktop only: reads the access token of the hub on this computer from its files and
    /// signs in with it ([`Msg::LocalHubSignIn`]), or says why not ([`Msg::LocalHubProblem`]).
    ConnectLocalHub,
    /// iOS only: opens the native camera QR scanner and delivers [`Msg::QrScanned`].
    ScanQr,
}

/// Messages driving every state transition in `wrath-ui`.
#[derive(Debug, Clone)]
pub enum Msg {
    ToggleMaintenance,
    ToggleLightsOnly,
    ToggleClimateOnly,
    SelectHistory { path: String, bucket: &'static str },
    StatisticsLoaded { generation: u64, result: crate::devices::history::Statistics },
    StatisticsFailed { path: String, generation: u64 },
    RefreshCamera(String),
    CameraSnapshotLoaded { path: String, generation: u64, image: Option<rune::Image> },
    SelectSection(Section),
    SelectRoom(Option<String>),
    SetHomeLayout(HomeLayout),
    SelectSystemTab(SystemTab),
    ToggleColorScheme,
    SetColorScheme(ColorScheme),
    SetEventFilter(EventFilter),
    SelectEvent(Option<String>),
    /// Unfreezes the Timeline list after inspecting an event so newly arrived events appear.
    ResumeTimeline,
    ToggleInspectorRawJson,
    ToggleRequestTrace(String),
    InspectEventById(String),
    ToggleSwitch {
        path: String,
        on: bool,
    },
    SetDimmer {
        path: String,
        level: f32,
        commit: bool,
    },
    StepThermostat {
        path: String,
        delta_c: f64,
    },
    RequestLock {
        path: String,
        locked: bool,
    },
    /// Opens the inline confirm strip for a lock change instead of firing it on one stray click.
    ArmLockConfirm {
        path: String,
        locked: bool,
    },
    /// Dismisses the inline lock confirm strip without sending anything.
    CancelLockConfirm,
    /// Sends the armed lock change after re-checking its precondition.
    ConfirmLock {
        /// The path the strip was opened for; a mismatch is refused.
        path: String,
        /// The `locked` value the strip offered; a mismatch is refused.
        locked: bool,
    },
    /// Opens the inline confirm strip for a cover move instead of firing it on one stray click.
    ArmCoverConfirm {
        path: String,
        position: f32,
    },
    /// Dismisses the inline cover confirm strip without sending anything.
    CancelCoverConfirm,
    /// Sends the armed cover move after re-checking its precondition.
    ConfirmCover {
        /// The path the strip was opened for; a mismatch is refused.
        path: String,
        /// The position the strip offered; a mismatch is refused.
        position: f32,
    },
    /// Abandons a cover drag without sending anything (Escape, focus loss, lost pointer).
    CancelCoverDrag {
        path: String,
    },
    /// Abandons a dimmer drag without sending anything (Escape, focus loss, lost pointer).
    CancelDimmerDrag {
        path: String,
    },
    SetCoverPosition {
        path: String,
        position: f32,
        commit: bool,
    },
    DecideApproval {
        approval_id: String,
        approved: bool,
    },
    ToggleFlow {
        flow_id: String,
    },
    // Routines sub-views, scenes and dry-run
    SelectRoutinesTab(RoutinesTab),
    RefreshRoutines,
    CaptureScene {
        id: String,
        name: String,
    },
    ActivateScene {
        id: String,
    },
    PickSceneSettings,
    SetSceneSetting(String, SceneSetting),
    /// Opens the Scene Inspector for one captured scene.
    InspectScene(String),
    /// Closes the Scene Inspector.
    CloseSceneInspector,
    /// Includes or excludes one entry from the next capture of the inspected scene.
    ToggleSceneEntry(usize),
    /// Arms the two-step Delete inside the Scene Inspector.
    ArmSceneDelete,
    /// Disarms the two-step Delete inside the Scene Inspector.
    CancelSceneDelete,
    /// Removes one scene, optimistically, with rollback if the hub rejects it.
    DeleteScene(String),
    /// Saves the chosen devices and settings.
    SaveSceneEdits,
    /// Expands or collapses one row in Settings › Developer › Running parts.
    ToggleAdapterExpanded(String),
    /// Opens or closes one table under Settings › Developer.
    ToggleDevPanel(DevPanel),
    RunDryRun,
    ClearDryRun,
    ManagementRequestFailed {
        message: String,
    },
    // Visual Routine builder
    OpenNewRoutine,
    EditRoutine(String),
    CloseRoutineBuilder,
    SetRoutineTriggerKind(TriggerKind),
    StepRoutineSunsetOffset(i16),
    StepRoutineTime {
        delta_minutes: i16,
    },
    SetRoutineRoom(String),
    StepRoutineVacantMinutes(i16),
    StepRoutineHoldMinutes(i16),
    SetRoutineConditionMode(ConditionMode),
    SetRoutineActionKind(ActionKind),
    SetRoutineTarget(String),
    SetRoutineTurnOn(bool),
    SetRoutineBrightness(u8),
    /// Adds one `ONLY IF` condition to the draft.
    AddRoutineCondition(RoutineCondition),
    /// Removes the `ONLY IF` condition at `index`.
    RemoveRoutineCondition(usize),
    /// Replaces the `ONLY IF` condition at `index`.
    SetRoutineCondition {
        index: usize,
        condition: RoutineCondition,
    },
    /// Appends one more `THEN` action to the cascade.
    AddRoutineAction(RoutineAction),
    /// Removes the `THEN` action at `index` (index 0 is the primary action).
    RemoveRoutineAction(usize),
    /// Replaces the `THEN` action at `index`.
    SetRoutineAction {
        index: usize,
        action: RoutineAction,
    },
    /// Parses the natural-language prompt bar into a reviewable proposal. Mutates nothing.
    SubmitRoutinePrompt,
    /// Applies the pending proposal to the draft.
    ApplyRoutineProposal,
    /// Throws the pending proposal away.
    DiscardRoutineProposal,
    SaveRoutine,
    DeleteRoutine(String),
    // Connect screen and connection lifecycle
    /// Connects with the address and token typed on the Connect screen.
    SubmitConnect,
    /// Loads the demo home instead of connecting to a hub.
    ExploreDemo,
    /// Shows the Connect screen (from the demo home or the home switcher).
    OpenConnect,
    /// Forgets the saved connection and returns to the Connect screen.
    SignOut,
    /// A scheduled reconnect attempt is due.
    ReconnectDue(u64),
    /// A scheduled approval countdown is due.
    ClockTick,
    /// `GET /v1/hub` answered.
    HubInfoLoaded(HubInfo),
    /// `GET /v1/integrations` answered with `integration.status@1` payloads.
    IntegrationsLoaded(Vec<Value>),
    /// `GET /v1/approvals` answered: the hub's own list of what is waiting.
    ApprovalsLoaded(Vec<crate::integrations::HubApproval>),
    /// Opens or closes the room list of a narrow window.
    ToggleRoomPicker,
    /// Closes the narrow window's room sheet (the window became wide).
    CloseRoomPicker,
    // Multi-home switcher
    OpenHomeSwitcher,
    CloseHomeSwitcher,
    SelectHome(String),
    ToggleAddHomeForm,
    SubmitAddHome,
    DismissError,
    RetryConnect,
    SnapshotLoaded(Box<ServerSnapshot>),
    SseControl(StreamControl),
    EventReceived(Box<Event>),
    /// The response to this client's POST, including the hub-assigned request ID.
    RequestAnswered { correlation_id: String, outcome: Box<Event> },
    ApprovalConfirmed {
        approval_id: String,
        approved: bool,
    },
    TransportOffline(HubError),
    /// The request on its way for a device got its answer or failed; the device's next
    /// change, if one is waiting, goes now (see [`crate::send_order`]).
    RequestSettled {
        path: String,
    },
    RequestFailed {
        message: String,
        rollback: Option<OptimisticRollback>,
        approval_id: Option<String>,
    },
    /// The hub refused the change sent to `path` (`POST /v1/requests` answered 403): nothing
    /// changed, and `message` is the hub's own sentence saying why.
    RequestRefused { path: String, message: String },
    /// A device control on Home (see [`crate::devices::ui::DeviceMsg`]).
    Device(crate::devices::ui::DeviceMsg),
    /// Settings > General: the unit every temperature is shown in. Saved for the next launch.
    SetTempUnit(crate::devices::format::TempUnit),
    /// Settings > General: loads or refreshes local error log status from the hub.
    LoadErrorLogs,
    /// Settings > General: `GET /v1/admin/error-logs` answered.
    ErrorLogsLoaded {
        snapshot: Box<crate::error_logs::ErrorLogsSnapshot>,
        generation: u64,
    },
    /// Settings > General: `GET /v1/admin/error-logs` failed (hidden when 401/403/501).
    ErrorLogsLoadFailed {
        message: String,
        hidden: bool,
        generation: u64,
    },
    /// Settings > General: toggles whether the hub keeps local error logs.
    SetErrorLogsEnabled(bool),
    /// Settings > General: `PUT /v1/admin/error-logs/settings` succeeded.
    ErrorLogsSettingSaved { enabled: bool, generation: u64 },
    /// Settings > General: clears saved local error log files on the hub.
    ClearErrorLogs,
    /// Settings > General: `DELETE /v1/admin/error-logs` succeeded.
    ErrorLogsCleared { generation: u64 },
    /// Settings > General: a failed toggle rolls back its own optimistic value.
    ErrorLogsToggleFailed { message: String, generation: u64 },
    ErrorLogsClearFailed { message: String, generation: u64 },
    /// Settings > General: user copied the redacted export text to the clipboard.
    ErrorLogsCopied,
    /// Settings > Integrations: adding, changing and removing integrations.
    Manage(crate::manage::ManageMsg),
    /// A sign-in link (`#token=`) was opened in a tab that already runs the app.
    SignInLink(ConnectionConfig),
    /// A hub answered on this computer, at this address.
    LocalHubFound(String),
    /// The desktop token read completed for a local connection attempt.
    LocalHubSignIn(ConnectionConfig),
    /// "Connect to the hub on this Mac".
    ConnectLocalHub,
    /// The hub on this computer could not be signed in to without typing; why, in words.
    LocalHubProblem(String),
    /// Opens the iOS camera QR scanner from the Connect screen.
    StartQrScan,
    /// Result of an iOS camera QR scan (`Ok(None)` means cancelled).
    QrScanned(Result<Option<String>, String>),
    /// Incoming custom URL (such as `wrath://connect#...`) opened by the OS.
    OpenUrl(String),
    /// Settings > General: toggles the sign-in QR code for connecting another device.
    TogglePairQr,
    /// Home (narrow): toggles the inline search bar.
    ToggleHomeSearch,
    /// Activity (narrow): toggles the inline search bar.
    ToggleEventSearch,
    /// Routine editing beyond the builder basics (see [`crate::routine_edit::RoutineMsg`]).
    Routine(crate::routine_edit::RoutineMsg),
    /// Rooms: moving and naming devices, and Settings > Rooms (see [`crate::rooms::RoomsMsg`]).
    Rooms(crate::rooms::RoomsMsg),
}

/// Complete UI application state.
pub struct State {
    pub maintenance_only: bool,
    pub lights_only: bool,
    pub climate_only: bool,
    pub detail_generation: u64,
    pub statistics: BTreeMap<String, crate::devices::history::History>,
    pub snapshots: BTreeMap<String, crate::devices::history::Snapshot>,
    pub config: ConnectionConfig,
    /// The home's time zone, as the hub says it: Activity's days and times are read in it.
    pub home_zone: Option<crate::activity::HomeZone>,
    pub app_handle: Option<AppHandle<State>>,
    pub color_scheme: ColorScheme,
    pub section: Section,
    pub home_layout: HomeLayout,
    pub system_tab: SystemTab,
    /// The room Home, Activity and approvals are narrowed to: a room id, or
    /// [`crate::rooms::NO_ROOM_KEY`].
    pub selected_room: Option<String>,
    pub connection: SessionState,
    pub thing_search: TextEdit,
    pub event_search: TextEdit,
    pub event_filter: EventFilter,
    pub selected_event_id: Option<String>,
    /// When an event is selected in Timeline, freezes the visible top of the list at this
    /// event ID so incoming updates never shift rows under the cursor.
    pub timeline_frozen_head_id: Option<String>,
    pub inspector_raw_json_open: bool,
    pub expanded_request_traces: BTreeSet<String>,
    /// Transient cover slider drag values so live mode shows smooth thumb feedback before confirmation.
    pub cover_drag: BTreeMap<String, f32>,
    /// Pre-drag values stashed during continuous dimmer drags so failed commits roll back accurately.
    pub drag_origin: BTreeMap<(String, String), Option<Value>>,
    /// In-flight compare-and-set tracking per `(path, schema)`; see [`PendingSet`].
    pub pending_sets: BTreeMap<(String, String), PendingSet>,
    /// Rollbacks for optimistic writes still awaiting an answer, keyed by Thing path.
    ///
    /// The bus answers a denied request with a synthetic rejection event whose schema is
    /// `request.rejected@1`, not the schema that was requested, so the key is the path alone.
    pub inflight_rollbacks: BTreeMap<String, Vec<OptimisticRollback>>,
    /// Devices with a change on its way, and their next changes waiting their turn.
    pub device_sends: crate::send_order::DeviceSends,
    /// Armed two-step lock confirmation, if any.
    pub lock_confirm: Option<LockConfirm>,
    /// Armed two-step cover confirmation, if any.
    pub cover_confirm: Option<CoverConfirm>,
    pub things: Vec<ThingRecord>,
    pub schemas: BTreeMap<String, SchemaDescriptor>,
    /// Latest retained/observed payload per `(path, schema)`.
    pub values: BTreeMap<(String, String), Value>,
    pub events: VecDeque<Event>,
    pub approvals: Vec<PendingApproval>,
    pub resolved_approvals: Vec<ResolvedApproval>,
    /// Unix milliseconds and minutes east of UTC supplied by the shell.
    pub clock_ms: u64,
    pub utc_offset_minutes: i32,
    /// A [`Msg::ClockTick`] is on its way.
    pub clock_scheduled: bool,
    pub grants: Vec<Grant>,
    pub flows: Vec<FlowSummary>,
    pub adapters: Vec<AdapterSummary>,
    pub routine_builder: RoutineBuilderState,
    /// The natural-language proposal awaiting review, if any.
    pub routine_proposal: Option<RoutineProposal>,
    /// Active Routines sub-view.
    pub routines_tab: RoutinesTab,
    /// Captured scenes reported by the hub.
    pub scenes: Vec<SceneSummary>,
    /// Open Scene Inspector / Editor; `id` is empty when it is closed.
    pub scene_inspector: SceneInspector,
    /// Editable name of the inspected scene; committed only by [`Msg::SaveSceneEdits`].
    pub scene_name: TextEdit,
    /// Scenes removed optimistically, restored in place if the hub rejects the removal.
    pub scene_removed: BTreeMap<String, RemovedScene>,
    /// Principals whose row is expanded in Settings › Developer › Running parts.
    pub expanded_adapters: BTreeSet<String>,
    /// Open tables under Settings › Developer.
    pub dev_panels: BTreeSet<DevPanel>,
    /// Scene id awaiting a second tap because activating it touches a `SafetyClass::Critical`
    /// schema.
    pub scene_activate_armed: Option<String>,
    /// Replay of the saved routine open in the editor.
    pub dry_run: DryRunState,
    /// Run now, the two-step Delete, expanded lists and the scene re-capture confirm.
    pub routine_ui: crate::routine_edit::RoutineUi,
    /// Quiet, non-blocking status line for the Routines view (never the global error banner).
    pub routines_status: Option<String>,
    /// `true` once the hub answered `flow.list.response@1` with `ok = true`.
    pub routines_live: bool,
    /// Previous `active` flag per flow id, so a failed upsert can revert the optimistic toggle.
    pub flow_rollback: BTreeMap<String, bool>,
    /// Routines removed optimistically, restored in place if the hub rejects the removal.
    pub flow_removed: BTreeMap<String, RemovedFlow>,
    pub next_scene_seq: u64,
    pub homes: Vec<HomeProfile>,
    pub active_home_id: String,
    pub home_switcher_open: bool,
    /// The room list sheet of a narrow window.
    pub room_picker_open: bool,
    pub add_home_open: bool,
    pub add_home_name: TextEdit,
    pub add_home_url: TextEdit,
    pub add_home_token: TextEdit,
    pub next_home_seq: u64,
    pub timeline_lag_note: Option<String>,
    pub last_error: Option<String>,
    /// Stable text input bindings, independent of the current session.
    pub connect: ConnectForm,
    /// Invalidates timers and replies when the session changes.
    pub session_generation: u64,
    /// `false` when the connection came from `WRATH_URL` / `WRATH_TOKEN`, which must not be
    /// written to the saved connection.
    pub persist_connection: bool,
    /// Device control state: in-flight commands, failures, confirms, keypad, display unit.
    pub devices: crate::devices::ui::DeviceUi,
    /// Settings > Integrations: catalog, found devices, the add flow and details.
    pub manage: crate::manage::ManageUi,
    /// The home's rooms, where each device is, and the room controls.
    pub rooms: crate::rooms::Rooms,
    /// Settings > General: strictly local-only redacted hub error logs.
    pub error_logs: ErrorLogsState,
    /// Settings > General: whether the sign-in QR code is currently revealed.
    pub pair_qr_open: bool,
    /// Home (narrow): whether the search pill is expanded.
    pub home_search_open: bool,
    /// Activity (narrow): whether the search pill is expanded.
    pub event_search_open: bool,
}

impl Default for State {
    /// The demo home. Tests and headless scenes start here; a real launch goes through
    /// [`State::new`], which never shows sample data unless the person asks for it.
    fn default() -> Self {
        Self::new_preview(ConnectionConfig::default())
    }
}

impl State {
    /// The state a real launch starts in: connecting to `config` when there is one, otherwise
    /// the Connect screen with the default address. Never sample data.
    pub fn new(config: Option<ConnectionConfig>, app_handle: Option<AppHandle<State>>) -> Self {
        let suggested = config
            .as_ref()
            .map_or_else(|| DEFAULT_HUB_URL.to_owned(), |c| c.base_url.clone());
        let mut s = Self::new_preview(config.clone().unwrap_or_else(|| ConnectionConfig {
            base_url: suggested.clone(),
            token: None,
        }));
        s.app_handle = app_handle;
        clear_hub_derived_state(&mut s);
        s.connect = ConnectForm::new(&suggested);
        s.connection = if config.is_some() { SessionState::connecting() } else { SessionState::signed_out() };
        s
    }

    /// Effects to run once the window is up: connect when a connection is known, otherwise
    /// (desktop only) look for a hub on this computer.
    pub fn startup_effects(&self) -> Vec<Effect> {
        if matches!(self.connection, SessionState::Connecting(_)) {
            vec![Effect::Bootstrap]
        } else if self.looks_for_local_hub() {
            vec![Effect::FindLocalHub]
        } else {
            Vec::new()
        }
    }

    /// The demo home: deterministic sample data, labelled Demo everywhere it shows.
    pub fn new_preview(config: ConnectionConfig) -> Self {
        let bundle = build_preview_bundle();
        let connect = ConnectForm::new(&config.base_url);
        let default_home = HomeProfile {
            id: "home-primary".to_owned(),
            name: "Home".to_owned(),
            url: config.base_url.clone(),
            token: config.token.clone(),
        };
        let mut state = Self {
            maintenance_only: false,
            lights_only: false,
            climate_only: false,
            detail_generation: 0,
            statistics: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            config,
            home_zone: None,
            app_handle: None,
            color_scheme: ColorScheme::Dark,
            section: Section::Home,
            home_layout: HomeLayout::Grid,
            system_tab: SystemTab::Integrations,
            selected_room: None,
            connection: SessionState::Demo,
            thing_search: TextEdit::new(""),
            event_search: TextEdit::new(""),
            event_filter: EventFilter::All,
            selected_event_id: None,
            timeline_frozen_head_id: None,
            inspector_raw_json_open: false,
            expanded_request_traces: BTreeSet::new(),
            cover_drag: BTreeMap::new(),
            drag_origin: BTreeMap::new(),
            pending_sets: BTreeMap::new(),
            inflight_rollbacks: BTreeMap::new(),
            device_sends: BTreeMap::new(),
            lock_confirm: None,
            cover_confirm: None,
            things: bundle.things,
            schemas: bundle.schemas,
            values: bundle.values,
            events: bundle.events.into_iter().collect(),
            approvals: bundle.approvals,
            resolved_approvals: Vec::new(),
            clock_ms: crate::approval_words::timestamp_ms(crate::fixtures::DEMO_NOW).unwrap_or(0),
            utc_offset_minutes: 0,
            clock_scheduled: false,
            grants: bundle.grants,
            flows: bundle.flows,
            adapters: bundle.adapters,
            routine_builder: RoutineBuilderState::default(),
            routine_proposal: None,
            routines_tab: RoutinesTab::Routines,
            scenes: Vec::new(),
            scene_inspector: SceneInspector::default(),
            scene_name: TextEdit::new(""),
            scene_removed: BTreeMap::new(),
            expanded_adapters: BTreeSet::new(),
            dev_panels: BTreeSet::new(),
            scene_activate_armed: None,
            dry_run: DryRunState::default(),
            routine_ui: crate::routine_edit::RoutineUi::default(),
            routines_status: None,
            routines_live: false,
            flow_rollback: BTreeMap::new(),
            flow_removed: BTreeMap::new(),
            next_scene_seq: 1,
            homes: vec![default_home],
            active_home_id: "home-primary".to_owned(),
            home_switcher_open: false,
            room_picker_open: false,
            add_home_open: false,
            add_home_name: TextEdit::new(""),
            add_home_url: TextEdit::new(""),
            add_home_token: TextEdit::new(""),
            next_home_seq: 2,
            timeline_lag_note: None,
            last_error: None,
            connect,
            session_generation: 0,
            persist_connection: true,
            devices: crate::devices::ui::DeviceUi::default(),
            manage: crate::manage::ManageUi::default(),
            rooms: crate::rooms::Rooms::default(),
            error_logs: ErrorLogsState::Idle,
            pair_qr_open: false,
            home_search_open: false,
            event_search_open: false,
        };
        state.refresh_room_index();
        state
    }

    /// `true` while a real hub is out of reach: what Home shows is the last state it reported,
    /// and nothing can be sent until it is back.
    pub fn showing_stale_state(&self) -> bool {
        !self.connection.is_demo() && !self.connection.is_connected()
    }

    /// The display choices to save for the next launch.
    pub fn preferences(&self) -> crate::connection::Preferences {
        crate::connection::Preferences {
            temperature_unit: Some(self.devices.unit.key().to_owned()),
            theme: Some(if self.color_scheme == ColorScheme::Light { "light" } else { "dark" }.to_owned()),
        }
    }

    /// Applies saved display choices (launch).
    pub fn apply_preferences(&mut self, prefs: &crate::connection::Preferences) {
        if let Some(unit) = prefs
            .temperature_unit
            .as_deref()
            .and_then(crate::devices::format::TempUnit::from_key)
        {
            self.devices.unit = unit;
        }
        self.color_scheme = if prefs.light() { ColorScheme::Light } else { ColorScheme::Dark };
    }

    /// Returns the display name of the currently selected Home profile.
    /// `true` when the hub refused this token its routines and scenes (a guest's): nothing
    /// about them is offered, and Routines says why once.
    pub fn routines_not_allowed(&self) -> bool {
        self.routines_status.as_deref() == Some(ROUTINES_NOT_ALLOWED)
    }

    pub fn active_home_name(&self) -> &str {
        self.homes
            .iter()
            .find(|h| h.id == self.active_home_id)
            .map(|h| h.name.as_str())
            .unwrap_or("Home")
    }

    /// Returns whether `schema` is classified as `SafetyClass::Critical`.
    pub fn is_critical_schema(&self, schema: &str) -> bool {
        if let Some(desc) = self.schemas.get(schema) {
            return desc.safety == SafetyClass::Critical;
        }
        matches!(
            schema,
            "lock@1" | "cover@1" | "blind@1" | "valve@1" | "security_system@1"
        )
    }

    /// Looks up the latest payload for `(path, schema)`.
    pub fn latest_value(&self, path: &str, schema: &str) -> Option<&Value> {
        self.values.get(&(path.to_owned(), schema.to_owned()))
    }

    /// The ROOMS list for the left rail and the room sheet: the hub's rooms in the person's
    /// order (empty ones included), then "No room" when any device is in none.
    pub fn rooms(&self) -> Vec<RoomNode> {
        let mut out: Vec<RoomNode> = self
            .room_list()
            .iter()
            .map(|room| RoomNode {
                key: room.id.clone(),
                label: room.name.clone(),
                count: room.device_count,
            })
            .collect();
        let none = self.no_room_count();
        if none > 0 {
            out.push(RoomNode {
                key: crate::rooms::NO_ROOM_KEY.to_owned(),
                label: crate::rooms::NO_ROOM.to_owned(),
                count: none,
            });
        }
        out
    }

    /// Count of rows Home shows across every room.
    pub fn home_things_count(&self) -> usize {
        self.rooms.layout.room_index.as_ref().map_or(0, |i| i.home_rows.len())
    }

    /// `true` when Home gives this Thing its own row. A printer's temperature probes or a
    /// sensor's battery show on their device's row instead, so they are not counted either.
    pub fn is_home_row(&self, thing: &ThingRecord) -> bool {
        self.rooms.layout.room_index.as_ref().is_some_and(|i| i.home_rows.contains(&thing.primary_path))
    }

    /// True when `thing` is a light currently switched on (or holding an optimistic level > 0).
    pub fn is_active_light(&self, thing: &ThingRecord) -> bool {
        if crate::devices::view_for(self, thing).kind != crate::devices::model::DeviceKind::Light {
            return false;
        }
        let path = thing.primary_path.as_str();
        self.latest_value(path, "switch@1")
            .or_else(|| self.latest_value(path, "outlet@1"))
            .and_then(|v| v.get("on"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
            || self.effective_dimmer_level(path).is_some_and(|lvl| lvl > 0.0)
    }

    /// True when `thing` is a thermostat or a temperature/humidity sensor.
    pub fn is_climate_device(&self, thing: &ThingRecord) -> bool {
        let kind = crate::devices::view_for(self, thing).kind;
        if kind == crate::devices::model::DeviceKind::Thermostat {
            return true;
        }
        if kind != crate::devices::model::DeviceKind::Sensor {
            return false;
        }
        let path = thing.primary_path.as_str();
        self.latest_value(path, "temperature@1").is_some()
            || self.latest_value(path, "humidity@1").is_some()
            || thing.schemas_emitted.iter().any(|s| s == "temperature@1" || s == "humidity@1")
    }

    /// Home rows filtered by the selected room and the search, grouped by room in the order
    /// the rail lists rooms, with the devices in no room together last.
    pub fn grouped_things(&self) -> Vec<(String, Vec<&ThingRecord>)> {
        let query = search_key(self.thing_search.text.trim());
        let rooms = self.room_list();
        let mut groups: BTreeMap<Option<String>, Vec<&ThingRecord>> = BTreeMap::new();
        for thing in &self.things {
            if !self.is_home_row(thing) {
                continue;
            }
            if self.maintenance_only && !crate::devices::needs_maintenance(self, thing) {
                continue;
            }
            if self.lights_only && !self.is_active_light(thing) {
                continue;
            }
            if self.climate_only && !self.is_climate_device(thing) {
                continue;
            }
            let room = self.room_id_for(thing);
            if let Some(key) = &self.selected_room {
                let in_room = match room.as_deref() {
                    None => key == crate::rooms::NO_ROOM_KEY,
                    Some(id) => {
                        id == key || wrath_routines::same_name::same(&self.room_name(id), key)
                    }
                };
                if !in_room {
                    continue;
                }
            }
            let room_label = room
                .as_deref()
                .map_or_else(|| crate::rooms::NO_ROOM.to_owned(), |id| self.room_name(id));
            if !query.is_empty() {
                let name_hit = search_key(&self.device_name(&thing.primary_path)).contains(&query);
                let room_hit = search_key(&room_label).contains(&query);
                let path_hit = thing.primary_path.to_ascii_lowercase().contains(&query);
                let schema_hit = thing
                    .schemas_emitted
                    .iter()
                    .chain(thing.schemas_accepted.iter())
                    .any(|s| s.to_ascii_lowercase().contains(&query));
                if !name_hit && !room_hit && !path_hit && !schema_hit {
                    continue;
                }
            }
            groups.entry(room).or_default().push(thing);
        }
        let mut out: Vec<(String, Vec<&ThingRecord>)> = Vec::new();
        for room in rooms {
            if let Some(items) = groups.remove(&Some(room.id.clone())) {
                out.push((room.name.clone(), items));
            }
        }
        if let Some(items) = groups.remove(&None) {
            out.push((crate::rooms::NO_ROOM.to_owned(), items));
        }
        out
    }

    /// Returns pending approvals filtered by active room.
    pub fn filtered_approvals(&self) -> Vec<&PendingApproval> {
        self.approvals
            .iter()
            .filter(|a| {
                self.selected_room
                    .as_deref()
                    .is_none_or(|room| self.path_in_room(&a.ask.path, room))
            })
            .collect()
    }

    /// Returns Timeline events matching active room, filter pill, and search query (newest first).
    ///
    /// Filters out internal clock ticks and noisy raw `state@1` chatter when a Thing already has
    /// normalized domain schemas so Timeline stays human-readable.
    /// Returns events matching current Timeline filters, newest first.
    /// When `timeline_frozen_head_id` is set (an item is being inspected), freezes the
    /// visible head at that event so newly arriving updates never shift the list.
    pub fn filtered_events(&self) -> Vec<&Event> {
        let cutoff = self.timeline_frozen_cutoff_index();
        self.filter_events_slice(0..cutoff)
    }

    /// Count of newly arrived filtered events waiting above the frozen Timeline head.
    pub fn pending_timeline_count(&self) -> usize {
        let Some(_) = &self.timeline_frozen_head_id else {
            return 0;
        };
        let cutoff = self.timeline_frozen_cutoff_index();
        if cutoff >= self.events.len() {
            return 0;
        }
        self.filter_events_slice(cutoff..self.events.len()).len()
    }

    fn timeline_frozen_cutoff_index(&self) -> usize {
        let Some(anchor_id) = self.timeline_frozen_head_id.as_deref() else {
            return self.events.len();
        };
        self.events
            .iter()
            .rposition(|ev| ev.id == anchor_id)
            .map(|idx| idx + 1)
            .unwrap_or(self.events.len())
    }

    fn filter_events_slice(&self, range: std::ops::Range<usize>) -> Vec<&Event> {
        let query = self.event_search.text.trim().to_ascii_lowercase();
        let normalized_paths: HashSet<&str> = self
            .events
            .iter()
            .filter(|ev| {
                matches!(
                    ev.schema.as_str(),
                    "brightness@1"
                        | "switch@1"
                        | "cover@1"
                        | "lock@1"
                        | "thermostat@1"
                        | "temperature@1"
                        | "humidity@1"
                        | "motion@1"
                        | "contact@1"
                        | "occupancy@1"
                )
            })
            .map(|ev| ev.path.as_str())
            .collect();

        self.events
            .range(range)
            .rev()
            .filter(|ev| {
                if is_management_traffic(&ev.path, &ev.schema) {
                    return false;
                }
                // The hub's own bookkeeping (integration status, health) is not home activity.
                if crate::activity::is_hub_housekeeping(&ev.path, &ev.schema) {
                    return false;
                }
                if ev.schema.starts_with("clock.")
                    || ev.schema == "heartbeat@1"
                    || ev.path.starts_with("/adapters/clock")
                    || ev.path.starts_with("/clock/")
                {
                    return false;
                }
                if ev.schema == "state@1" && normalized_paths.contains(ev.path.as_str()) {
                    return false;
                }
                true
            })
            .filter(|ev| {
                if let Some(room) = &self.selected_room
                    && !self.path_in_room(&ev.path, room)
                {
                    return false;
                }
                match self.event_filter {
                    EventFilter::All => true,
                    // What devices reported: their own state changes, nothing anyone asked for.
                    EventFilter::Activity => {
                        !ev.schema.starts_with("grant.") && matches!(ev.kind, EventKind::Fact)
                    }
                    EventFilter::Requests => {
                        ev.schema.starts_with("grant.")
                            || matches!(ev.kind, EventKind::Request { .. } | EventKind::Rejection { .. })
                    }
                }
            })
            .filter(|ev| {
                if query.is_empty() {
                    return true;
                }
                let headline = human_event_headline(self.devices.unit, ev).to_ascii_lowercase();
                let room = self.room_label_of(&ev.path).to_ascii_lowercase();
                headline.contains(&query)
                    || room.contains(&query)
                    || ev.path.to_ascii_lowercase().contains(&query)
                    || ev.schema.to_ascii_lowercase().contains(&query)
                    || ev.emitter.to_ascii_lowercase().contains(&query)
            })
            .collect()
    }

    /// Finds an event by `id`.
    pub fn find_event(&self, id: &str) -> Option<&Event> {
        self.events.iter().find(|e| e.id == id)
    }

    /// Walks true `caused_by` edges from the root ancestor down through `event_id` and its descendants.
    pub fn causal_chain(&self, event_id: &str) -> Vec<&Event> {
        let Some(selected) = self.find_event(event_id) else {
            return Vec::new();
        };

        let mut ancestors: Vec<&Event> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        let mut cursor = Some(selected);
        while let Some(ev) = cursor {
            if !seen.insert(ev.id.as_str()) {
                break;
            }
            ancestors.push(ev);
            cursor = ev
                .causality
                .caused_by
                .as_deref()
                .and_then(|parent_id| self.find_event(parent_id));
        }
        ancestors.reverse();

        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(selected.id.as_str());
        while let Some(parent_id) = queue.pop_front() {
            for ev in &self.events {
                if ev.causality.caused_by.as_deref() == Some(parent_id)
                    && seen.insert(ev.id.as_str())
                {
                    ancestors.push(ev);
                    queue.push_back(ev.id.as_str());
                }
            }
        }

        ancestors
    }

    /// The hub's rooms that hold a device, offered as motion / vacancy trigger sources.
    ///
    /// Never "No room" and never an integration's name.
    pub fn routine_room_options(&self) -> Vec<String> {
        let mut rooms: Vec<String> = self
            .room_list()
            .iter()
            .filter(|room| room.device_count > 0)
            .map(|room| room.name.clone())
            .filter(|label| !is_namespace_noise_label(label))
            .collect();
        rooms.sort();
        rooms.dedup();
        rooms
    }

    /// Real discovered Things that can be the target of `kind`, never a hardcoded group name.
    ///
    /// Every returned option resolves to a live Thing path, so a save can never degrade to
    /// "local only" because the target matched nothing.
    pub fn routine_target_options(&self, kind: ActionKind) -> Vec<RoutineTargetOption> {
        let wanted = compilable_schemas(kind);

        let mut options: Vec<RoutineTargetOption> = Vec::new();
        for thing in &self.things {
            if !is_home_thing(thing) || is_namespace_noise(&thing.primary_path) {
                continue;
            }
            let schemas: Vec<String> = thing
                .schemas_accepted
                .iter()
                .filter(|schema| wanted.contains(&schema.as_str()))
                .cloned()
                .collect();
            if schemas.is_empty() {
                continue;
            }
            if options
                .iter()
                .any(|existing| existing.path == thing.primary_path)
            {
                continue;
            }
            options.push(RoutineTargetOption {
                label: self.device_label(&thing.primary_path),
                path: thing.primary_path.clone(),
                schemas,
            });
        }
        options.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.path.cmp(&b.path)));
        options
    }

    /// Every accepted schema family a routine target of `kind` could use, for verb derivation.
    pub fn routine_target_schemas(&self, kind: ActionKind) -> Vec<String> {
        let mut schemas: Vec<String> = self
            .routine_target_options(kind)
            .into_iter()
            .flat_map(|option| option.schemas)
            .collect();
        schemas.sort();
        schemas.dedup();
        schemas
    }

    /// The level a dimmer slider should render right now, honouring an in-flight compare-and-set.
    pub fn effective_dimmer_level(&self, path: &str) -> Option<f32> {
        self.pending_sets
            .get(&(path.to_owned(), "brightness@1".to_owned()))
            .map(|pending| pending.target)
    }

    /// The position a cover slider should render right now, honouring an in-flight compare-and-set.
    pub fn effective_cover_position(&self, path: &str) -> Option<f32> {
        self.pending_sets
            .get(&(path.to_owned(), "cover@1".to_owned()))
            .or_else(|| self.pending_sets.get(&(path.to_owned(), "blind@1".to_owned())))
            .map(|pending| pending.target)
    }

    /// `true` while `(path, schema)` has an in-flight compare-and-set the server has not settled.
    pub fn is_settling(&self, path: &str, schema: &str) -> bool {
        self.pending_sets
            .contains_key(&(path.to_owned(), schema.to_owned()))
    }

    /// Every mounted path and schema family owned by `principal`, for the adapter inspector.
    pub fn adapter_paths(&self, principal: &str) -> Vec<AdapterPathRow> {
        let mut rows: Vec<AdapterPathRow> = self
            .things
            .iter()
            .filter(|thing| thing.owner.as_deref() == Some(principal))
            .map(|thing| {
                let mut schemas: Vec<String> = thing
                    .schemas_emitted
                    .iter()
                    .chain(thing.schemas_accepted.iter())
                    .cloned()
                    .collect();
                schemas.sort();
                schemas.dedup();
                AdapterPathRow {
                    path: thing.primary_path.clone(),
                    schemas,
                }
            })
            .collect();
        rows.sort_by(|a, b| a.path.cmp(&b.path));
        rows
    }

    /// Scene choices are absolute settings. A protected capability rules out
    /// the entire device even when it also accepts an ordinary switch command.
    pub fn scene_setting_allowed(&self, thing: &ThingRecord, schema: &str) -> bool {
        matches!(schema, "switch@1" | "brightness@1" | "color_temp@1" | "color@1")
            && is_home_thing(thing)
            && thing.schemas_accepted.iter().any(|s| s == schema)
            && !self.schemas.get(schema).is_some_and(|desc| desc.ephemeral)
            && !thing.schemas_accepted.iter().chain(&thing.schemas_emitted).any(|s| {
                self.is_critical_schema(s) || matches!(
                    s.split(['.', '@']).next().unwrap_or_default(),
                    "lock" | "cover" | "blind" | "door" | "window" | "garage" | "garage_door"
                    | "gate" | "valve" | "irrigation" | "alarm" | "security" | "security_system" | "printer3d"
                )
            })
    }

    fn next_scene_id(&mut self) -> String {
        // Pick the first free `scene-<n>` id so a fresh session (or a second
        // client) never silently overwrites a Scene that already exists on the hub.
        let taken: HashSet<&str> = self
            .scenes
            .iter()
            .map(|scene| scene.id.as_str())
            .collect();
        let mut seq = self.next_scene_seq.max(1);
        let mut candidate = format!("scene-{seq}");
        while taken.contains(candidate.as_str()) {
            seq = seq.saturating_add(1);
            candidate = format!("scene-{seq}");
        }
        self.next_scene_seq = seq.saturating_add(1);
        candidate
    }

    /// Preserve exact settings and their provenance, even across unrelated paths.
    pub fn scene_edit_plan(&self) -> Result<SceneEditPlan<'_>, String> {
        let inspector = self.scene_inspector.draft().ok_or("No scene is open")?;
        let name = if self.scene_inspector.creating() {
            let name = self.scene_name.text.trim();
            if self.scenes.iter().any(|s| s.id == inspector.id || wrath_routines::same_name::same(&s.name, name)) {
                return Err("That scene already exists. Choose another name.".into());
            }
            name
        } else {
            // Renaming a saved scene is a separate action.
            self.scenes.iter().find(|s| s.id == inspector.id)
                .ok_or("No scene is open")?.name.trim()
        };
        if name.is_empty() {
            return Err("Give the scene a name first".into());
        }
        if name.chars().count() > 96 {
            return Err("Use up to 96 characters for the scene name.".into());
        }
        let mut entries = Vec::new();
        for (index, entry) in inspector.entries.iter().enumerate() {
            if inspector.excluded.contains(&index) {
                continue;
            }
            if !self.things.iter().any(|thing| thing.primary_path == entry.target_path
                && self.scene_setting_allowed(thing, &entry.schema)) {
                return Err(format!("Leave out the unavailable setting for {}.", entry.label(self)));
            }
            entries.push(entry);
        }
        if entries.is_empty() {
            return Err("Include at least one device.".into());
        }
        if entries.len() > 64 {
            return Err("Choose up to 64 settings for this scene.".into());
        }
        Ok(SceneEditPlan { id: &inspector.id, name, entries })
    }
}

/// Pure state transition function: mutates `state` and returns any transport [`Effect`]s to run.
pub fn update(state: &mut State, msg: Msg) -> Vec<Effect> {
    // A device's changes reach the hub one at a time, in the order they were made.
    if let Msg::RequestSettled { path } = &msg {
        return crate::send_order::settled(&mut state.device_sends, path).into_iter().collect();
    }
    let effects = update_unordered(state, msg);
    crate::send_order::order(&mut state.device_sends, effects)
}

fn update_unordered(state: &mut State, msg: Msg) -> Vec<Effect> {
    tick_pending(state);
    tick_lock_confirm(state);
    tick_cover_confirm(state);
    crate::devices::ui::tick(state);
    match msg {
        Msg::Device(msg) => crate::devices::ui::update(state, msg),
        Msg::ToggleMaintenance => {
            state.maintenance_only = !state.maintenance_only;
            if state.maintenance_only {
                state.lights_only = false;
                state.climate_only = false;
            }
            state.selected_room = None;
            state.thing_search = TextEdit::new("");
            Vec::new()
        }
        Msg::ToggleLightsOnly => {
            state.lights_only = !state.lights_only;
            if state.lights_only {
                state.maintenance_only = false;
                state.climate_only = false;
            }
            state.selected_room = None;
            state.thing_search = TextEdit::new("");
            Vec::new()
        }
        Msg::ToggleClimateOnly => {
            state.climate_only = !state.climate_only;
            if state.climate_only {
                state.maintenance_only = false;
                state.lights_only = false;
            }
            state.selected_room = None;
            state.thing_search = TextEdit::new("");
            Vec::new()
        }
        Msg::SelectHistory { path, bucket } => crate::devices::history::load(state, path, bucket),
        Msg::RefreshCamera(path) => crate::devices::history::load(state, path, "1h"),
        Msg::StatisticsLoaded { generation, result } => {
            state.finish_history(generation, Ok(result));
            Vec::new()
        }
        Msg::StatisticsFailed { path, generation } => {
            state.finish_history(generation, Err(path));
            Vec::new()
        }
        Msg::CameraSnapshotLoaded { path, generation, image } => {
            if let Some(snapshot) = state.snapshots.get_mut(&path)
                && snapshot.generation == generation
            {
                snapshot.loading = false;
                snapshot.loaded_at_ms = state.clock_ms;
                snapshot.image = image;
            }
            Vec::new()
        }
        Msg::Manage(msg) => crate::manage::update(state, msg),
        Msg::Routine(msg) => crate::routine_edit::update(state, msg),
        Msg::Rooms(msg) => crate::rooms::update(state, msg),
        Msg::SelectSection(sec) => {
            let opened = state.section != sec;
            state.section = sec;
            if sec != Section::Timeline {
                state.selected_event_id = None;
            }
            if sec == Section::System || crate::manage::is_shown(state) {
                let mut fx = Vec::new();
                fx.extend(crate::manage::on_shown(state));
                if sec == Section::System && state.system_tab == SystemTab::General {
                    fx.extend(maybe_load_error_logs(state));
                }
                return fx;
            }
            // Each routine's last run as the hub has it now.
            if opened && sec == Section::Routines && state.connection.is_connected() {
                return routines_list_effects();
            }
            Vec::new()
        }
        Msg::ToggleRoomPicker => {
            state.room_picker_open = !state.room_picker_open;
            Vec::new()
        }
        Msg::CloseRoomPicker => {
            state.room_picker_open = false;
            Vec::new()
        }
        Msg::SelectRoom(room) => {
            state.maintenance_only = false;
            state.lights_only = false;
            state.room_picker_open = false;
            // Accept a room id, a room's name or a path prefix, so callers can pass whichever
            // they hold; a room the home doesn't have selects every room.
            state.selected_room = room.and_then(|value| state.room_key_for(&value));
            if matches!(state.section, Section::Routines | Section::System) {
                state.section = Section::Home;
            }
            Vec::new()
        }
        Msg::SetHomeLayout(layout) => {
            state.home_layout = layout;
            Vec::new()
        }
        Msg::SelectSystemTab(tab) => {
            state.system_tab = tab;
            if crate::manage::is_shown(state) {
                return crate::manage::on_shown(state);
            }
            if state.section == Section::System && tab == SystemTab::General {
                return maybe_load_error_logs(state);
            }
            Vec::new()
        }
        Msg::ToggleColorScheme => {
            state.color_scheme = match state.color_scheme {
                ColorScheme::Dark => ColorScheme::Light,
                ColorScheme::Light | ColorScheme::System => ColorScheme::Dark,
            };
            // Kept for the next launch, and for the web page's loading cover.
            vec![Effect::SavePreferences(state.preferences())]
        }
        Msg::SetColorScheme(scheme) => {
            state.color_scheme = scheme;
            vec![Effect::SavePreferences(state.preferences())]
        }
        Msg::SetTempUnit(unit) => {
            state.devices.unit = unit;
            refresh_routine_rooms(state);
            vec![Effect::SavePreferences(state.preferences())]
        }
        Msg::LoadErrorLogs => maybe_load_error_logs(state),
        Msg::ErrorLogsLoaded {
            snapshot,
            generation,
        } => {
            if !is_current_error_logs_generation(state, generation) {
                return Vec::new();
            }
            if !state.error_logs.busy() && !matches!(state.error_logs, ErrorLogsState::Unavailable) {
                state.error_logs = ErrorLogsState::Ready {
                    snapshot: *snapshot,
                    action: ErrorLogsAction::Idle,
                    notice: None,
                };
            }
            Vec::new()
        }
        Msg::ErrorLogsLoadFailed {
            message,
            hidden,
            generation,
        } => {
            if !is_current_error_logs_generation(state, generation) {
                return Vec::new();
            }
            if hidden {
                state.error_logs = ErrorLogsState::Unavailable;
            } else {
                match &mut state.error_logs {
                    ErrorLogsState::Ready { action: ErrorLogsAction::Idle, notice, .. } => *notice = Some(message),
                    ErrorLogsState::Ready { .. } | ErrorLogsState::Unavailable => {}
                    _ => state.error_logs = ErrorLogsState::Failed(message),
                }
            }
            Vec::new()
        }
        Msg::SetErrorLogsEnabled(enabled) => {
            if !state.connection.is_connected() || state.error_logs.busy() {
                return Vec::new();
            }
            let ErrorLogsState::Ready { snapshot, action, notice } = &mut state.error_logs else {
                return Vec::new();
            };
            *action = ErrorLogsAction::Toggling { rollback_enabled: snapshot.enabled };
            snapshot.enabled = enabled;
            *notice = None;
            vec![Effect::SetErrorLogsEnabled {
                enabled,
                generation: state.session_generation,
            }]
        }
        Msg::ErrorLogsSettingSaved {
            enabled,
            generation,
        } => {
            if !is_current_error_logs_generation(state, generation) {
                return Vec::new();
            }
            if let ErrorLogsState::Ready { snapshot, action: action @ ErrorLogsAction::Toggling { .. }, .. } = &mut state.error_logs {
                snapshot.enabled = enabled;
                *action = ErrorLogsAction::Idle;
            }
            Vec::new()
        }
        Msg::ClearErrorLogs => {
            if !state.error_logs.can_clear() || !state.connection.is_connected() {
                return Vec::new();
            }
            if let ErrorLogsState::Ready { action, notice, .. } = &mut state.error_logs {
                *action = ErrorLogsAction::Clearing;
                *notice = None;
            }
            vec![Effect::ClearErrorLogs {
                generation: state.session_generation,
            }]
        }
        Msg::ErrorLogsCleared { generation } => {
            if !is_current_error_logs_generation(state, generation) {
                return Vec::new();
            }
            if let ErrorLogsState::Ready { snapshot: snap, action: action @ ErrorLogsAction::Clearing, notice } = &mut state.error_logs {
                *action = ErrorLogsAction::Idle;
                *notice = Some("Local error logs cleared.".to_owned());
                snap.bytes = 0;
                snap.total_entries = 0;
                snap.entries.clear();
                snap.text = "Wrath Local Error Log Export\nLocal log export (never sent automatically)\n\n(no error or warning entries recorded)\n".to_owned();
            }
            Vec::new()
        }
        Msg::ErrorLogsToggleFailed { message, generation } => {
            if is_current_error_logs_generation(state, generation)
                && let ErrorLogsState::Ready { snapshot, action, notice } = &mut state.error_logs
                && let ErrorLogsAction::Toggling { rollback_enabled } = *action
            {
                snapshot.enabled = rollback_enabled;
                *action = ErrorLogsAction::Idle;
                *notice = Some(message);
            }
            Vec::new()
        }
        Msg::ErrorLogsClearFailed { message, generation } => {
            if is_current_error_logs_generation(state, generation)
                && let ErrorLogsState::Ready { action: action @ ErrorLogsAction::Clearing, notice, .. } = &mut state.error_logs
            {
                *action = ErrorLogsAction::Idle;
                *notice = Some(message);
            }
            Vec::new()
        }
        Msg::ErrorLogsCopied => {
            if let ErrorLogsState::Ready { notice, .. } = &mut state.error_logs {
                *notice = Some("Copied redacted logs to clipboard.".to_owned());
            }
            Vec::new()
        }
        Msg::SetEventFilter(filter) => {
            state.event_filter = filter;
            Vec::new()
        }
        Msg::SelectEvent(id) => {
            if id.is_some() {
                if state.timeline_frozen_head_id.is_none() {
                    state.timeline_frozen_head_id = state.events.back().map(|e| e.id.clone());
                }
            } else {
                state.timeline_frozen_head_id = None;
            }
            state.selected_event_id = id;
            Vec::new()
        }
        Msg::ResumeTimeline => {
            state.timeline_frozen_head_id = if state.selected_event_id.is_some() {
                state.events.back().map(|e| e.id.clone())
            } else {
                None
            };
            Vec::new()
        }
        Msg::ToggleInspectorRawJson => {
            state.inspector_raw_json_open = !state.inspector_raw_json_open;
            Vec::new()
        }
        Msg::ToggleRequestTrace(id) => {
            if !state.expanded_request_traces.remove(&id) {
                state.expanded_request_traces.insert(id);
            }
            Vec::new()
        }
        Msg::InspectEventById(id) => {
            state.section = Section::Timeline;
            state.event_filter = EventFilter::All;
            state.selected_room = None;
            state.event_search.clear();
            state.selected_event_id = Some(id);
            state.timeline_frozen_head_id = state.events.back().map(|e| e.id.clone());
            Vec::new()
        }
        Msg::DismissError => {
            state.last_error = None;
            Vec::new()
        }
        Msg::RetryConnect => {
            if state.connection.is_demo() || state.connection.form_open() {
                return Vec::new();
            }
            state.last_error = None;
            state.session_generation += 1;
            state.connection = SessionState::Connecting(ConnectAttempt::Automatic {
                attempt: 0,
                previous_problem: state.connection.problem().cloned(),
            });
            vec![Effect::Bootstrap]
        }
        Msg::ToggleSwitch { path, on } => {
            if state.showing_stale_state() {
                row_offline(state, &path);
                return Vec::new();
            }
            let target_schema = request_schema(state, &path, &["outlet", "fan", "switch"], "switch@1");
            let fact = fact_schema(&target_schema);
            let payload = json!({ "on": on });
            let key = (path.clone(), fact.clone());
            let previous = state.values.insert(key, payload.clone());
            if state.connection.is_connected() {
                let rollback = OptimisticRollback {
                    path: path.clone(),
                    schema: fact,
                    previous,
                    optimistic: Some(json!({ "on": on })),
                };
                state
                    .inflight_rollbacks
                    .entry(path.clone())
                    .or_default()
                    .push(rollback.clone());
                vec![Effect::SendRequest {
                    body: SubmitRequestBody {
                        path: path.clone(),
                        schema: target_schema.to_owned(),
                        payload,
                        deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                        caused_by: None,
                    },
                    rollback: Some(rollback),
                }]
            } else {
                push_local_preview_event(state, &path, &target_schema, payload);
                Vec::new()
            }
        }
        Msg::SetDimmer {
            path,
            level,
            commit,
        } => {
            if state.showing_stale_state() {
                if commit {
                    row_offline(state, &path);
                }
                return Vec::new();
            }
            let clamped = (f64::from(level.clamp(0.0, 1.0)) * 100.0).round() / 100.0;
            let is_on = clamped > 0.0;
            let bright_key = (path.clone(), "brightness@1".to_owned());
            let switch_schema = request_schema(state, &path, &["switch", "outlet", "fan"], "switch@1");
            let switch_key = (path.clone(), fact_schema(&switch_schema));

            // Stash pre-drag originals once per drag so rollback restores the true prior value.
            state
                .drag_origin
                .entry(bright_key.clone())
                .or_insert_with(|| state.values.get(&bright_key).cloned());
            state
                .drag_origin
                .entry(switch_key.clone())
                .or_insert_with(|| state.values.get(&switch_key).cloned());

            // Hold the compare-and-set open so stale intermediate Facts cannot bounce the thumb.
            // Brightness is held for the whole drag, including a drag down to off, so the thumb
            // tracks the finger; an off commit deliberately drops the brightness hold because
            // `brightness@1` is left untouched when a light is switched off.
            let pending = |target: f32, optimistic: Value| PendingSet {
                target,
                dragging: !commit,
                settle_ticks: CAS_SETTLE_TICKS,
                last_suppressed: None,
                optimistic: Some(optimistic),
            };
            state.pending_sets.insert(
                bright_key.clone(),
                pending(clamped as f32, json!({ "level": clamped })),
            );
            // `switch@1` is a boolean, so its hold compares 1.0 / 0.0, never a dimmer level,
            // which could never confirm and would drop every real switch fact for the window.
            state.pending_sets.insert(
                switch_key.clone(),
                pending(
                    if is_on { 1.0 } else { 0.0 },
                    json!({ "on": is_on }),
                ),
            );

            let bright_payload = json!({ "level": clamped });
            let switch_payload = json!({ "on": is_on });

            // Leave brightness@1 untouched when turning off so a later switch-on keeps last level.
            if is_on {
                state.values.insert(bright_key.clone(), bright_payload.clone());
            }
            state.values.insert(switch_key.clone(), switch_payload.clone());

            if commit {
                if !is_on {
                    state.pending_sets.remove(&bright_key);
                }
                let prev_bright = state.drag_origin.remove(&bright_key).flatten();
                let prev_switch = state.drag_origin.remove(&switch_key).flatten();
                if state.connection.is_connected() {
                    // When dimming on (level > 0), send ONLY brightness@1; never send a parallel
                    // switch@1 { on: true }, which causes dimmers (e.g. Insteon via HA) to revert
                    // to their hardware default preset level.
                    // Both keys are rolled back: a dimmer write touches `switch@1` as well, and
                    // restoring only brightness would leave an off light reading "On".
                    let rollback = if is_on {
                        OptimisticRollback {
                            path: path.clone(),
                            schema: "brightness@1".to_owned(),
                            previous: prev_bright,
                            optimistic: Some(bright_payload.clone()),
                        }
                    } else {
                        OptimisticRollback {
                            path: path.clone(),
                            schema: switch_key.1.clone(),
                            previous: prev_switch.clone(),
                            optimistic: Some(switch_payload.clone()),
                        }
                    };
                    let switch_rollback = OptimisticRollback {
                        path: path.clone(),
                        schema: switch_key.1.clone(),
                        previous: prev_switch,
                        optimistic: Some(switch_payload.clone()),
                    };
                    state
                        .inflight_rollbacks
                        .entry(path.clone())
                        .or_default()
                        .push(rollback.clone());
                    if is_on {
                        state
                            .inflight_rollbacks
                            .entry(path.clone())
                            .or_default()
                            .push(switch_rollback.clone());
                    }
                    if is_on {
                        let schema = request_schema(state, &path, &["brightness"], "brightness@1");
                        let payload = if schema == "brightness.request@1" {
                            json!({"level": (clamped * 100.0).round() as u8})
                        } else {
                            bright_payload
                        };
                        return vec![Effect::SendRequest {
                            body: SubmitRequestBody {
                                path,
                                schema,
                                payload,
                                deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                                caused_by: None,
                            },
                            rollback: Some(rollback),
                        }];
                    }
                    return vec![Effect::SendRequest {
                        body: SubmitRequestBody {
                            path,
                            schema: switch_schema,
                            payload: switch_payload,
                            deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                            caused_by: None,
                        },
                        rollback: Some(rollback),
                    }];
                }
                if is_on {
                    push_local_preview_event(state, &path, "brightness@1", bright_payload);
                } else {
                    push_local_preview_event(state, &path, "switch@1", switch_payload);
                }
                // Preview mode has no server to settle against, so drop the hold immediately.
                state.pending_sets.remove(&bright_key);
                state.pending_sets.remove(&switch_key);
            }
            Vec::new()
        }
        Msg::StepThermostat { path, delta_c } => {
            use crate::devices::ui::{self, DeviceMsg, Setpoint};
            let Some(action) = ui::thermostat_step(state, &path, Setpoint::Target, delta_c) else {
                return Vec::new();
            };
            ui::update(state, DeviceMsg::Run { path, action })
        }
        Msg::RequestLock { path, locked } => send_lock_request(state, path, locked),
        Msg::ArmLockConfirm { path, locked } => {
            if state.showing_stale_state() {
                row_offline(state, &path);
                return Vec::new();
            }
            let observed_locked = state
                .latest_value(&path, "lock@1")
                .and_then(|v| v.get("locked"))
                .and_then(Value::as_bool);
            if observed_locked.is_none() {
                let sentence = format!(
                    "{} hasn't said whether it's locked, so nothing was sent.",
                    state.device_name(&path)
                );
                row_failure(state, &path, sentence);
                return Vec::new();
            }
            state.lock_confirm = Some(LockConfirm {
                observed_locked,
                path,
                target_locked: locked,
                ticks_left: LOCK_CONFIRM_TICKS,
            });
            Vec::new()
        }
        Msg::CancelLockConfirm => {
            state.lock_confirm = None;
            Vec::new()
        }
        Msg::ConfirmLock { path, locked } => {
            let Some(confirm) = state.lock_confirm.take() else {
                return Vec::new();
            };
            // The confirm names its own path and target, so a strip left on screen can never
            // actuate a different lock or the opposite direction.
            if confirm.path != path || confirm.target_locked != locked {
                row_failure(state, &path, "That confirmation no longer matches. Nothing was sent.");
                return Vec::new();
            }
            if confirm.ticks_left == 0 {
                row_failure(state, &path, "That confirmation expired. Nothing was sent.");
                return Vec::new();
            }
            // Fire-time precondition re-check: the lock must still be where it was when armed.
            // An unknown state cannot be confirmed either, so nothing is sent.
            let current = state
                .latest_value(&confirm.path, "lock@1")
                .and_then(|v| v.get("locked"))
                .and_then(Value::as_bool);
            if current.is_none() || current != confirm.observed_locked {
                let sentence = format!(
                    "{} changed since you asked. Nothing was sent.",
                    state.device_name(&path)
                );
                row_failure(state, &path, sentence);
                return Vec::new();
            }
            send_lock_request(state, confirm.path, confirm.target_locked)
        }
        Msg::ArmCoverConfirm { path, position } => {
            if state.showing_stale_state() {
                row_offline(state, &path);
                return Vec::new();
            }
            let observed_position = state
                .latest_value(&path, "cover@1")
                .or_else(|| state.latest_value(&path, "blind@1"))
                .and_then(|value| {
                    value
                        .get("position")
                        .or_else(|| value.get("target_position"))
                        .and_then(Value::as_f64)
                })
                .map(|raw| raw.clamp(0.0, 1.0) as f32);
            state.cover_confirm = Some(CoverConfirm {
                path,
                target_position: position.clamp(0.0, 1.0),
                observed_position,
                ticks_left: LOCK_CONFIRM_TICKS,
            });
            Vec::new()
        }
        Msg::CancelCoverConfirm => {
            // Cancelling must release the optimistic thumb, not leave it pinned until some
            // later update happens to expire the hold.
            if let Some(confirm) = state.cover_confirm.take() {
                state.cover_drag.remove(&confirm.path);
                clear_pending_for_path(state, &confirm.path);
                restore_drag_origin(state, &confirm.path);
            }
            Vec::new()
        }
        Msg::ConfirmCover { path, position } => {
            let Some(confirm) = state.cover_confirm.take() else {
                return Vec::new();
            };
            if confirm.path != path
                || (confirm.target_position - position.clamp(0.0, 1.0)).abs() > CAS_TOLERANCE
            {
                row_failure(state, &path, "That confirmation no longer matches. Nothing was sent.");
                return Vec::new();
            }
            let current = state
                .latest_value(&confirm.path, "cover@1")
                .or_else(|| state.latest_value(&confirm.path, "blind@1"))
                .and_then(|value| {
                    value
                        .get("position")
                        .or_else(|| value.get("target_position"))
                        .and_then(Value::as_f64)
                })
                .map(|raw| raw.clamp(0.0, 1.0) as f32);
            if confirm.observed_position.is_some() && current != confirm.observed_position {
                let sentence = format!(
                    "{} moved since you asked. Nothing was sent.",
                    state.device_name(&path)
                );
                row_failure(state, &path, sentence);
                return Vec::new();
            }
            state.cover_drag.remove(&confirm.path);
            send_cover_request(state, confirm.path, confirm.target_position)
        }
        Msg::CancelDimmerDrag { path } => {
            clear_pending_for_path(state, &path);
            restore_drag_origin(state, &path);
            Vec::new()
        }
        Msg::CancelCoverDrag { path } => {
            // A cancelled gesture must never actuate a Critical device: drop the hold, restore
            // the pre-drag values and send nothing.
            clear_pending_for_path(state, &path);
            restore_drag_origin(state, &path);
            state.cover_drag.remove(&path);
            state.cover_confirm = None;
            Vec::new()
        }
        Msg::SetCoverPosition {
            path,
            position,
            commit,
        } => {
            if state.showing_stale_state() {
                if commit {
                    row_offline(state, &path);
                }
                return Vec::new();
            }
            let clamped = (f64::from(position.clamp(0.0, 1.0)) * 100.0).round() / 100.0;
            if commit {
                state.cover_drag.remove(&path);
            } else {
                state.cover_drag.insert(path.clone(), clamped as f32);
            }
            let (target_schema, req_payload) = cover_request_payload(state, &path, clamped);
            // `cover@1` / `blind@1` are safety-critical: a committed write is refused here so the
            // only sender is `Msg::ConfirmCover`, behind the inline confirm strip.
            if commit && (state.is_critical_schema(&target_schema) || state.is_critical_schema(&fact_schema(&target_schema))) {
                state.cover_confirm = None;
                row_failure(state, &path, "Confirm the move first. Nothing was sent.");
                return Vec::new();
            }
            let label = if clamped <= 0.01 { "closed" } else { "open" };
            let set_key = (path.clone(), fact_schema(&target_schema));
            if !state.connection.is_connected() {
                state.values.insert(
                    (path.clone(), fact_schema(&target_schema)),
                    json!({ "position": clamped, "state": label }),
                );
                if commit {
                    push_local_preview_event(state, &path, &target_schema, req_payload);
                }
                return Vec::new();
            }
            // Hold the compare-and-set open across the drag and the server's settle window.
            state.pending_sets.insert(
                set_key,
                PendingSet {
                    target: clamped as f32,
                    dragging: !commit,
                    settle_ticks: CAS_SETTLE_TICKS,
                    last_suppressed: None,
                    optimistic: None,
                },
            );
            if commit {
                vec![Effect::SendRequest {
                    body: SubmitRequestBody {
                        path,
                        schema: target_schema.to_owned(),
                        payload: req_payload,
                        deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                        caused_by: None,
                    },
                    rollback: None,
                }]
            } else {
                Vec::new()
            }
        }
        Msg::DecideApproval {
            approval_id,
            approved,
        } => {
            let Some(pos) = state
                .approvals
                .iter()
                .position(|a| a.ask.approval_id == approval_id)
            else {
                return Vec::new();
            };
            if approved && state.approvals[pos].payload.is_none() {
                state.last_error = Some(
                    "This app didn't receive the exact change, so it can't be allowed from here. Deny it, or ask for it again."
                        .to_owned(),
                );
                return Vec::new();
            }
            if state.connection.is_connected() {
                state.approvals[pos].submitting = true;
                let ask = &state.approvals[pos].ask;
                return vec![Effect::SubmitApproval {
                    approval_id,
                    body: ApprovalDecisionRequest {
                        correlation_id: ask.correlation_id.clone(),
                        payload_hash: ask.payload_hash.clone(),
                        expires_at: ask.expires_at.clone(),
                        approved,
                        reason: Some(if approved {
                            "Allowed in the Wrath app".to_owned()
                        } else {
                            "Denied in the Wrath app".to_owned()
                        }),
                    },
                }];
            }
            if !state.connection.is_demo() {
                state.last_error = Some("The hub is offline, so your answer wasn't sent. Reconnect, then try again.".to_owned());
                return Vec::new();
            }
            let item = state.approvals.remove(pos);
            if approved
                && let Some(payload) = item.payload
            {
                state
                    .values
                    .insert((item.ask.path.clone(), item.ask.schema.clone()), payload);
            }
            state.resolved_approvals.insert(
                0,
                ResolvedApproval {
                    approval_id: item.ask.approval_id,
                    headline: item.headline,
                    room: state.room_label_of(&item.ask.path),
                    approved,
                    decided_at: "Just now".to_owned(),
                },
            );
            Vec::new()
        }
        Msg::ToggleFlow { flow_id } => {
            if let Some(refused) = owner_only(state) {
                return refused;
            }
            let Some(pos) = state.flows.iter().position(|f| f.id == flow_id) else {
                return Vec::new();
            };
            let previous = state.flows[pos].active;
            state.flows[pos].active = !previous;
            let name = state.flows[pos].name.clone();
            state.routines_status = Some(if previous {
                format!("{name} is off. It won't run until you turn it back on.")
            } else {
                format!("{name} is on.")
            });
            if !state.connection.is_connected() {
                return Vec::new();
            }
            let Some(raw) = state.flows[pos].raw_spec.clone() else {
                return Vec::new();
            };
            let mut spec = raw;
            if let Some(obj) = spec.as_object_mut() {
                obj.insert("enabled".to_owned(), json!(!previous));
            }
            // Keep the cached spec in step with the switch, so a later edit merges onto the
            // enabled state the person can actually see.
            state.flows[pos].raw_spec = Some(spec.clone());
            state.flow_rollback.insert(flow_id, previous);
            vec![management_effect(
                FLOW_UPSERT_REQUEST_SCHEMA,
                json!({ "spec": spec }),
            )]
        }
        Msg::SelectRoutinesTab(tab) => {
            state.routines_tab = tab;
            Vec::new()
        }
        Msg::RefreshRoutines => {
            if state.connection.is_connected() {
                routines_list_effects()
            } else {
                Vec::new()
            }
        }
        Msg::CaptureScene { id, name } => {
            if let Some(refused) = owner_only(state) {
                return refused;
            }
            if !state.connection.is_connected() {
                state.routines_status = Some("Connect to a hub to capture a scene".to_owned());
                return Vec::new();
            }
            let scene_id = if id.trim().is_empty() {
                state.next_scene_id()
            } else {
                id.trim().to_owned()
            };
            vec![management_effect(
                SCENE_CAPTURE_REQUEST_SCHEMA,
                json!({ "id": scene_id, "name": name.trim() }),
            )]
        }
        Msg::ActivateScene { id } => {
            if !state.connection.is_connected() {
                state.routines_status = Some("Connect to a hub to activate a scene".to_owned());
                return Vec::new();
            }
            let scene_id = id.trim().to_owned();
            if scene_id.is_empty() {
                return Vec::new();
            }
            let armed = state.scene_activate_armed.as_deref() == Some(scene_id.as_str());
            if !armed && scene_touches_critical(state, &scene_id) {
                state.scene_activate_armed = Some(scene_id);
                state.routines_status = Some(
                    "This scene changes a lock or door. Press it again to confirm.".to_owned(),
                );
                return Vec::new();
            }
            state.scene_activate_armed = None;
            state.routines_status = None;
            vec![management_effect(
                SCENE_ACTIVATE_REQUEST_SCHEMA,
                json!({ "id": scene_id }),
            )]
        }
        Msg::PickSceneSettings => {
            if let Some(refused) = owner_only(state) {
                return refused;
            }
            state.scene_name = TextEdit::new("");
            state.scene_inspector = SceneInspector::Creating(SceneDraft {
                id: state.next_scene_id(),
                entries: Vec::new(),
                excluded: BTreeSet::new(),
            });
            state.routines_status = None;
            Vec::new()
        }
        Msg::SetSceneSetting(path, setting) => {
            if !(state.may_manage_routines() && (state.scene_inspector.creating() || state.scene_inspector.recapturing())) {
                return Vec::new();
            }
            let (schema, payload) = match setting {
                SceneSetting::Power(on) => ("switch@1", json!({ "on": on })),
                SceneSetting::Brightness(pct) => ("brightness@1", json!({ "level": f64::from(pct.min(100)) / 100.0 })),
                SceneSetting::Exclude | SceneSetting::KeepBrightness => {
                    if let SceneInspector::Creating(draft) | SceneInspector::Recapturing(draft) = &mut state.scene_inspector {
                        draft.exclude(&path, setting == SceneSetting::Exclude);
                    }
                    return Vec::new();
                }
            };
            if !state.things.iter().any(|thing| thing.primary_path == path && state.scene_setting_allowed(thing, schema)) {
                return Vec::new();
            }
            let creating = state.scene_inspector.creating();
            let (SceneInspector::Creating(inspector) | SceneInspector::Recapturing(inspector)) = &mut state.scene_inspector else {
                return Vec::new();
            };
            if creating && schema == "brightness@1" && inspector.setting(&path, "switch@1")
                .is_none_or(|p| p["on"] != true) {
                return Vec::new();
            }
            if let Some((index, entry)) = inspector.entries.iter_mut().enumerate()
                .find(|(_, entry)| entry.target_path == path && entry.schema == schema)
            {
                entry.payload = payload;
                inspector.excluded.remove(&index);
            } else {
                inspector.entries.push(SceneEntryView {
                    target_path: path.clone(), schema: schema.to_owned(), payload, provenance: None,
                });
            }
            if setting == SceneSetting::Power(false) {
                inspector.exclude(&path, false);
            }
            Vec::new()
        }
        Msg::InspectScene(id) => {
            let Some(scene) = state.scenes.iter().find(|scene| scene.id == id) else {
                return Vec::new();
            };
            if state.scene_inspector.saved_id() == Some(&id) {
                return Vec::new();
            }
            state.scene_name = TextEdit::new(&scene.name);
            state.scene_inspector = SceneInspector::viewing(scene);
            Vec::new()
        }
        Msg::CloseSceneInspector => {
            state.scene_inspector = SceneInspector::default();
            state.scene_name = TextEdit::new("");
            Vec::new()
        }
        Msg::ToggleSceneEntry(index) => {
            let inspector = match &mut state.scene_inspector {
                SceneInspector::Closed => return Vec::new(),
                SceneInspector::Viewing { draft, .. } | SceneInspector::Creating(draft)
                | SceneInspector::Recapturing(draft) => draft,
            };
            if index < inspector.entries.len() && !inspector.excluded.remove(&index) {
                inspector.excluded.insert(index);
            }
            Vec::new()
        }
        Msg::ArmSceneDelete | Msg::CancelSceneDelete => {
            if let SceneInspector::Viewing { delete, .. } = &mut state.scene_inspector {
                *delete = if matches!(msg, Msg::ArmSceneDelete) { ConfirmStep::Armed } else { ConfirmStep::Idle };
            }
            Vec::new()
        }
        Msg::DeleteScene(id) => {
            // The two-step is enforced here, not only by which control the view offers.
            if !state.scene_inspector.delete_armed() || state.scene_inspector.saved_id() != Some(&id) {
                state.routines_status =
                    Some("Confirm the delete first. Nothing was removed.".to_owned());
                return Vec::new();
            }
            let removed = state
                .scenes
                .iter()
                .position(|scene| scene.id == id)
                .map(|index| (index, state.scenes.remove(index)));
            state.scene_inspector = SceneInspector::default();
            state.scene_name = TextEdit::new("");
            if !state.connection.is_connected() {
                state.routines_status = Some("Connect to a hub to delete a scene".to_owned());
                if let Some((index, summary)) = removed {
                    state.scenes.insert(index.min(state.scenes.len()), summary);
                }
                return Vec::new();
            }
            let Some((index, summary)) = removed else {
                return Vec::new();
            };
            state
                .scene_removed
                .insert(id.clone(), RemovedScene { index, summary });
            state.routines_status = None;
            vec![management_effect(
                SCENE_REMOVE_REQUEST_SCHEMA,
                json!({ "id": id }),
            )]
        }
        Msg::SaveSceneEdits => {
            if let Some(refused) = owner_only(state) {
                return refused;
            }
            if !state.scene_inspector.creating() && !state.scene_inspector.recapturing() {
                state.routines_status =
                    Some("Confirm the update first. The scene was not changed.".to_owned());
                return Vec::new();
            }
            let plan = match state.scene_edit_plan() {
                Ok(plan) => plan,
                Err(reason) => {
                    state.routines_status = Some(reason);
                    return Vec::new();
                }
            };
            if !state.connection.is_connected() {
                state.routines_status = Some("Connect to a hub to save this scene".to_owned());
                return Vec::new();
            }
            let payload = json!(plan);
            state.routines_status = None;
            vec![management_effect(SCENE_CAPTURE_REQUEST_SCHEMA, payload)]
        }
        Msg::ToggleAdapterExpanded(principal) => {
            if !state.expanded_adapters.remove(&principal) {
                state.expanded_adapters.insert(principal);
            }
            Vec::new()
        }
        Msg::ToggleDevPanel(panel) => {
            if !state.dev_panels.remove(&panel) {
                state.dev_panels.insert(panel);
            }
            Vec::new()
        }
        Msg::ClearDryRun => {
            state.dry_run = DryRunState::default();
            Vec::new()
        }
        Msg::RunDryRun => {
            if let Some(refused) = owner_only(state) {
                return refused;
            }
            if state.routines_not_allowed() || state.dry_run.running() || !state.routine_builder.open {
                return Vec::new();
            }
            let Some(flow_id) = state.routine_builder.editing_id.clone() else {
                return Vec::new();
            };
            if !state.connection.is_connected() {
                state.dry_run = DryRunState::Failed("Connect to your hub to test a routine.".to_owned());
                return Vec::new();
            }
            let Some(flow) = state.flows.iter().find(|f| f.id == flow_id) else {
                state.dry_run = DryRunState::Failed("That routine is no longer on your hub.".to_owned());
                return Vec::new();
            };
            let raw_spec = flow.raw_spec.clone();
            let routine_spec = flow.spec.clone();
            let spec_json = match raw_spec {
                Some(raw) => Some(raw),
                None => routine_spec
                    .as_ref()
                    .and_then(|spec| synthesise_flow_spec(state, spec, &flow_id, None, None)),
            };
            let Some(spec_json) = spec_json else {
                state.dry_run = DryRunState::Failed("This routine can't be tested yet.".to_owned());
                return Vec::new();
            };
            let events: Vec<Value> = state
                .events
                .iter()
                .filter(|ev| !is_management_traffic(&ev.path, &ev.schema))
                .rev()
                .take(MAX_DRY_RUN_EVENTS)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .filter_map(|ev| serde_json::to_value(ev).ok())
                .collect();
            state.dry_run = DryRunState::Running;
            vec![management_effect(
                FLOW_SIMULATE_REQUEST_SCHEMA,
                json!({
                    "spec": spec_json,
                    "events": events,
                    "options": {
                        "include_condition_traces": true,
                        "include_suppressed": true,
                        "flush_pending_at_end": true,
                        "unresolved_paths": []
                    }
                }),
            )]
        }
        Msg::ManagementRequestFailed { message } => {
            state.routines_status = Some(message);
            if state.dry_run.running() { state.dry_run = DryRunState::Idle; }
            Vec::new()
        }
        Msg::OpenNewRoutine if state.routines_not_allowed() => Vec::new(),
        Msg::OpenNewRoutine => {
            if let Some(refused) = owner_only(state) {
                return refused;
            }
            let target = state
                .routine_target_options(ActionKind::Light)
                .into_iter()
                .next()
                .map(|option| option.label)
                .unwrap_or_default();
            let room = state
                .routine_room_options()
                .into_iter()
                .next()
                .unwrap_or_default();
            // Sunset, unless the hub can't tell when it is: then a time of day, so a new routine
            // doesn't open on a refusal.
            let no_sun = wrath_routines::Home::lists_every_device(state)
                && !state.things.iter().any(|t| t.schemas_emitted.iter().any(|s| s == "sun@1"));
            let mut spec = RoutineSpec {
                trigger_kind: if no_sun { TriggerKind::TimeOfDay } else { TriggerKind::Sunset },
                room,
                target,
                turn_on: true,
                ..RoutineSpec::default()
            };
            // Start from a real light, bound by its path, so the first action is saveable as is.
            let targets = crate::routine_choices::action_targets(state);
            if let Some(target) = targets
                .iter()
                .find(|t| t.kind == crate::devices::model::DeviceKind::Light)
                .or_else(|| targets.first())
            {
                spec.set_primary(crate::routine_choices::first_action(state, target));
            }
            state.routine_builder.open = true;
            state.routine_ui.delete = ConfirmStep::Idle;
            state.routine_builder.editing_id = None;
            state.routine_builder.name = TextEdit::new("");
            state.routine_builder.notify_text = TextEdit::new(&spec.notify_message);
            state.routine_builder.prompt = TextEdit::new("");
            state.routine_builder.spec = spec;
            state.routine_builder.base_raw = None;
            state.routine_builder.base_spec = None;
            state.routine_builder.sync_notify_texts();
            state.routine_proposal = None;
            Vec::new()
        }
        Msg::EditRoutine(flow_id) => {
            if let Some(refused) = owner_only(state) {
                return refused;
            }
            if let Some(flow) = state.flows.iter().find(|f| f.id == flow_id) {
                state.dry_run = DryRunState::default();
                // A hub routine always carries a spec derived losslessly from its live FlowSpec,
                // so editing never falls back to defaults and never drops engine-only fields.
                let spec = flow.spec.clone().unwrap_or_default();
                state.routine_builder.open = true;
                state.routine_ui.delete = ConfirmStep::Idle;
                state.routine_builder.editing_id = Some(flow.id.clone());
                state.routine_builder.name = TextEdit::new(&flow.name);
                state.routine_builder.notify_text = TextEdit::new(&spec.notify_message);
                state.routine_builder.prompt = TextEdit::new("");
                state.routine_builder.base_raw = flow.raw_spec.clone();
                state.routine_builder.base_spec =
                    flow.raw_spec.as_ref().map(|raw| routine_spec_from_raw(state, raw));
                state.routine_builder.spec = spec;
                state.routine_builder.sync_notify_texts();
                state.routine_proposal = None;
            }
            Vec::new()
        }
        Msg::CloseRoutineBuilder => {
            state.dry_run = DryRunState::default();
            state.routine_ui.delete = ConfirmStep::Idle;
            state.routine_builder.open = false;
            state.routine_builder.editing_id = None;
            state.routine_builder.base_raw = None;
            state.routine_builder.base_spec = None;
            state.routine_proposal = None;
            Vec::new()
        }
        Msg::SetRoutineTriggerKind(kind) => {
            state.routine_builder.spec.trigger_kind = kind;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::StepRoutineSunsetOffset(delta) => {
            // Up to two hours before the sun crosses the horizon, or an hour after it.
            state.routine_builder.spec.sunset_offset_min = (state.routine_builder.spec.sunset_offset_min
                + delta)
                .clamp(
                    crate::routine_model::MIN_SUN_OFFSET_MIN,
                    crate::routine_model::MAX_SUN_OFFSET_MIN,
                );
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::StepRoutineTime { delta_minutes } => {
            let total = i32::from(state.routine_builder.spec.time_hour) * 60
                + i32::from(state.routine_builder.spec.time_minute)
                + i32::from(delta_minutes);
            let wrapped = total.rem_euclid(24 * 60);
            state.routine_builder.spec.time_hour = (wrapped / 60) as u8;
            state.routine_builder.spec.time_minute = (wrapped % 60) as u8;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::SetRoutineRoom(room) => {
            state.routine_ui.expanded.remove("routine-room-list");
            state.routine_builder.spec.room = room;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::StepRoutineHoldMinutes(delta) => {
            let spec = &mut state.routine_builder.spec;
            if spec.trigger_kind == TriggerKind::Device {
                spec.hold_minutes = spec.hold_minutes.saturating_add_signed(delta).min(MAX_HOLD_MINUTES);
                mark_proposal_stale(state);
            }
            Vec::new()
        }
        Msg::SetRoutineConditionMode(mode) => {
            state.routine_builder.spec.condition_mode = mode;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::StepRoutineVacantMinutes(delta) => {
            let next = i32::from(state.routine_builder.spec.vacant_minutes) + i32::from(delta);
            state.routine_builder.spec.vacant_minutes = next.clamp(1, 120) as u16;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::SetRoutineActionKind(kind) => {
            if state.routine_builder.spec.action_kind == kind {
                return Vec::new();
            }
            let option = state.routine_target_options(kind).into_iter().next();
            state.routine_builder.spec.action_kind = kind;
            state.routine_builder.spec.target = option
                .as_ref()
                .map(|option| option.label.clone())
                .unwrap_or_else(|| match kind {
                    ActionKind::Notify => "Household".to_owned(),
                    _ => String::new(),
                });
            state.routine_builder.spec.target_path = option.map(|option| option.path);
            state.routine_builder.spec.turn_on = matches!(kind, ActionKind::Light | ActionKind::Lock);
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::SetRoutineTarget(target) => {
            // Bind the authoritative path alongside the label so a label collision can never
            // re-target this action at a different Thing.
            state.routine_builder.spec.target_path = state
                .routine_target_options(state.routine_builder.spec.action_kind)
                .into_iter()
                .find(|option| option.label.eq_ignore_ascii_case(target.trim()))
                .map(|option| option.path);
            state.routine_builder.spec.target = target;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::SetRoutineTurnOn(turn_on) => {
            state.routine_builder.spec.turn_on = turn_on;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::SetRoutineBrightness(pct) => {
            state.routine_builder.spec.brightness_pct = pct.clamp(10, 100);
            state.routine_builder.spec.turn_on = true;
            mark_proposal_stale(state);
            Vec::new()
        }
        Msg::AddRoutineCondition(condition) => {
            if state.routine_builder.spec.conditions.len() < MAX_ROUTINE_CONDITIONS {
                state.routine_builder.spec.conditions.push(condition);
                mark_proposal_stale(state);
            }
            Vec::new()
        }
        Msg::RemoveRoutineCondition(index) => {
            if index < state.routine_builder.spec.conditions.len() {
                state.routine_builder.spec.conditions.remove(index);
                mark_proposal_stale(state);
            }
            Vec::new()
        }
        Msg::SetRoutineCondition { index, condition } => {
            if let Some(slot) = state.routine_builder.spec.conditions.get_mut(index) {
                *slot = condition;
                mark_proposal_stale(state);
            }
            Vec::new()
        }
        Msg::AddRoutineAction(action) => {
            if state.routine_builder.spec.action_count() < MAX_ROUTINE_ACTIONS {
                state.routine_builder.spec.then_more.push(action);
                state.routine_builder.sync_notify_texts();
                mark_proposal_stale(state);
            }
            Vec::new()
        }
        Msg::RemoveRoutineAction(index) => {
            if index == 0 {
                // Removing the primary action promotes the next one into its place.
                if !state.routine_builder.spec.then_more.is_empty() {
                    let next = state.routine_builder.spec.then_more.remove(0);
                    state.routine_builder.spec.set_primary(next);
                    state.routine_builder.remove_notify_text(0);
                    mark_proposal_stale(state);
                }
            } else if index - 1 < state.routine_builder.spec.then_more.len() {
                state.routine_builder.spec.then_more.remove(index - 1);
                state.routine_builder.remove_notify_text(index);
                mark_proposal_stale(state);
            }
            Vec::new()
        }
        Msg::SetRoutineAction { index, action } => {
            // A device chosen from an open list closes it again.
            if action.target_path.is_some() {
                state
                    .routine_ui
                    .expanded
                    .remove(&format!("routine-action-{index}-targets"));
            }
            if index == 0 {
                state.routine_builder.spec.set_primary(action);
                state.routine_builder.sync_notify_texts();
                mark_proposal_stale(state);
            } else if let Some(slot) = state.routine_builder.spec.then_more.get_mut(index - 1) {
                *slot = action;
                mark_proposal_stale(state);
            }
            Vec::new()
        }
        Msg::SubmitRoutinePrompt => {
            state.routine_proposal = build_routine_proposal(state);
            Vec::new()
        }
        Msg::ApplyRoutineProposal => {
            let Some(proposal) = state.routine_proposal.take() else {
                return Vec::new();
            };
            if let Some(reason) =
                crate::routine_edit::apply_blocker(&proposal, &state.routine_builder.spec)
            {
                // A stale, unanswered or empty proposal fails closed: it may be discarded, never
                // applied.
                state.routine_proposal = Some(proposal);
                state.routines_status = Some(reason.to_owned());
                return Vec::new();
            }
            state.routine_builder.spec = proposal.candidate;
            state.routine_builder.sync_notify_texts();
            // The name field stays the person's: left empty, the routine is named from what it
            // does, which the field shows as its placeholder.
            state.routine_builder.prompt = TextEdit::new("");
            state.routines_status = None;
            Vec::new()
        }
        Msg::DiscardRoutineProposal => {
            state.routine_proposal = None;
            Vec::new()
        }
        Msg::SaveRoutine => {
            state.routine_builder.flush_notify_texts();
            let spec = state.routine_builder.spec.clone();
            let custom_name = state.routine_builder.name.text.trim();
            let name = if custom_name.is_empty() {
                spec.suggested_name(state.devices.unit)
            } else {
                custom_name.to_owned()
            };
            let trigger_summary = spec.trigger_summary_in(state.devices.unit);
            let action_summary = spec.action_summary_in(state.devices.unit, Some(state));

            // The hub keeps a routine's id and no other name, so the id carries the name. A new
            // routine, or one given a new name, is saved under the id its name gives, with a
            // number only when another routine already has it.
            let editing = state.routine_builder.editing_id.clone();
            let current_name = editing
                .as_deref()
                .and_then(|existing| state.flows.iter().find(|f| f.id == existing))
                .map(|flow| flow.name.clone());
            let renamed_from = editing
                .clone()
                .filter(|_| !custom_name.is_empty() && current_name.as_deref() != Some(custom_name));
            let id = match (&editing, &renamed_from) {
                (Some(existing), None) => existing.clone(),
                _ => {
                    let taken: Vec<&str> = state
                        .flows
                        .iter()
                        .map(|flow| flow.id.as_str())
                        .filter(|id| Some(*id) != renamed_from.as_deref())
                        .collect();
                    wrath_routines::routine_name::routine_id(&name, &taken)
                }
            };
            let renamed_from = renamed_from.filter(|old| *old != id);
            let name = if editing.is_some() && renamed_from.is_none() {
                current_name.unwrap_or(name)
            } else {
                // Kept as typed ("Anna's lamp"), with the number its id was given when
                // another routine had that name.
                wrath_routines::routine_name::stored_name(&name, &id)
            };
            let previous_active = state
                .flows
                .iter()
                .find(|f| Some(f.id.as_str()) == renamed_from.as_deref() || f.id == id)
                .map(|f| f.active)
                .unwrap_or(true);
            // The live FlowSpec this edit started from. Everything the editor cannot express
            // (scripts, extra predicates, delivery, execution mode, idempotency keys, `enabled`)
            // is preserved by merging rather than re-synthesising.

            // Resolve the spec first: a refusal must not leave an optimistic row behind that
            // the hub never accepted. A routine the editor can read in full is written whole;
            // one made elsewhere is merged so nothing the editor can't show is lost.
            let merged = routine_save_spec(state, &spec, &id, previous_active);
            let merged = match merged {
                Ok(mut value) => {
                    // The hub stores the name; it is no longer read back from the id.
                    value["name"] = Value::from(name.clone());
                    Some(value)
                }
                Err(reason) => {
                    state.routines_status = Some(reason);
                    return Vec::new();
                }
            };
            // A renamed routine takes its old row; the old one is kept aside until the hub has
            // the new one, then removed, and put back if the hub refuses the new one.
            if let Some(old) = &renamed_from
                && let Some(index) = state.flows.iter().position(|f| f.id == *old)
            {
                let summary = state.flows[index].clone();
                state.flows[index].id = id.clone();
                state.flows[index].raw_spec = None;
                state
                    .flow_removed
                    .insert(old.clone(), RemovedFlow { index, summary });
                state.routine_ui.renames.insert(id.clone(), old.clone());
            }
            let is_new = renamed_from.is_some() || !state.flows.iter().any(|f| f.id == id);

            // Optimistic local result: the routine list always reflects the edit immediately.
            if let Some(existing) = state.flows.iter_mut().find(|f| f.id == id) {
                existing.name = name;
                existing.trigger_summary = trigger_summary;
                existing.action_summary = action_summary;
                existing.spec = Some(spec.clone());
            } else {
                state.flows.push(FlowSummary {
                    id: id.clone(),
                    name,
                    trigger_summary,
                    action_summary,
                    active: true,
                    spec: Some(spec.clone()),
                    raw_spec: None,
                    last_run: None,
                });
            }
            state.routine_ui.delete = ConfirmStep::Idle;
            state.routine_builder.open = false;
            state.routine_builder.editing_id = None;
            state.routine_builder.base_raw = None;
            state.routine_builder.base_spec = None;
            state.routine_proposal = None;

            match merged {
                Some(spec_json) if state.connection.is_connected() => {
                    if let Some(flow) = state.flows.iter_mut().find(|f| f.id == id) {
                        flow.raw_spec = Some(spec_json.clone());
                    }
                    if is_new {
                        state.routine_ui.unconfirmed.insert(id.clone());
                    }
                    state.flow_rollback.insert(id, previous_active);
                    state.routines_status = None;
                    vec![management_effect(
                        FLOW_UPSERT_REQUEST_SCHEMA,
                        json!({ "spec": spec_json }),
                    )]
                }
                _ => {
                    // Without a hub nothing is saved, so a rename is not either.
                    if let Some(old) = &renamed_from {
                        state.routine_ui.renames.remove(&id);
                        if let Some(removed) = state.flow_removed.remove(old)
                            && let Some(row) = state.flows.iter_mut().find(|f| f.id == id)
                        {
                            row.id = removed.summary.id;
                        }
                    }
                    state.routines_status = Some(LOCAL_ONLY_STATUS.to_owned());
                    Vec::new()
                }
            }
        }
        Msg::DeleteRoutine(flow_id) => {
            // The two-step is enforced here, not only by which control the view offers.
            if state.routine_ui.delete != ConfirmStep::Armed
                || state.routine_builder.editing_id.as_deref() != Some(flow_id.as_str())
            {
                state.routines_status =
                    Some("Confirm the delete first. Nothing was removed.".to_owned());
                return Vec::new();
            }
            state.routine_ui.delete = ConfirmStep::Idle;
            let removed = state
                .flows
                .iter()
                .position(|f| f.id == flow_id)
                .map(|index| (index, state.flows.remove(index)));
            if state.routine_builder.editing_id.as_deref() == Some(flow_id.as_str()) {
                state.routine_builder.open = false;
                state.routine_builder.editing_id = None;
            }
            let Some((index, summary)) = removed else {
                return Vec::new();
            };
            if state.connection.is_connected() && summary.raw_spec.is_some() {
                state
                    .flow_removed
                    .insert(flow_id.clone(), RemovedFlow { index, summary });
                return vec![management_effect(
                    FLOW_REMOVE_REQUEST_SCHEMA,
                    json!({ "id": flow_id }),
                )];
            }
            Vec::new()
        }
        Msg::SubmitConnect => {
            if !state.can_submit() {
                return Vec::new();
            }
            let base_url = match normalize_address(&state.connect.address.text) {
                Ok(url) => url,
                Err(err) => {
                    if let SessionState::SignedOut { notice, .. } = &mut state.connection {
                        *notice = Some(describe(&err, "").sentence());
                    }
                    return Vec::new();
                }
            };
            state.connect.address = TextEdit::new(&base_url);
            state.config = ConnectionConfig {
                base_url,
                token: Some(state.connect.token.text.trim().to_owned()),
            };
            if let Some(home) = state.homes.iter_mut().find(|h| h.id == state.active_home_id) {
                home.url = state.config.base_url.clone();
                home.token = state.config.token.clone();
            }
            clear_hub_derived_state(state);
            state.last_error = None;
            begin_connecting(state);
            vec![Effect::Bootstrap]
        }
        Msg::LocalHubSignIn(config) => {
            let SessionState::Connecting(ConnectAttempt::ReadingLocalToken { url }) = &state.connection else {
                return Vec::new();
            };
            if *url != config.base_url || config.token.is_none() {
                return update(state, Msg::LocalHubProblem("The hub address changed. Check the address and try again.".to_owned()));
            }
            update(state, Msg::SignInLink(config))
        }
        Msg::SignInLink(config) => {
            // A sign-in link opened in a tab that already runs the app: connect with its token,
            // as if it had been pasted on the Connect screen.
            if config.token.is_none() || (state.config == config && state.connection.is_connected()) {
                return Vec::new();
            }
            state.config = config;
            if let Some(home) = state.homes.iter_mut().find(|h| h.id == state.active_home_id) {
                home.url = state.config.base_url.clone();
                home.token = state.config.token.clone();
            }
            state.connect.address = TextEdit::new(&state.config.base_url);
            state.connect.token.clear();
            state.connect.scanning = false;
            clear_hub_derived_state(state);
            state.last_error = None;
            begin_connecting(state);
            vec![Effect::Bootstrap]
        }
        Msg::ExploreDemo => {
            let mut demo = State::new_preview(state.config.clone());
            demo.app_handle = state.app_handle.take();
            demo.utc_offset_minutes = state.utc_offset_minutes;
            demo.color_scheme = state.color_scheme;
            demo.session_generation = state.session_generation + 1;
            demo.detail_generation = state.detail_generation;
            demo.persist_connection = state.persist_connection;
            demo.devices.unit = state.devices.unit;
            demo.connect.address = std::mem::replace(&mut state.connect.address, TextEdit::new(""));
            demo.connect.fixed_address = state.connect.fixed_address;
            *state = demo;
            Vec::new()
        }
        Msg::OpenConnect => {
            state.home_switcher_open = false;
            state.add_home_open = false;
            if state.connection.is_demo() {
                clear_hub_derived_state(state);
            }
            state.session_generation += 1;
            state.connection = SessionState::signed_out();
            Vec::new()
        }
        Msg::SignOut => {
            clear_hub_derived_state(state);
            state.last_error = None;
            state.session_generation += 1;
            state.config.token = None;
            for home in &mut state.homes {
                home.token = None;
            }
            state.section = Section::Home;
            state.connect.token.clear();
            state.connect.scanning = false;
            state.connect.address = TextEdit::new(&state.config.base_url);
            state.pair_qr_open = false;
            state.connection = SessionState::signed_out();
            let mut effects = vec![Effect::ForgetConnection];
            if state.looks_for_local_hub() {
                effects.push(Effect::FindLocalHub);
            }
            effects
        }
        Msg::LocalHubFound(url) => {
            if state.looks_for_local_hub() && crate::connection::is_loopback(&url)
                && let SessionState::SignedOut { local_hub, .. } = &mut state.connection
            {
                *local_hub = Some(url);
            }
            Vec::new()
        }
        Msg::ConnectLocalHub => {
            if state.looks_for_local_hub() && let Some(url) = state.connection.local_hub() {
                state.connection = SessionState::Connecting(ConnectAttempt::ReadingLocalToken { url: url.to_owned() });
                return vec![Effect::ConnectLocalHub];
            }
            Vec::new()
        }
        Msg::LocalHubProblem(sentence) => {
            if let SessionState::Connecting(ConnectAttempt::ReadingLocalToken { url }) = &state.connection {
                state.connection = SessionState::SignedOut { notice: Some(sentence), local_hub: Some(url.clone()) };
            }
            Vec::new()
        }
        Msg::StartQrScan => {
            if state.connect.scanning || !matches!(state.connection, SessionState::SignedOut { .. }) {
                return Vec::new();
            }
            state.connect.scanning = true;
            if let SessionState::SignedOut { notice, .. } = &mut state.connection {
                *notice = None;
            }
            vec![Effect::ScanQr]
        }
        Msg::QrScanned(outcome) => {
            state.connect.scanning = false;
            match outcome {
                Ok(None) => Vec::new(),
                Ok(Some(raw)) => match crate::connection::parse_connect_link(&raw) {
                    Some(config) => update(state, Msg::SignInLink(config)),
                    None => {
                        if let SessionState::SignedOut { notice, .. } = &mut state.connection {
                            *notice = Some(
                                "That QR code isn't a Wrath sign-in link. Show the QR code in Wrath Settings or run wrathd token."
                                    .to_owned(),
                            );
                        }
                        Vec::new()
                    }
                },
                Err(message) => {
                    if let SessionState::SignedOut { notice, .. } = &mut state.connection {
                        *notice = Some(message);
                    }
                    Vec::new()
                }
            }
        }
        Msg::OpenUrl(raw) => {
            // Prefill the Connect form and ask the user to confirm rather than auto-connecting,
            // since custom URL schemes can be triggered by any app or page.
            if !state.connection.form_open() && !state.connection.is_demo() {
                return Vec::new();
            }
            let Some(config) = crate::connection::parse_connect_link(&raw) else {
                return Vec::new();
            };
            let host = display_host(&config.base_url).to_owned();
            state.connect.address = TextEdit::new(&config.base_url);
            state.connect.token = TextEdit::new(config.token.as_deref().unwrap_or_default());
            state.connect.scanning = false;
            state.connection = SessionState::SignedOut {
                notice: Some(format!("Review the address ({host}) and select Connect to sign in.")),
                local_hub: None,
            };
            Vec::new()
        }
        Msg::TogglePairQr => {
            if state.connection.is_connected() && !state.connection.is_demo() && state.config.token.is_some() {
                state.pair_qr_open = !state.pair_qr_open;
            } else {
                state.pair_qr_open = false;
            }
            Vec::new()
        }
        Msg::ToggleHomeSearch => {
            state.home_search_open = !state.home_search_open;
            if !state.home_search_open {
                state.thing_search.clear();
            }
            Vec::new()
        }
        Msg::ToggleEventSearch => {
            state.event_search_open = !state.event_search_open;
            if !state.event_search_open {
                state.event_search.clear();
            }
            Vec::new()
        }
        Msg::ReconnectDue(generation) => {
            let SessionState::Offline { problem, schedule: ReconnectSchedule::Scheduled { generation: expected, attempt, .. } } = &state.connection else {
                return Vec::new();
            };
            if generation != *expected {
                return Vec::new();
            }
            state.connection = SessionState::Connecting(ConnectAttempt::Automatic {
                attempt: *attempt, previous_problem: Some(problem.clone()),
            });
            vec![Effect::Bootstrap]
        }
        Msg::ApprovalsLoaded(list) => {
            apply_hub_approvals(state, list);
            keep_clock(state)
        }
        Msg::ClockTick => {
            state.clock_scheduled = false;
            // An approval no one answered in time never happens: it leaves the list.
            state
                .approvals
                .retain(|a| a.expires_ms.is_none_or(|expires| expires > state.clock_ms));
            keep_clock(state)
        }
        Msg::HubInfoLoaded(info) => {
            if let SessionState::Connected { hub_info, .. } = &mut state.connection {
                *hub_info = Some(info);
            }
            Vec::new()
        }
        Msg::IntegrationsLoaded(list) => {
            for payload in list {
                let Some(id) = payload.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if id.is_empty() || id.contains('/') {
                    continue;
                }
                let key = (
                    format!("{INTEGRATION_PATH_PREFIX}{id}"),
                    INTEGRATION_STATUS_SCHEMA.to_owned(),
                );
                // A retained fact that already arrived over the stream is at least as new.
                state.values.entry(key).or_insert(payload);
            }
            Vec::new()
        }
        Msg::OpenHomeSwitcher => {
            state.home_switcher_open = true;
            state.add_home_open = false;
            Vec::new()
        }
        Msg::CloseHomeSwitcher => {
            state.home_switcher_open = false;
            state.add_home_open = false;
            state.add_home_token.clear();
            Vec::new()
        }
        Msg::ToggleAddHomeForm => {
            state.add_home_open = !state.add_home_open;
            if state.add_home_open {
                state.add_home_name.clear();
                state.add_home_url.clear();
                state.add_home_token.clear();
            }
            Vec::new()
        }
        Msg::SelectHome(home_id) => {
            if let Some(profile) = state.homes.iter().find(|h| h.id == home_id).cloned() {
                let switching_hub = state.active_home_id != profile.id;
                state.active_home_id = profile.id;
                state.config = ConnectionConfig {
                    base_url: profile.url,
                    token: profile.token,
                };
                state.home_switcher_open = false;
                state.add_home_open = false;
                state.add_home_token.clear();
                state.last_error = None;
                if switching_hub || state.connection.is_demo() {
                    clear_hub_derived_state(state);
                }
                begin_connecting(state);
                return vec![Effect::Bootstrap];
            }
            Vec::new()
        }
        Msg::SubmitAddHome => {
            let name = state.add_home_name.text.trim().to_owned();
            if name.is_empty() {
                return Vec::new();
            }
            let Ok(url) = normalize_address(&state.add_home_url.text) else {
                return Vec::new();
            };
            let token = {
                let t = state.add_home_token.text.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_owned())
                }
            };
            let seq = state.next_home_seq;
            state.next_home_seq = seq + 1;
            let id = format!("home-{seq}");
            state.homes.push(HomeProfile {
                id: id.clone(),
                name,
                url: url.clone(),
                token: token.clone(),
            });
            state.active_home_id = id;
            state.config = ConnectionConfig {
                base_url: url,
                token,
            };
            state.home_switcher_open = false;
            state.add_home_open = false;
            state.add_home_name.clear();
            state.add_home_url.clear();
            state.add_home_token.clear();
            state.last_error = None;
            clear_hub_derived_state(state);
            begin_connecting(state);
            vec![Effect::Bootstrap]
        }
        Msg::SnapshotLoaded(snap) => {
            if matches!(state.connection, SessionState::Demo | SessionState::SignedOut { .. } | SessionState::Connecting(ConnectAttempt::ReadingLocalToken { .. })) {
                return Vec::new();
            }
            state.last_error = None;
            state.timeline_lag_note = None;
            state.connect.token.clear();
            state.session_generation += 1;
            state.connection = SessionState::Connected {
                hub_info: None,
                bus_id: snap.health.bus_id.clone(),
                principal: snap.grants.principal.clone(),
                grant_epoch: snap.grants.grant_epoch,
            };
            state.things = snap.paths.paths;
            state.statistics.clear();
            state.snapshots.clear();
            state.maintenance_only = false;
            state.schemas = snap
                .schemas
                .schemas
                .into_iter()
                .map(|s| (s.name.clone(), s))
                .collect();
            state.grants = snap.grants.grants;
            state.values.clear();
            state.events.clear();
            state.approvals.clear();
            state.resolved_approvals.clear();
            state.flows.clear();
            state.scenes.clear();
            state.scene_inspector = SceneInspector::default();
            state.scene_name = TextEdit::new("");
            // The draft belonged to the previous hub, so keeping it open would let a save
            // re-synthesise a routine from nothing under the old id.
            state.routine_ui.delete = ConfirmStep::Idle;
            state.routine_builder.open = false;
            state.routine_builder.editing_id = None;
            state.routine_builder.base_raw = None;
            state.routine_builder.base_spec = None;
            state.drag_origin.clear();
            state.cover_drag.clear();
            state.expanded_request_traces.clear();
            state.timeline_frozen_head_id = None;
            state.adapters.clear();
            state.scene_removed.clear();
            state.expanded_adapters.clear();
    state.scene_activate_armed = None;
            state.pending_sets.clear();
            state.inflight_rollbacks.clear();
            state.lock_confirm = None;
            state.cover_confirm = None;
            state.routine_proposal = None;
            state.dry_run = DryRunState::default();
            state.routines_status = None;
            state.routines_live = false;
            state.flow_rollback.clear();
            state.flow_removed.clear();
            state.selected_event_id = None;
            state.error_logs = ErrorLogsState::Idle;
            let mut effects = vec![Effect::StartSse];
            for path in state.devices.expanded.clone() {
                effects.extend(crate::devices::history::load(state, path, "1h"));
            }
            let rooms = crate::rooms::on_connected(state);
            if let Some(selected) = state.selected_room.as_deref()
                && !state.rooms().iter().any(|r| r.key == selected)
            {
                state.selected_room = None;
            }
            state.adapters = derive_adapters_from_snapshot(&state.things, &state.grants);
            effects.extend(routines_list_effects());
            effects.extend(rooms);
            if crate::manage::is_shown(state) {
                effects.extend(crate::manage::on_shown(state));
            }
            if state.section == Section::System && state.system_tab == SystemTab::General {
                effects.extend(maybe_load_error_logs(state));
            }
            if state.persist_connection {
                effects.push(Effect::SaveConnection(SavedConnection {
                    url: state.config.base_url.clone(),
                    token: state.config.token.clone(),
                }));
            }
            effects
        }
        Msg::SseControl(ctrl) => {
            match ctrl {
                StreamControl::Connected {
                    principal,
                    grant_epoch,
                } => {
                    if let SessionState::Connected { principal: current, grant_epoch: epoch, .. } = &mut state.connection {
                        *current = principal;
                        *epoch = grant_epoch;
                    }
                }
                StreamControl::Revoked { .. } => {
                    // The hub's own reason names internals; the person only needs to sign in again.
                    return update(state, Msg::TransportOffline(HubError::SessionEnded));
                }
                StreamControl::Lagged { dropped } => {
                    // Surface lag quietly in Timeline rather than showing an alarming error banner.
                    state.timeline_lag_note = Some(format!("{dropped} earlier items not shown"));
                }
                StreamControl::Heartbeat { .. } => {}
            }
            Vec::new()
        }
        Msg::EventReceived(event) => apply_incoming_event(state, *event),
        Msg::RequestAnswered { correlation_id, outcome } => {
            if outcome.kind.correlation_id() != Some(correlation_id.as_str()) {
                return Vec::new();
            }
            // The row represents the newest command. Earlier POSTs are still
            // draining in order, and must not settle the one waiting behind them.
            if newer_command_waits(state, &outcome.path) {
                return apply_incoming_event(state, *outcome);
            }
            if let Some(pending) = state.devices.pending.get_mut(&outcome.path) {
                if pending.correlation_id.as_ref().is_some_and(|id| id != &correlation_id) {
                    return apply_incoming_event(state, *outcome);
                }
                pending.correlation_id = Some(correlation_id);
            }
            // The stream may have delivered this event before the POST returned its ID.
            if state.events.iter().any(|e| e.id == outcome.id) {
                crate::devices::ui::observe_event(state, &outcome);
                if is_adapter_error_response(&outcome) || matches!(outcome.kind, EventKind::Rejection { .. }) {
                    clear_pending_for_path(state, &outcome.path);
                    rollback_inflight(state, &outcome.path);
                }
                Vec::new()
            } else {
                apply_incoming_event(state, *outcome)
            }
        }
        Msg::ApprovalConfirmed {
            approval_id,
            approved,
        } => {
            if let Some(pos) = state
                .approvals
                .iter()
                .position(|a| a.ask.approval_id == approval_id)
            {
                let item = state.approvals.remove(pos);
                state.resolved_approvals.insert(
                    0,
                    ResolvedApproval {
                        approval_id: item.ask.approval_id,
                        headline: item.headline,
                        room: state.room_label_of(&item.ask.path),
                        approved,
                        // The Recent row reads "<room> at <time>".
                        decided_at: state.clock_at_home_ms(state.clock_ms),
                    },
                );
            }
            Vec::new()
        }
        Msg::TransportOffline(err) => {
            if matches!(state.connection, SessionState::Demo | SessionState::SignedOut { .. } | SessionState::Connecting(ConnectAttempt::ReadingLocalToken { .. })) {
                // Nothing is connected: a late failure from an abandoned attempt.
                return Vec::new();
            }
            let plain = describe(&err, display_host(&state.config.base_url));
            if state.connection.form_open() || err.needs_new_token() {
                // A failed first connection, or a token the hub no longer accepts: back to the
                // Connect screen, with the reason beside the field to fix.
                state.connection = SessionState::SignedOut {
                    local_hub: state.connection.local_hub().map(str::to_owned),
                    notice: Some(plain.sentence()),
                };
                state.connect.address = TextEdit::new(&state.config.base_url);
                if err.needs_new_token() {
                    state.connect.token.clear();
                    state.config.token = None;
                    if state.persist_connection {
                        // A token the hub refuses must not be offered again on the next launch.
                        return vec![Effect::ForgetConnection];
                    }
                }
                return Vec::new();
            }
            if !err.is_transient() {
                state.connection = SessionState::Offline { problem: plain, schedule: ReconnectSchedule::None };
                return Vec::new();
            }
            let attempt = match state.connection {
                SessionState::Connecting(ConnectAttempt::Automatic { attempt, .. })
                | SessionState::Offline { schedule: ReconnectSchedule::Scheduled { attempt, .. }, .. } => attempt,
                _ => 0,
            };
            let delay_ms = reconnect_delay_ms(attempt);
            state.session_generation += 1;
            let generation = state.session_generation;
            state.connection = SessionState::Offline {
                problem: plain,
                schedule: ReconnectSchedule::Scheduled { attempt: attempt.saturating_add(1), delay_ms, generation },
            };
            vec![Effect::ScheduleReconnect { delay_ms, generation }]
        }
        Msg::RequestRefused { path, message } => {
            if newer_command_waits(state, &path) {
                return Vec::new();
            }
            if is_routines_path(&path) {
                // The hub refused to list or change routines for this token (a guest's):
                // nothing changed, so no banner; Routines says why it is empty.
                state.routines_status = Some(ROUTINES_NOT_ALLOWED.to_owned());
                if state.dry_run.running() { state.dry_run = DryRunState::Idle; }
            } else {
                if !crate::devices::ui::observe_refusal(state, &path, &message) {
                    state.last_error = Some(message);
                }
                // A refusal ends any compare-and-set hold on this device so the real state
                // wins, and takes back the value the app showed before the hub answered.
                clear_pending_for_path(state, &path);
                rollback_inflight(state, &path);
            }
            Vec::new()
        }
        Msg::RequestSettled { .. } => Vec::new(),
        Msg::RequestFailed {
            message,
            rollback,
            approval_id,
        } => {
            if rollback.as_ref().is_some_and(|rb| newer_command_waits(state, &rb.path)) {
                return Vec::new();
            }
            if !crate::devices::ui::observe_request_failed(state, rollback.as_ref()) {
                state.last_error = Some(message);
            }
            if let Some(rb) = rollback {
                clear_pending_for_path(state, &rb.path);
                rollback_inflight(state, &rb.path);
            }
            if let Some(id) = approval_id
                && let Some(item) = state.approvals.iter_mut().find(|a| a.ask.approval_id == id)
            {
                item.submitting = false;
            }
            Vec::new()
        }
    }
}

/// Dispatches a [`Msg`] from a Rune UI handler, syncing color scheme and running transport effects.
pub fn dispatch(state: &mut State, msg: Msg, tx: &mut Tx) {
    if state.app_handle.is_some() {
        crate::store::refresh_clock(state);
    }
    let scheme_before = state.color_scheme;
    let effects = update(state, msg);
    if state.color_scheme != scheme_before {
        tx.set_color_scheme(state.color_scheme);
        #[cfg(target_arch = "wasm32")]
        crate::browser::set_theme(state.color_scheme == ColorScheme::Light);
        if let Some(handle) = &state.app_handle {
            handle.set_color_scheme(state.color_scheme);
        }
    }
    let handle = state.app_handle.clone();
    let config = state.config.clone();
    run_effects(handle.as_ref(), &config, effects);
}

fn apply_incoming_event(state: &mut State, event: Event) -> Vec<Effect> {
    if state.events.iter().any(|e| e.id == event.id) {
        return Vec::new();
    }
    // A device the app has not seen yet (an integration was just added) reports in.
    let mut refresh = if matches!(event.kind, EventKind::Fact)
        && !is_management_traffic(&event.path, &event.schema)
        && !state.things.iter().any(|thing| thing.primary_path == event.path)
    {
        crate::rooms::on_unknown_path(state, &event.path)
    } else {
        Vec::new()
    };
    refresh.extend(apply_known_event(state, event));
    refresh
}

/// [`apply_incoming_event`] once the app knows whether the event's device is new.
fn apply_known_event(state: &mut State, event: Event) -> Vec<Effect> {
    if event.path == crate::activity::TIME_ZONE_PATH
        && event.schema == crate::activity::TIME_ZONE_SCHEMA
        && matches!(event.kind, EventKind::Fact)
        && let Some(zone) = crate::activity::HomeZone::from_payload(&event.payload)
    {
        state.home_zone = Some(zone);
    }
    if event.path == crate::rooms::LAYOUT_PATH
        && event.schema == crate::rooms::LAYOUT_SCHEMA
        && matches!(event.kind, EventKind::Fact)
    {
        crate::rooms::apply_layout(state, &event.payload);
    }
    if matches!(event.kind, EventKind::Fact) && event.schema.split('@').next() == Some("name") {
        crate::rooms::apply_name_fact(state, &event.path, &event.payload);
    }

    let mut effects = Vec::new();
    let mut skip_timeline_dup = false;
    // A routine's run told as it happens: its row in the list says so too.
    if event.schema == "routine.run@1"
        && matches!(event.kind, EventKind::Fact)
        && let Some(id) = event.payload.get("routine_id").and_then(Value::as_str)
        && let Some(flow) = state.flows.iter_mut().find(|f| f.id == id)
        && let Some(run) = run_summary(Some(&event.payload))
    {
        flow.last_run = Some(run);
        if state.routine_ui.last_run.as_ref().is_some_and(|(running, _)| running == id) {
            state.routine_ui.last_run = None;
        }
    }
    if is_management_traffic(&event.path, &event.schema) {
        // Adapter management traffic never becomes thing state and never raises the banner.
        effects = apply_management_response(state, &event);
    } else {
        let unrelated = matches!(event.kind, EventKind::Response { .. } | EventKind::Rejection { .. })
            && (newer_command_waits(state, &event.path)
                || state.devices.pending.get(&event.path).is_some_and(|pending|
                    pending.correlation_id.as_deref() != event.kind.correlation_id()));
        if unrelated {
            // Only the POST result or an approval identifies our request on this path.
        } else if matches!(event.kind, EventKind::Rejection { .. }) && is_routines_path(&event.path) {
            // The hub refused to list or change routines for this token (a guest's): nothing
            // changed, so no banner; Routines says why it is empty.
            state.routines_status = Some(ROUTINES_NOT_ALLOWED.to_owned());
        } else if let EventKind::Rejection { ref reason, .. } = event.kind {
            // Only a change this app asked for raises its banner: another app's or token's
            // refused change is theirs to hear about.
            if asked_here(state, &event.path) {
                state.last_error = Some(crate::hub_error::rejection_sentence(
                    &state.device_name(&event.path),
                    reason,
                    slow_change_at(state, &event.path),
                ));
            }
            // A rejection ends any compare-and-set hold on this Thing so the real state wins.
            clear_pending_for_path(state, &event.path);
            // The bus answers a denied request with a synthetic rejection rather than an HTTP
            // error, so this is the only place the optimistic value can be rolled back.
            rollback_inflight(state, &event.path);
        } else if is_adapter_error_response(&event) {
            // A safety-critical adapter answers a command it could not carry through with a
            // correlated `adapter.error@1` response, as for a door that never reported its end state,
            // or reported an obstruction. That must never look like a successful move, so the
            // optimistic value is rolled back and the reason is shown.
            let code = event
                .payload
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("error");
            let message = event
                .payload
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("the adapter could not carry out that request");
            // A scene's or another app's change that failed is not this app's to report.
            if asked_here(state, &event.path) {
                state.last_error = Some(crate::hub_error::device_failure_sentence(
                    &state.device_name(&event.path),
                    code,
                    message,
                    slow_change_at(state, &event.path),
                ));
            }
            clear_pending_for_path(state, &event.path);
            rollback_inflight(state, &event.path);
        } else if matches!(event.kind, EventKind::Fact)
            && !event.schema.starts_with("grant.")
            && event.schema != "request.rejected@1"
        {
            if fact_confirms_pending(state, &event) {
                if let Some(rollbacks) = state.inflight_rollbacks.get_mut(&event.path) {
                    rollbacks.retain(|rb| rb.schema != event.schema);
                    if rollbacks.is_empty() {
                        state.inflight_rollbacks.remove(&event.path);
                    }
                }
                let key = (event.path.clone(), event.schema.clone());
                let prev = state.values.insert(key, event.payload.clone());
                if prev.as_ref() == Some(&event.payload) {
                    skip_timeline_dup = true;
                }
            } else {
                // A stale intermediate while a compare-and-set is in flight: recorded in the
                // Timeline, but never allowed to bounce the control the person is holding.
            }
        }
        // A device command's answer is shown on its own row, not in the global banner.
        if !unrelated && crate::devices::ui::observe_event(state, &event) {
            state.last_error = None;
        }

        if event.schema == "grant.ask@1"
            && let Ok(ask) = serde_json::from_value::<GrantAskPayload>(event.payload.clone())
        {
            let req_payload = state
                .find_event(&ask.request_event_id)
                .map(|e| e.payload.clone());
            let asked_by_me = state.my_principal() == Some(ask.principal.as_str());
            let headline = if asked_by_me {
                own_headline(&state.device_name(&ask.path))
            } else {
                describe_approval_headline(&ask.principal, &ask.path, &ask.schema, req_payload.as_ref())
                    .replace(&human_thing_name(&ask.path), &state.device_name(&ask.path))
            };
            // This app's own change is held: its row says so until someone answers.
            if asked_by_me && !newer_command_waits(state, &ask.path)
                && let Some(pending) = state.devices.pending.get_mut(&ask.path)
                && pending.correlation_id.is_none()
            {
                pending.correlation_id = Some(ask.correlation_id.clone());
                pending.awaiting_approval = true;
            }
            if !state
                .approvals
                .iter()
                .any(|a| a.ask.approval_id == ask.approval_id)
            {
                let change = req_payload
                    .as_ref()
                    .map(|p| crate::approval_words::change_words(state.devices.unit, &ask.schema, p));
                let expires_ms = crate::approval_words::timestamp_ms(&ask.expires_at);
                state.approvals.push(PendingApproval {
                    provenance: event.provenance,
                    payload: req_payload,
                    change,
                    headline,
                    submitting: false,
                    expires_ms,
                    asked_by_me,
                    ask,
                });
            }
            // Who asked (a routine or a scene by its name), and what would change, in the hub's
            // words.
            if state.connection.is_connected() {
                effects.push(Effect::LoadApprovals);
            }
            effects.extend(keep_clock(state));
        } else if (event.schema == "grant.approved@1" || event.schema == "grant.denied@1")
            && let Ok(decision) =
                serde_json::from_value::<GrantApprovalPayload>(event.payload.clone())
            && let Some(pos) = state
                .approvals
                .iter()
                .position(|a| a.ask.approval_id == decision.approval_id)
        {
            let item = state.approvals.remove(pos);
            state.resolved_approvals.insert(
                0,
                ResolvedApproval {
                    approval_id: item.ask.approval_id,
                    headline: item.headline,
                    room: state.room_label_of(&item.ask.path),
                    approved: decision.approved,
                    decided_at: state.clock_at_home(&event.timestamp),
                },
            );
            // The hub's list, so anything else answered meanwhile leaves too.
            if state.connection.is_connected() {
                effects.push(Effect::LoadApprovals);
            }
        }
    }

    if !skip_timeline_dup {
        if state.events.len() >= MAX_EVENTS {
            state.events.pop_front();
        }
        // Maintain strict monotonic chronological order using normalized (second, nanos, id)
        // so variable fractional-second precision never re-sorts events randomly.
        fn event_sort_key(ev: &Event) -> (&str, u32, &str) {
            let (base, nanos) = crate::protocol::timestamp_sort_key(&ev.timestamp);
            (base, nanos, ev.id.as_str())
        }
        let needs_insert = state
            .events
            .back()
            .is_some_and(|last| event_sort_key(last) > event_sort_key(&event));
        if needs_insert {
            let new_key = event_sort_key(&event);
            let pos = state
                .events
                .iter()
                .position(|existing| event_sort_key(existing) > new_key)
                .unwrap_or(state.events.len());
            state.events.insert(pos, event);
        } else {
            state.events.push_back(event);
        }
    }
    effects
}

/// `true` while this app has a change to the device at `path` on its way or settling.
/// Whether the device at `path` is a protected or actuating device whose change takes time to
/// finish: one that was not confirmed after it was sent may still be happening.
fn slow_change_at(state: &State, path: &str) -> Option<crate::hub_error::SlowChange> {
    use crate::hub_error::SlowChange;
    if let Some(slow) = state.devices.pending.get(path).and_then(|pending| pending.action.slow_change()) {
        return Some(slow);
    }
    let thing = state.things.iter().find(|t| t.primary_path == path);
    let has_schema = |schema: &str| {
        state.latest_value(path, schema).is_some()
            || state
                .inflight_rollbacks
                .get(path)
                .is_some_and(|rollbacks| rollbacks.iter().any(|rb| rb.schema == schema))
            || thing.is_some_and(|t| {
                t.schemas_emitted.iter().any(|s| s == schema)
                    || t.schemas_accepted.iter().any(|s| s == schema)
            })
    };
    if [
        "lock@1",
        "lock.request@1",
        "valve@1",
        "valve.request@1",
        "security_system@1",
        "security_system.request@1",
        "alarm.control@1",
    ]
    .iter()
    .any(|s| has_schema(s))
    {
        Some(SlowChange::Changes)
    } else if ["cover@1", "cover.request@1", "blind@1", "blind.request@1"]
        .iter()
        .any(|s| has_schema(s))
    {
        Some(SlowChange::Moves)
    } else {
        None
    }
}

fn asked_here(state: &State, path: &str) -> bool {
    state.devices.pending.contains_key(path)
        || state.inflight_rollbacks.contains_key(path)
        || state.device_sends.contains_key(path)
        || state.pending_sets.keys().any(|(p, _)| p == path)
}

/// How long a protected change from a token that cannot answer approvals waits for someone to
/// allow it: as long as the hub lets a request wait, the same as a routine's.
pub const APPROVAL_WAIT_MS: u64 = 300_000;

/// Schedules the next [`Msg::ClockTick`] while an approval is counting down: every second in
/// its last minute and a half, else at most every 15 seconds.
fn keep_clock(state: &mut State) -> Vec<Effect> {
    if state.connection.is_demo() || state.clock_scheduled {
        return Vec::new();
    }
    let Some(next) = state.approvals.iter().filter_map(|a| a.expires_ms).min() else {
        return Vec::new();
    };
    let left = next.saturating_sub(state.clock_ms);
    let delay_ms = if left <= 90_000 { left.clamp(1, 1_000) } else { (left - 90_000).clamp(1_000, 15_000) };
    state.clock_scheduled = true;
    vec![Effect::ScheduleClock { delay_ms }]
}

/// Said where a family member or an assistant would add, change or run a routine or a scene.
pub const OWNER_ONLY_ROUTINES: &str = "Only the hub's owner or an admin can add, change or run routines and save scenes.";

/// Nothing is sent for a routine or scene change this token may not make; Routines says why.
fn owner_only(state: &mut State) -> Option<Vec<Effect>> {
    if state.may_manage_routines() {
        return None;
    }
    state.routines_status = Some(OWNER_ONLY_ROUTINES.to_owned());
    Some(Vec::new())
}

impl State {
    /// The time of day of `ts` in the home's zone ("11:37 AM"), or this computer's when the
    /// hub has not said its zone.
    pub fn clock_at_home(&self, ts: &str) -> String {
        crate::protocol::human_time_12h(ts, self.home_zone.as_ref(), self.utc_offset_minutes, false)
    }

    /// [`State::clock_at_home`] for a Unix millisecond instant.
    pub fn clock_at_home_ms(&self, ms: u64) -> String {
        let offset = self.home_zone.as_ref().map_or(self.utc_offset_minutes, |zone| zone.offset_at_ms(ms));
        crate::protocol::human_time_12h_from_ms(ms, offset)
    }

    /// [`State::clock_at_home`] with seconds.
    pub fn clock_secs_at_home(&self, ts: &str) -> String {
        crate::protocol::human_time_12h(ts, self.home_zone.as_ref(), self.utc_offset_minutes, true)
    }

    /// `true` for the hub's owner and an admin: they add, change and run routines and save
    /// scenes. A family member or an assistant sees routines and activates scenes.
    pub fn may_manage_routines(&self) -> bool {
        self.may_answer_approvals()
    }

    /// `false` for a token the hub never lets answer an approval (family, guest, assistant):
    /// it is shown what waits, never Allow or Deny.
    pub fn may_answer_approvals(&self) -> bool {
        !self.grants.iter().any(|g| g.action == "approve" && g.effect == crate::protocol::GrantEffect::Deny)
    }

    /// The principal this app is signed in as, when connected.
    pub fn my_principal(&self) -> Option<&str> {
        match &self.connection {
            SessionState::Connected { principal, .. } => Some(principal.as_str()),
            _ => None,
        }
    }

    /// How long a request to `path` may wait: a protected change from a token that cannot
    /// answer approvals waits as long as an approval lasts; any other `base`.
    pub fn request_deadline(&self, protected: bool, base: u64) -> u64 {
        if protected && !self.may_answer_approvals() { APPROVAL_WAIT_MS.max(base) } else { base }
    }
}

/// "Your change to Panel is waiting for approval": what a token that asked sees.
fn own_headline(device: &str) -> String {
    format!("Your change to {device} is waiting for approval")
}

/// Replaces the pending approvals with the hub's list, which survives reconnects.
///
/// An approval this app already saw live keeps what it learned then (the exact change, so it
/// can be allowed); one only known from the list can still be denied.
fn apply_hub_approvals(state: &mut State, list: Vec<crate::integrations::HubApproval>) {
    let mut next = Vec::with_capacity(list.len());
    let me = state.my_principal().map(str::to_owned);
    for item in list {
        let asked_by_me = me.as_deref() == Some(item.principal.as_str());
        let expires_ms = item.expires_ms.and_then(|ms| u64::try_from(ms).ok());
        if let Some(known) = state.approvals.iter().find(|a| a.ask.approval_id == item.id) {
            let mut known = known.clone();
            // The hub kept the exact request: an approval this app only half saw can now be
            // allowed, and the hub's words for the change win.
            if known.payload.is_none() && item.change.is_some() {
                known.payload = item.payload.clone();
            }
            if let Some(change) = item.change.clone().filter(|c| !c.trim().is_empty()) {
                known.change = Some(change);
            }
            // Who asked and why, as the hub says it: a routine by its name, a person by theirs.
            let name = if item.device_name.trim().is_empty() {
                state.device_name(&item.device_path)
            } else {
                item.device_name.clone()
            };
            if asked_by_me {
                known.headline = own_headline(&name);
            } else if !item.requested_by.trim().is_empty() {
                known.headline = describe_approval_headline(&item.principal, &item.device_path, &item.schema, known.payload.as_ref())
                    .replacen(&human_actor_name(&item.principal), &item.requested_by, 1)
                    .replace(&human_thing_name(&item.device_path), &name);
            }
            if !item.reason.trim().is_empty() {
                known.ask.reason = item.reason.clone();
            }
            known.expires_ms = expires_ms.or(known.expires_ms);
            known.asked_by_me = asked_by_me;
            next.push(known);
            continue;
        }
        let thing_id = state
            .things
            .iter()
            .find(|t| t.primary_path == item.device_path)
            .map(|t| t.thing_id.clone())
            .unwrap_or(ThingId {
                id: String::new(),
                generation: 0,
            });
        let name = if item.device_name.trim().is_empty() {
            state.device_name(&item.device_path)
        } else {
            item.device_name.clone()
        };
        let actor = if item.requested_by.trim().is_empty() {
            human_actor_name(&item.principal)
        } else {
            item.requested_by.clone()
        };
        // The hub sends the exact request only beside its words for it, after checking it
        // against the fingerprint the decision is bound to.
        let payload = item.payload.clone().filter(|_| item.change.is_some());
        let change = item
            .change
            .clone()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| payload.as_ref().map(|p| crate::approval_words::change_words(state.devices.unit, &item.schema, p)));
        let headline = if asked_by_me {
            own_headline(&name)
        } else {
            describe_approval_headline(&item.principal, &item.device_path, &item.schema, payload.as_ref())
                .replacen(&human_actor_name(&item.principal), &actor, 1)
                .replace(&human_thing_name(&item.device_path), &name)
        };
        next.push(PendingApproval {
            ask: GrantAskPayload {
                approval_id: item.id,
                correlation_id: item.correlation_id,
                payload_hash: item.payload_hash,
                expires_at: item.expires_at,
                principal: item.principal,
                thing_id,
                path: item.device_path,
                schema: item.schema,
                request_event_id: String::new(),
                reason: item.reason,
            },
            provenance: Provenance::default(),
            payload,
            change,
            headline,
            submitting: false,
            expires_ms,
            asked_by_me,
        });
    }
    state.approvals = next;
}

/// Starts a fresh connection attempt to `state.config`: leaves the demo, cancels any scheduled
/// reconnect and forgets the previous hub's identity and problem.
fn begin_connecting(state: &mut State) {
    state.persist_connection = true;
    state.session_generation += 1;
    state.connection = if state.connection.form_open() {
        SessionState::Connecting(ConnectAttempt::Manual { local_hub: state.connection.local_hub().map(str::to_owned) })
    } else {
        SessionState::connecting()
    };
}

fn is_current_error_logs_generation(state: &State, generation: u64) -> bool {
    generation == state.session_generation && state.connection.is_connected()
}

fn maybe_load_error_logs(state: &mut State) -> Vec<Effect> {
    if !state.connection.is_connected() || !state.may_manage_routines() {
        return Vec::new();
    }
    if state.error_logs.busy() || matches!(state.error_logs, ErrorLogsState::Loading | ErrorLogsState::Unavailable) {
        return Vec::new();
    }
    state.error_logs = ErrorLogsState::Loading;
    vec![Effect::LoadErrorLogs {
        generation: state.session_generation,
    }]
}

/// Drops everything derived from the hub the client was previously connected to.
///
/// A switch that fails to reach the new hub must not keep showing the old hub's routines,
/// scenes, grants or adapter list under the new hub's name, and no stale fact may satisfy a
/// lock precondition or a compare-and-set confirmation on the new hub.
fn clear_hub_derived_state(state: &mut State) {
    state.things.clear();
    state.values.clear();
    state.events.clear();
    state.approvals.clear();
    state.resolved_approvals.clear();
    state.grants.clear();
    state.adapters.clear();
    state.schemas.clear();
    state.flows.clear();
    state.scenes.clear();
    state.scene_inspector = SceneInspector::default();
    state.scene_name = TextEdit::new("");
    state.scene_removed.clear();
    state.flow_rollback.clear();
    state.flow_removed.clear();
    state.dry_run = DryRunState::default();
    state.routine_proposal = None;
    state.routine_ui.delete = ConfirmStep::Idle;
    state.routine_builder.open = false;
    state.routine_builder.editing_id = None;
    state.routine_builder.base_raw = None;
    state.routine_builder.base_spec = None;
    state.pending_sets.clear();
    state.inflight_rollbacks.clear();
    state.lock_confirm = None;
    state.cover_confirm = None;
    state.drag_origin.clear();
    state.cover_drag.clear();
    state.statistics.clear();
    state.snapshots.clear();
    state.maintenance_only = false;
    state.devices.clear_hub_state();
    state.manage.clear_hub_state();
    state.rooms.clear_hub_state();
    state.error_logs = ErrorLogsState::Idle;
    state.expanded_adapters.clear();
    state.scene_activate_armed = None;
    state.expanded_request_traces.clear();
    state.timeline_frozen_head_id = None;
    state.selected_event_id = None;
    state.selected_room = None;
    state.routines_status = None;
    state.routines_live = false;
}

/// Advances every compare-and-set hold by one state update.
///
/// Each drag message re-arms its entry, so an active drag never expires, while a drag the
/// runtime dropped (lost pointer, unmounted control) releases the control after
/// [`CAS_SETTLE_TICKS`] instead of pinning it forever. Committed entries expire the same way,
/// which is what bounds the settle window when the server simply never answers.
fn tick_pending(state: &mut State) {
    let expired: Vec<(String, String)> = state
        .pending_sets
        .iter_mut()
        .filter_map(|(key, pending)| {
            pending.settle_ticks = pending.settle_ticks.saturating_sub(1);
            (pending.settle_ticks == 0).then(|| key.clone())
        })
        .collect();

    for key in expired {
        let Some(pending) = state.pending_sets.remove(&key) else {
            continue;
        };
        if pending.dragging {
            // The gesture was lost without a release: undo the uncommitted optimistic write so
            // the control never stays pinned to a value the hub was never asked for.
            restore_drag_origin(state, &key.0);
            state.cover_drag.remove(&key.0);
            continue;
        }
        if let Some(suppressed) = pending.last_suppressed {
            state.values.insert(key, suppressed);
        }
    }
}

/// Restores the pre-drag values stashed for `path`, if any remain.
fn restore_drag_origin(state: &mut State, path: &str) {
    let keys: Vec<(String, String)> = state
        .drag_origin
        .keys()
        .filter(|(pending_path, _)| pending_path == path)
        .cloned()
        .collect();
    for key in keys {
        match state.drag_origin.remove(&key) {
            Some(Some(previous)) => {
                state.values.insert(key, previous);
            }
            Some(None) => {
                state.values.remove(&key);
            }
            None => {}
        }
    }
}

/// Counts an armed lock confirmation down so an unanswered strip disarms itself.
fn tick_cover_confirm(state: &mut State) {
    let expired = state.cover_confirm.as_mut().is_some_and(|confirm| {
        confirm.ticks_left = confirm.ticks_left.saturating_sub(1);
        confirm.ticks_left == 0
    });
    if expired && let Some(confirm) = state.cover_confirm.take() {
        state.cover_drag.remove(&confirm.path);
        clear_pending_for_path(state, &confirm.path);
        restore_drag_origin(state, &confirm.path);
    }
}

fn tick_lock_confirm(state: &mut State) {
    let expired = state
        .lock_confirm
        .as_mut()
        .is_some_and(|confirm| {
            confirm.ticks_left = confirm.ticks_left.saturating_sub(1);
            confirm.ticks_left == 0
        });
    if expired {
        state.lock_confirm = None;
    }
}

/// Drops every compare-and-set hold on `path`, whatever schema it was for.
/// Whether `path` is where routines and scenes are listed and changed.
fn is_routines_path(path: &str) -> bool {
    path == FLOW_MANAGEMENT_PATH || path.starts_with("/adapters/flow/")
}

/// What a failed `POST /v1/requests` for `path` tells the app. A 403 is the hub refusing the
/// change, said in its own words ([`Msg::RequestRefused`]); anything else is a request that did
/// not get through ([`Msg::RequestFailed`]). `message` is `err` told for a person.
pub fn request_failed(
    path: &str,
    err: &crate::hub_error::HubError,
    message: String,
    rollback: Option<OptimisticRollback>,
) -> Msg {
    if matches!(err, crate::hub_error::HubError::Forbidden { .. }) {
        Msg::RequestRefused { path: path.to_owned(), message }
    } else {
        Msg::RequestFailed { message, rollback, approval_id: None }
    }
}

/// [`request_failed`] for a routines or scenes management request: a refusal is said on
/// Routines, any other failure as [`Msg::ManagementRequestFailed`].
pub fn management_request_failed(
    path: &str,
    err: &crate::hub_error::HubError,
    message: String,
) -> Msg {
    if matches!(err, crate::hub_error::HubError::Forbidden { .. }) {
        Msg::RequestRefused { path: path.to_owned(), message }
    } else {
        Msg::ManagementRequestFailed { message }
    }
}

fn clear_pending_for_path(state: &mut State, path: &str) {
    state.pending_sets.retain(|(pending_path, _), _| pending_path != path);
}

fn newer_command_waits(state: &State, path: &str) -> bool {
    state.device_sends.get(path).is_some_and(|queue| !queue.is_empty())
}

/// Restores the values an in-flight optimistic write put on `path`, unless the server has
/// already spoken with something newer.
fn rollback_inflight(state: &mut State, path: &str) {
    let Some(rollbacks) = state.inflight_rollbacks.remove(path) else {
        return;
    };
    for rb in rollbacks {
        let key = (rb.path.clone(), rb.schema.clone());
        let superseded = state
            .values
            .get(&key)
            .is_some_and(|current| Some(current) != rb.optimistic.as_ref());
        if !superseded {
            match rb.previous {
                Some(prev) => {
                    state.values.insert(key, prev);
                }
                None => {
                    state.values.remove(&key);
                }
            }
        }
    }
}

/// True for a correlated adapter error response (`adapter.error@1` with `ok: false`).
fn is_adapter_error_response(event: &Event) -> bool {
    matches!(event.kind, EventKind::Response { .. })
        && (event.schema == "adapter.error@1" || event.payload.get("ok") == Some(&Value::Bool(false)))
        && event.payload.get("ok").and_then(Value::as_bool) != Some(true)
}

/// Decides whether an incoming `Fact` may overwrite the value a control is showing.
///
/// Returns `true` when there is no hold on the key, or when the fact confirms the committed
/// target within [`CAS_TOLERANCE`] (which also clears the hold). Returns `false` for a stale
/// intermediate, so a slider never snaps backwards mid-drag or while the server settles.
fn fact_confirms_pending(state: &mut State, event: &Event) -> bool {
    let key = (event.path.clone(), event.schema.clone());
    let Some(pending) = state.pending_sets.get(&key).cloned() else {
        return true;
    };
    if pending.dragging {
        if let Some(slot) = state.pending_sets.get_mut(&key) {
            slot.last_suppressed = Some(event.payload.clone());
        }
        return false;
    }
    let Some(observed) = pending_numeric_value(&event.schema, &event.payload) else {
        // A non-numeric fact cannot confirm a numeric target; let it through rather than
        // pinning the control forever.
        state.pending_sets.remove(&key);
        return true;
    };
    if (observed - pending.target).abs() <= CAS_TOLERANCE {
        state.pending_sets.remove(&key);
        return true;
    }
    if let Some(slot) = state.pending_sets.get_mut(&key) {
        slot.last_suppressed = Some(event.payload.clone());
    }
    false
}

/// Extracts the comparable `[0.0, 1.0]` value from a dimmer, cover or blind payload.
fn pending_numeric_value(schema: &str, payload: &Value) -> Option<f32> {
    let raw = match schema {
        "brightness@1" => payload.get("level").and_then(Value::as_f64)?,
        "cover@1" | "blind@1" | "garage_door@1" => payload
            .get("position")
            .or_else(|| payload.get("target_position"))
            .and_then(Value::as_f64)?,
        "switch@1" | "fan@1" | "outlet@1" => {
            let on = payload.get("on").and_then(Value::as_bool)?;
            return Some(if on { 1.0 } else { 0.0 });
        }
        _ => return None,
    };
    let normalised = if schema == "brightness@1" {
        normalize_brightness_unit(raw)
    } else if raw > 1.0 {
        (raw / 100.0).clamp(0.0, 1.0)
    } else {
        raw.clamp(0.0, 1.0)
    };
    Some(normalised as f32)
}

/// Sends one `lock@1` request, or applies it locally in preview mode.
/// Puts a failure sentence on the device's own row (the same place the device controls use).
fn row_failure(state: &mut State, path: &str, sentence: impl Into<String>) {
    state.devices.failures.insert(path.to_owned(), sentence.into());
}

/// The row sentence for a control pressed while the hub is unreachable.
fn row_offline(state: &mut State, path: &str) {
    let sentence = crate::devices::command::failure_sentence(
        "hub_offline",
        "",
        &crate::devices::command::DeviceAction::TurnOn,
    );
    row_failure(state, path, sentence);
}

/// A rollback that only names the device, so a transport failure lands on its row without
/// overwriting anything the hub reported.
fn row_rollback(state: &State, path: &str, schema: &str) -> OptimisticRollback {
    OptimisticRollback {
        path: path.to_owned(),
        schema: schema.to_owned(),
        previous: state.latest_value(path, schema).cloned(),
        optimistic: None,
    }
}

fn send_lock_request(state: &mut State, path: String, locked: bool) -> Vec<Effect> {
    if state.showing_stale_state() {
        row_offline(state, &path);
        return Vec::new();
    }
    let payload = json!({ "locked": locked });
    if state.connection.is_connected() {
        let schema = request_schema(state, &path, &["lock", "lock.command"], "lock@1");
        let payload = if schema == "lock.command.request@1" {
            json!({"action": if locked { "lock" } else { "unlock" }})
        } else {
            payload
        };
        let rollback = row_rollback(state, &path, "lock@1");
        let action = if locked {
            crate::devices::command::DeviceAction::Lock
        } else {
            crate::devices::command::DeviceAction::Unlock
        };
        state.devices.mark_pending(&path, action);
        vec![Effect::SendRequest {
            body: SubmitRequestBody {
                path,
                schema,
                payload,
                deadline_ms: state.request_deadline(true, DEFAULT_REQUEST_DEADLINE_MS),
                caused_by: None,
            },
            rollback: Some(rollback),
        }]
    } else {
        state
            .values
            .insert((path.clone(), "lock@1".to_owned()), payload.clone());
        push_local_preview_event(state, &path, "lock@1", payload);
        Vec::new()
    }
}

/// Marks any pending proposal stale, because the draft it was diffed against just changed.
fn mark_proposal_stale(state: &mut State) {
    if let Some(proposal) = &mut state.routine_proposal {
        proposal.stale = true;
    }
}

/// Parses the prompt bar into a reviewable proposal. Mutates nothing but the proposal itself.
fn build_routine_proposal(state: &State) -> Option<RoutineProposal> {
    let sentence = state.routine_builder.prompt.text.trim().to_owned();
    if sentence.is_empty() {
        return None;
    }
    let scenes: Vec<(String, String)> = state
        .scenes
        .iter()
        .map(|scene| (scene.id.clone(), scene.name.clone()))
        .collect();
    let outcome =
        crate::nl_parser::parse_in_home(&sentence, &state.things, &scenes, wrath_routines::Home::layout(state));
    Some(crate::routine_edit::proposal_from(state, sentence, outcome))
}

/// Replaces every colour the sentence reader named with the exact request Home's colour control
/// would send that device.
pub(crate) fn resolve_parsed_colours(state: &State, spec: &mut RoutineSpec) {
    let mut actions = spec.actions();
    let mut changed = false;
    for action in &mut actions {
        let Some(request) = &action.request else { continue };
        if request.schema != PARSED_COLOUR_SCHEMA {
            continue;
        }
        let colour = request.payload.get("colour").and_then(Value::as_str).unwrap_or_default().to_owned();
        let path = action.target_path.clone().unwrap_or_default();
        action.request = crate::routine_choices::colour_request(state, &path, &colour);
        changed = true;
    }
    if changed {
        spec.set_actions(actions);
    }
}

/// Builds the clause-by-clause diff a proposal review shows against the pinned draft.
pub(crate) fn diff_routine(
    draft: &RoutineSpec,
    candidate: &RoutineSpec,
    unit: TempUnit,
) -> Vec<ProposalItem> {
    let mut items = Vec::new();

    let when_label = candidate.trigger_summary_in(unit);
    items.push(ProposalItem {
        kind: ProposalClauseKind::When,
        change: if draft.trigger_summary_in(unit) == when_label {
            ProposalChange::Unchanged
        } else {
            ProposalChange::Change
        },
        detail: None,
        label: when_label,
    });

    for condition in &candidate.conditions {
        let label = condition.label_in(unit);
        let present = draft
            .conditions
            .iter()
            .any(|existing| existing.key() == condition.key());
        items.push(ProposalItem {
            kind: ProposalClauseKind::OnlyIf,
            change: if present {
                ProposalChange::Unchanged
            } else {
                ProposalChange::Add
            },
            detail: None,
            label,
        });
    }

    let draft_actions = draft.actions();
    let candidate_actions = candidate.actions();
    for (index, action) in candidate_actions.iter().enumerate() {
        let label = action.summary_in(unit);
        let change = match draft_actions.get(index) {
            Some(existing) if existing == action => ProposalChange::Unchanged,
            Some(_) => ProposalChange::Change,
            None => ProposalChange::Add,
        };
        items.push(ProposalItem {
            kind: ProposalClauseKind::Then,
            change,
            detail: None,
            label,
        });
    }
    // A sentence that yields fewer actions than the draft would drop the rest, so say so
    // rather than letting Apply remove them unseen.
    for action in draft_actions.iter().skip(candidate_actions.len()) {
        let label = action.summary_in(unit);
        items.push(ProposalItem {
            kind: ProposalClauseKind::Then,
            change: ProposalChange::Remove,
            detail: Some("this action would be removed".to_owned()),
            label,
        });
    }

    items
}

/// `true` when activating `scene_id` would request a `SafetyClass::Critical` schema.
fn scene_touches_critical(state: &State, scene_id: &str) -> bool {
    state
        .scenes
        .iter()
        .find(|scene| scene.id == scene_id)
        .map(|scene| {
            scene_entry_views(&scene.raw)
                .iter()
                .any(|entry| state.is_critical_schema(&entry.schema))
        })
        .unwrap_or(false)
}

/// Reads the `(path, schema, payload)` entries out of a raw scene document.
pub(crate) fn scene_entry_views(raw: &Value) -> Vec<SceneEntryView> {
    array_field(raw, "entries")
        .iter()
        .filter_map(|entry| {
            let target_path = str_field(entry, "target_path")?.trim().to_owned();
            if target_path.is_empty() {
                return None;
            }
            Some(SceneEntryView {
                target_path,
                schema: str_field(entry, "schema").unwrap_or_default().to_owned(),
                payload: entry.get("payload").cloned().unwrap_or(Value::Null),
                provenance: entry.get("provenance").cloned(),
            })
        })
        .collect()
}

/// Builds one management request effect aimed at the Flow adapter's management Thing.
pub(crate) fn management_effect(schema: &str, payload: Value) -> Effect {    Effect::SendManagementRequest {
        body: SubmitRequestBody {
            path: FLOW_MANAGEMENT_PATH.to_owned(),
            schema: schema.to_owned(),
            payload,
            deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
            caused_by: None,
        },
    }
}

/// Keep the instant, not the age, so a visible row follows the app clock. Preserve specific
/// explanations for failed, missed, skipped and late runs.
pub(crate) fn run_summary(run: Option<&Value>) -> Option<LastRun> {
    let run = run?;
    let summary = str_field(run, "summary").map(str::trim).filter(|s| !s.is_empty());
    if (summary == Some("Ran.") || (summary.is_none() && str_field(run, "outcome") == Some("ran")))
        && let Some(at) = str_field(run, "at").and_then(crate::approval_words::timestamp_ms)
    {
        return Some(LastRun::RanAt(at));
    }
    summary.map(|s| LastRun::Message(s.to_owned()))
}

/// The two list requests that hydrate the Routines and Scenes sub-views.
fn routines_list_effects() -> Vec<Effect> {
    vec![
        management_effect(FLOW_LIST_REQUEST_SCHEMA, json!({})),
        management_effect(SCENE_LIST_REQUEST_SCHEMA, json!({})),
    ]
}

fn bool_field(value: &Value, key: &str) -> Option<bool> {
    value.get(key).and_then(Value::as_bool)
}

/// Each refused setting of a scene in the hub's own words, from the `refused` list of its
/// answer or of its `scene.run@1` record: "Blinds did not take its tilt: ...", or "Ceiling Fan
/// didn't change: not allowed ..." when the reason does not name the device.
fn refusal_sentences(state: &State, payload: &Value) -> Vec<String> {
    let mut said = Vec::<String>::new();
    for refused in array_field(payload, "refused") {
        let (Some(path), Some(reason)) = (
            refused.get("path").and_then(Value::as_str),
            refused.get("reason").and_then(Value::as_str).map(str::trim).filter(|r| !r.is_empty()),
        ) else {
            continue;
        };
        let name = state.device_name(path);
        let sentence = if reason.starts_with(&name) {
            reason.to_owned()
        } else {
            format!("{name} didn't change: {reason}")
        };
        if !said.contains(&sentence) {
            said.push(sentence);
        }
    }
    said
}

/// The hub's record of a scene a device refused part of (`scene.run@1`).
pub const SCENE_RUN_SCHEMA: &str = "scene.run@1";

/// The scene a `scene.run@1` record is about, by the name it was saved with.
pub fn scene_run_subject(ev: &Event) -> Option<String> {
    (ev.schema == SCENE_RUN_SCHEMA)
        .then(|| ev.payload.get("scene_name").and_then(Value::as_str).map(str::to_owned))
        .flatten()
}

/// What a `scene.run@1` record says, with each device by the name the home shows.
pub fn scene_run_words(state: &State, ev: &Event) -> Option<String> {
    if ev.schema != SCENE_RUN_SCHEMA {
        return None;
    }
    let said = refusal_sentences(state, &ev.payload);
    (!said.is_empty()).then(|| said.join("; "))
}

/// What the hub's answer to setting a scene means, in one or two sentences: every device
/// changed, or which devices didn't change, didn't answer in time (they may still have changed)
/// or weren't reached before the scene's time ran out, by name when the hub said which; then
/// which wait for someone to allow them.
fn scene_set_message(state: &State, payload: &Value) -> String {
    let confirmed = count_field(payload, "confirmed");
    let missed = count_field(payload, "rejected") + count_field(payload, "unresolved");
    let no_answer = count_field(payload, "no_answer");
    let not_sent = count_field(payload, "not_sent");
    let waiting = count_field(payload, "waiting_approval");
    let names = |keys: &[&str]| -> Vec<String> {
        keys.iter()
            .flat_map(|key| array_field(payload, key).iter().filter_map(Value::as_str))
            .map(|path| state.device_name(path))
            .collect()
    };
    let waiting_line = match names(&["waiting_approval_paths"]) {
        named if waiting > 0 && named.len() == waiting => Some(format!(
            "{} {} for approval.",
            join_names(&named),
            if waiting == 1 { "waits" } else { "wait" }
        )),
        _ if waiting > 0 => Some(format!(
            "{waiting} {} for approval.",
            if waiting == 1 { "device waits" } else { "devices wait" }
        )),
        _ => None,
    };
    let with_waiting = |sentence: String| match &waiting_line {
        Some(line) => format!("{sentence} {line}"),
        None => sentence,
    };
    if missed == 0 && no_answer == 0 && not_sent == 0 {
        return with_waiting(format!(
            "Scene set: {confirmed} {} changed.",
            if confirmed == 1 { "device" } else { "devices" }
        ));
    }
    let said = refusal_sentences(state, payload);
    let refused_count = count_field(payload, "rejected");
    let explained = !said.is_empty() && array_field(payload, "refused").len() == refused_count;
    let mut parts = Vec::new();
    let mut first = true;
    if explained {
        first = false;
        parts.push(said.join("; "));
    }
    let mut clause = |n: usize, named: Vec<String>, one: &str, many: &str| {
        if n == 0 {
            return;
        }
        let subject = if named.len() == n {
            join_names(&named)
        } else if !first {
            n.to_string()
        } else if n == 1 {
            "1 device".to_owned()
        } else {
            format!("{n} devices")
        };
        first = false;
        parts.push(format!("{subject} {}", if n == 1 { one } else { many }));
    };
    if explained {
        clause(missed - refused_count, names(&["unresolved_paths"]), "didn't change", "didn't change");
    } else {
        clause(missed, names(&["refused_paths", "unresolved_paths"]), "didn't change", "didn't change");
    }
    let only_no_answer = missed == 0 && not_sent == 0;
    clause(
        no_answer,
        names(&["no_answer_paths"]),
        if only_no_answer { "didn't answer in time, so it may not have changed" } else { "didn't answer in time" },
        if only_no_answer { "didn't answer in time, so they may not have changed" } else { "didn't answer in time" },
    );
    clause(not_sent, names(&["not_sent_paths"]), "wasn't reached in time", "weren't reached in time");
    let listed = match parts.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    };
    let one = missed + no_answer + not_sent == 1;
    with_waiting(format!("Scene set, but {listed}. Check {} on Home.", if one { "it" } else { "them" }))
}

/// "Kitchen", "Kitchen and Porch light", "Hall, Kitchen and 2 more".
fn join_names(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, c] => format!("{a}, {b} and {c}"),
        [a, b, rest @ ..] => format!("{a}, {b} and {} more", rest.len()),
    }
}

fn count_field(value: &Value, key: &str) -> usize {
    value
        .get(key)
        .and_then(Value::as_u64)
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .unwrap_or(0)
}

fn array_field<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Names every scene action after its scene as the hub lists it, so a routine reads "Set the
/// scene Movie night" and follows a rename.
pub(crate) fn refresh_scene_labels(state: &mut State) {
    let names: BTreeMap<String, String> = state
        .scenes
        .iter()
        .map(|scene| (scene.id.clone(), scene.name.clone()))
        .collect();
    let rename = |spec: &mut RoutineSpec| {
        let mut actions = spec.actions();
        let mut changed = false;
        for action in &mut actions {
            if action.kind == ActionKind::Scene
                && let Some(name) = action.target_path.as_ref().and_then(|id| names.get(id))
                && &action.target != name
            {
                action.target = name.clone();
                changed = true;
            }
        }
        if changed {
            spec.set_actions(actions);
        }
        changed
    };
    for flow in &mut state.flows {
        if let Some(spec) = &mut flow.spec
            && rename(spec)
        {
            flow.action_summary = spec.action_summary_in(state.devices.unit, None);
        }
    }
    rename(&mut state.routine_builder.spec);
}

/// Applies one Flow/Scene management response, returning any follow-up effects.
fn apply_management_response(state: &mut State, event: &Event) -> Vec<Effect> {
    let payload = &event.payload;
    let ok = bool_field(payload, "ok").unwrap_or(false);
    let error = str_field(payload, "error")
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);

    match event.schema.as_str() {
        FLOW_LIST_RESPONSE_SCHEMA => {
            if ok {
                let runs = payload.get("runs");
                let flows: Vec<FlowSummary> = array_field(payload, "flows")
                    .iter()
                    .filter_map(|spec| flow_summary_from_spec(state, spec))
                    .map(|mut flow| {
                        flow.last_run = run_summary(runs.and_then(|runs| runs.get(&flow.id)));
                        flow
                    })
                    .collect();
                state.flows = flows;
                state.routines_live = true;
                state.routines_status = None;
                refresh_scene_labels(state);
                state.flow_rollback.clear();
                state.flow_removed.clear();
                if let Some(selected) = state.routine_builder.editing_id.as_ref()
                    && !state.flows.iter().any(|f| &f.id == selected)
                {
                    state.dry_run = DryRunState::default();
                }
            } else {
                state.routines_status = Some(
                    error.unwrap_or_else(|| "Routines are unavailable on this hub".to_owned()),
                );
            }
            Vec::new()
        }
        FLOW_UPSERT_RESPONSE_SCHEMA => {
            let id = str_field(payload, "id").unwrap_or_default().to_owned();
            if ok {
                state.flow_rollback.remove(&id);
                state.flow_removed.remove(&id);
                state.routine_ui.unconfirmed.remove(&id);
                let name = state
                    .flows
                    .iter()
                    .find(|f| f.id == id)
                    .map(|f| f.name.clone())
                    .unwrap_or_else(|| "The routine".to_owned());
                state.routines_status = Some(match state.flows.iter().find(|f| f.id == id) {
                    Some(flow) if !flow.active => format!("{name} is saved and off."),
                    _ => format!("{name} is saved on your hub."),
                });
                if let Some(old) = state.routine_ui.renames.remove(&id) {
                    // The hub has the routine under its new name: retire the old one.
                    state.routine_ui.retiring.insert(old.clone(), id);
                    return vec![management_effect(
                        FLOW_REMOVE_REQUEST_SCHEMA,
                        json!({ "id": old }),
                    )];
                }
            } else {
                let _ = error;
                if let Some(old) = state.routine_ui.renames.remove(&id) {
                    // The new name was refused: the routine is as it was, under its old name.
                    state.routine_ui.unconfirmed.remove(&id);
                    state.flow_rollback.remove(&id);
                    if let Some(removed) = state.flow_removed.remove(&old) {
                        match state.flows.iter().position(|f| f.id == id) {
                            Some(index) => state.flows[index] = removed.summary,
                            None => {
                                let index = removed.index.min(state.flows.len());
                                state.flows.insert(index, removed.summary);
                            }
                        }
                    }
                    state.routines_status = Some(
                        "The hub didn't save the new name. The routine is as it was.".to_owned(),
                    );
                } else if state.routine_ui.unconfirmed.remove(&id) {
                    // The hub refused a routine it never had: take the row away again.
                    state.flows.retain(|f| f.id != id);
                    state.flow_rollback.remove(&id);
                    state.routines_status = Some(
                        "The hub didn't accept the new routine, so it wasn't added.".to_owned(),
                    );
                } else {
                    if let Some(previous) = state.flow_rollback.remove(&id)
                        && let Some(flow) = state.flows.iter_mut().find(|f| f.id == id)
                    {
                        flow.active = previous;
                    }
                    state.routines_status =
                        Some("The hub didn't save that change. The routine is as it was.".to_owned());
                }
            }
            Vec::new()
        }
        FLOW_REMOVE_RESPONSE_SCHEMA => {
            let id = str_field(payload, "id").unwrap_or_default().to_owned();
            let retired = state.routine_ui.retiring.remove(&id);
            if ok {
                state.flow_removed.remove(&id);
                state.flow_rollback.remove(&id);
                // Retiring a renamed routine's old id is part of the rename, not a delete.
                if retired.is_none() {
                    state.routines_status = Some("Routine deleted.".to_owned());
                }
            } else if let Some(new_id) = retired {
                // The hub kept the old one too: show both, as the hub has them.
                if let Some(removed) = state.flow_removed.remove(&id) {
                    let index = removed.index.min(state.flows.len());
                    state.flows.insert(index, removed.summary);
                }
                let name = state
                    .flows
                    .iter()
                    .find(|f| f.id == new_id)
                    .map(|f| f.name.clone())
                    .unwrap_or_else(|| "The routine".to_owned());
                state.routines_status = Some(format!(
                    "{name} is saved, but the hub kept the routine under its old name too. Delete the one you don't want."
                ));
            } else {
                if let Some(removed) = state.flow_removed.remove(&id) {
                    let index = removed.index.min(state.flows.len());
                    state.flows.insert(index, removed.summary);
                }
                let _ = error;
                state.routines_status =
                    Some("The hub didn't remove that routine, so it's back in the list.".to_owned());
            }
            Vec::new()
        }
        SCENE_LIST_RESPONSE_SCHEMA => {
            if ok {
                state.scenes = array_field(payload, "scenes")
                    .iter()
                    .filter_map(scene_summary_from_value)
                    .collect();
                state.scene_removed.clear();
                refresh_scene_labels(state);
                // Rebuild the open inspector from the refreshed document, so a re-capture never
                // leaves the panel showing payloads or exclusion indices the scene no longer has.
                if let Some(open_id) = state.scene_inspector.saved_id() {
                    match state.scenes.iter().find(|scene| scene.id == open_id) {
                        Some(scene) => {
                            state.scene_inspector = SceneInspector::viewing(scene);
                            state.scene_name = TextEdit::new(&scene.name);
                        }
                        None => {
                            state.scene_inspector = SceneInspector::default();
                            state.scene_name = TextEdit::new("");
                        }
                    }
                }
            } else {
                state.routines_status =
                    Some(error.unwrap_or_else(|| "Scenes are unavailable on this hub".to_owned()));
            }
            Vec::new()
        }
        SCENE_REMOVE_RESPONSE_SCHEMA => {
            let id = str_field(payload, "id").unwrap_or_default().to_owned();
            if ok {
                state.scene_removed.remove(&id);
                state.routines_status = Some("Scene deleted".to_owned());
            } else {
                if let Some(removed) = state.scene_removed.remove(&id) {
                    let index = removed.index.min(state.scenes.len());
                    state.scenes.insert(index, removed.summary);
                }
                state.routines_status =
                    Some(error.unwrap_or_else(|| "That scene could not be deleted".to_owned()));
            }
            Vec::new()
        }
        SCENE_CAPTURE_RESPONSE_SCHEMA => {
            if ok {
                let entries = count_field(payload, if payload.get("devices").is_some() { "devices" } else { "entries" });
                if let Some(id) = str_field(payload, "id")
                    && state.scene_inspector.draft().is_some_and(|draft| draft.id == id)
                    && let SceneInspector::Creating(draft) | SceneInspector::Recapturing(draft) = &mut state.scene_inspector
                {
                    state.scene_inspector = SceneInspector::Viewing { draft: draft.clone(), delete: ConfirmStep::Idle };
                }
                state.routines_status = Some(format!(
                    "Saved the scene with {entries} {}.",
                    if entries == 1 { "device" } else { "devices" }
                ));
                vec![management_effect(SCENE_LIST_REQUEST_SCHEMA, json!({}))]
            } else {
                let _ = error;
                state.routines_status =
                    Some("The hub didn't save that scene. Nothing changed.".to_owned());
                Vec::new()
            }
        }
        SCENE_ACTIVATE_RESPONSE_SCHEMA => {
            if ok {
                state.routines_status = Some(scene_set_message(state, payload));
            } else {
                let _ = error;
                state.routines_status =
                    Some("The hub couldn't set that scene. Nothing changed.".to_owned());
            }
            Vec::new()
        }
        crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA => {
            crate::routine_edit::apply_run_response(state, payload);
            Vec::new()
        }
        crate::routine_edit::SCENE_RENAME_RESPONSE_SCHEMA => {
            crate::routine_edit::apply_rename_response(state, payload)
        }
        FLOW_SIMULATE_RESPONSE_SCHEMA => {
            // A reply can arrive after the person has opened a different routine.
            if !state.dry_run.running() || !state.routine_builder.open
                || str_field(payload, "flow_id").is_some_and(|id| !id.is_empty()
                    && state.routine_builder.editing_id.as_deref() != Some(id))
            {
                return Vec::new();
            }
            let report = parse_dry_run_report(payload);
            if ok {
                state.dry_run = DryRunState::Done(report);
            } else {
                let message = report
                    .error
                    .clone()
                    .unwrap_or_else(|| "The hub couldn't test that routine.".to_owned());
                state.dry_run = DryRunState::Failed(message);
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// Builds a routine row from a server-provided flow specification JSON document.
///
/// The editable [`RoutineSpec`] is derived from the live `FlowSpec` rather than left `None`, so
/// opening a hub routine for editing never falls back to defaults.
fn flow_summary_from_spec(state: &State, spec: &Value) -> Option<FlowSummary> {
    let id = str_field(spec, "id")?.trim().to_owned();
    if id.is_empty() {
        return None;
    }
    // A routine the editor reads in full is described from what it does; anything else from
    // its parts, and its editable spec keeps what the editor can't show for the merge.
    let read = crate::routine_wire::read_in_home(spec, state);
    Some(FlowSummary {
        name: str_field(spec, "name")
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| wrath_routines::routine_name::name_from_id(&id)),
        active: bool_field(spec, "enabled").unwrap_or(true),
        trigger_summary: read
            .as_ref()
            .map(|spec| spec.trigger_summary_in(state.devices.unit))
            .unwrap_or_else(|| describe_trigger_spec(state, spec)),
        action_summary: read
            .as_ref()
            .map(|spec| spec.action_summary_in(state.devices.unit, Some(state)))
            .unwrap_or_else(|| describe_emit_actions(state, spec)),
        spec: Some(read.unwrap_or_else(|| routine_spec_from_raw(state, spec))),
        raw_spec: Some(spec.clone()),
        last_run: None,
        id,
    })
}

/// Derives an editable [`RoutineSpec`] from a live `FlowSpec` without losing what it can express.
///
/// Anything the editor cannot express (scripts, unknown predicate operators, `emit_fact`
/// actions, per-action deadlines and idempotency keys) stays in `raw_spec` and is preserved by
/// [`synthesise_flow_spec`] when the routine is saved again.
fn routine_spec_from_raw(state: &State, raw: &Value) -> RoutineSpec {
    // A routine the editor reads in full is exactly what it reads.
    if let Some(spec) = crate::routine_wire::read_in_home(raw, state) {
        return spec;
    }
    let mut spec = RoutineSpec {
        notify_message: String::new(),
        ..RoutineSpec::default()
    };

    let filter = &raw["trigger_route"]["filter"];
    let schema_value = str_field(&filter["schema"], "value").unwrap_or_default();
    let target_value = str_field(&filter["target"], "value").unwrap_or_default();
    let predicates = array_field(raw, "filter_predicates");
    let room = trigger_room(state, target_value).unwrap_or_default();

    match schema_value {
        "sun@1" => {
            spec.trigger_kind = TriggerKind::Sunset;
            spec.sunset_offset_min = 0;
        }
        "clock.tick@1" => {
            spec.trigger_kind = TriggerKind::TimeOfDay;
            if let Some((hour, minute)) = find_time_of_day(predicates) {
                spec.time_hour = hour;
                spec.time_minute = minute;
            }
        }
        "motion@1" => {
            spec.trigger_kind = TriggerKind::Motion;
            spec.room = room;
        }
        "occupancy@1" => {
            spec.trigger_kind = TriggerKind::VacantFor;
            spec.room = room;
            if let Some(duration_ms) = raw
                .get("transform")
                .filter(|t| str_field(t, "kind") == Some("hold"))
                .and_then(|t| t.get("duration_ms"))
                .and_then(Value::as_u64)
            {
                spec.vacant_minutes =
                    u16::try_from((duration_ms / 60_000).clamp(1, 120)).unwrap_or(1);
            }
        }
        _ => {
            spec.trigger_kind = TriggerKind::TimeOfDay;
        }
    }

    // Any predicate the editor does not own becomes an explicit, editable condition where it
    // can be expressed; anything else is preserved verbatim on save. Only the *first* predicate
    // matching the trigger's own shape is treated as the trigger's; a repeat of the same shape is
    // a real `ONLY IF` condition and must survive the round trip.
    let mut trigger_predicate_seen = false;
    for predicate in predicates {
        if is_editor_owned_predicate(predicate, schema_value) && !trigger_predicate_seen {
            trigger_predicate_seen = true;
            continue;
        }
        if let Some(condition) = condition_from_predicate(predicate, schema_value, target_value) {
            spec.conditions.push(condition);
        }
    }

    let mut actions: Vec<RoutineAction> = array_field(raw, "emit_actions")
        .iter()
        .filter_map(routine_action_from_emit)
        .collect();
    if actions.is_empty() {
        actions.push(RoutineAction::new(ActionKind::Light, String::new()));
    }
    spec.set_actions(actions);

    spec
}

/// `true` when the editor regenerates this predicate itself from the chosen trigger.
///
/// The value must match what the editor would emit: a sunrise predicate (`above_horizon: true`)
/// or a motion-cleared predicate is a different trigger, and owning it would silently rewrite
/// the routine to the opposite meaning.
fn is_editor_owned_predicate(predicate: &Value, trigger_schema: &str) -> bool {
    let op = str_field(predicate, "op").unwrap_or_default();
    let pointer = str_field(predicate, "pointer").unwrap_or_default();
    let value = predicate.get("value");
    match (trigger_schema, op, pointer) {
        ("sun@1", "field_equals", "above_horizon") => value.and_then(Value::as_bool) == Some(false),
        ("motion@1", "field_equals", "detected") => value.and_then(Value::as_bool) == Some(true),
        ("occupancy@1", "field_equals", "occupied") => {
            value.and_then(Value::as_bool) == Some(false)
        }
        ("clock.tick@1", "time_of_day", _) => {
            predicate.get("end_hour").is_none() && predicate.get("end_minute").is_none()
        }
        _ => false,
    }
}

/// Projects one predicate onto an editable condition, or `None` when it cannot be expressed.
fn condition_from_predicate(predicate: &Value, trigger_schema: &str, target: &str) -> Option<RoutineCondition> {
    let op = str_field(predicate, "op")?;
    match op {
        "time_of_day" => {
            let hour = predicate.get("hour").and_then(Value::as_u64).unwrap_or(0).min(23) as u8;
            let minute = predicate
                .get("minute")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(59) as u8;
            let end_hour = predicate
                .get("end_hour")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(hour))
                .min(23) as u8;
            let end_minute = predicate
                .get("end_minute")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(minute))
                .min(59) as u8;
            Some(RoutineCondition::TimeWindow {
                from_hour: hour,
                from_minute: minute,
                to_hour: end_hour,
                to_minute: end_minute,
            })
        }
        "field_equals" => {
            let pointer = str_field(predicate, "pointer")?;
            let value = predicate.get("value")?.clone();
            if pointer == "above_horizon" {
                return Some(match value.as_bool() {
                    Some(true) => RoutineCondition::Daytime,
                    _ => RoutineCondition::AfterSunset,
                });
            }
            let (schema, field) = match pointer {
                "on" => ("switch@1", "on"),
                "locked" => ("lock@1", "locked"),
                "open" if trigger_schema == "contact@1" => (trigger_schema, "open"),
                "state" | "position" if matches!(trigger_schema, "cover@1" | "blind@1") => (trigger_schema, pointer),
                "level" => ("brightness@1", "level"),
                _ => return None,
            };
            Some(RoutineCondition::DeviceState {
                target: target.to_owned(),
                schema: schema.to_owned(),
                field: field.to_owned(),
                value,
            })
        }
        _ => None,
    }
}

/// The room a trigger watching `target` names: the room its device is in (by the hub's rooms),
/// the device's name when it is in no room, or what the path shows for anything else.
fn trigger_room(state: &State, target: &str) -> Option<String> {
    match state.things.iter().find(|thing| thing.primary_path == target) {
        Some(thing) => Some(match state.room_id_for(thing) {
            Some(id) => state.room_name(&id),
            None => state.device_name(target),
        }),
        None => room_clause(target),
    }
}

/// Reads every hub routine again with the rooms and names the person set now, so a routine
/// that watches a room says that room's new name after a rename, and its sensor's name once
/// the room is removed.
pub(crate) fn refresh_routine_rooms(state: &mut State) {
    state.refresh_room_index();
    let fresh: Vec<Option<(String, String, RoutineSpec)>> = state
        .flows
        .iter()
        .map(|flow| {
            let raw = flow.raw_spec.as_ref()?;
            let summary = flow_summary_from_spec(state, raw)?;
            Some((summary.trigger_summary, summary.action_summary, summary.spec?))
        })
        .collect();
    for (flow, fresh) in state.flows.iter_mut().zip(fresh) {
        if let Some((trigger, action, spec)) = fresh {
            flow.trigger_summary = trigger;
            flow.action_summary = action;
            flow.spec = Some(spec);
        }
    }
    refresh_scene_labels(state);
}

/// Plain-English trigger clause derived from `trigger_route`, predicates and transform.
fn describe_trigger_spec(state: &State, spec: &Value) -> String {
    let filter = &spec["trigger_route"]["filter"];
    let schema_kind = str_field(&filter["schema"], "kind").unwrap_or("any");
    let schema_value = str_field(&filter["schema"], "value").unwrap_or_default();
    let target_value = str_field(&filter["target"], "value").unwrap_or_default();
    let predicates = array_field(spec, "filter_predicates");

    let mut room = trigger_room(state, target_value);
    let mut summary = match schema_value {
        "temperature@1" => predicates.first()
            .and_then(|p| crate::routine_model::DeviceChange::from_wire(schema_value, p))
            .map_or_else(|| "Temperature changes".to_owned(), |c| c.sentence("Temperature", state.devices.unit)),
        "sun@1" if predicate_equals_bool(predicates, "above_horizon", true) => "At sunrise".to_owned(),
        "sun@1" => "At sunset".to_owned(),
        "clock.tick@1" => match find_time_of_day(predicates) {
            Some((hour, minute)) => format!("Every day at {}", format_time_12h(hour, minute)),
            None => "On a daily schedule".to_owned(),
        },
        "motion@1" if predicate_equals_bool(predicates, "detected", false) => "Motion cleared".to_owned(),
        "motion@1" => "Motion detected".to_owned(),
        "occupancy@1" => {
            let area = room.take().unwrap_or_else(|| "Area".to_owned());
            if predicate_equals_bool(predicates, "occupied", true) {
                format!("{area} occupied")
            } else if predicate_equals_bool(predicates, "occupied", false) {
                format!("{area} clear")
            } else {
                format!("{area} occupancy changes")
            }
        }
        other if schema_kind == "any" || other.is_empty() => "Any change".to_owned(),
        other => format!("{} changes", human_schema_label(other)),
    };

    if let Some(room) = room {
        summary.push_str(" in ");
        summary.push_str(&room);
    }
    if let Some(held) = hold_clause(spec.get("transform")) {
        summary.push_str(" for ");
        summary.push_str(&held);
    }
    summary
}

/// Plain-English action clause derived from `emit_actions` (never raw JSON).
fn describe_emit_actions(state: &State, spec: &Value) -> String {
    let actions = array_field(spec, "emit_actions");
    if actions.is_empty() {
        return "No action".to_owned();
    }
    if let Some(steps) = actions.iter().map(routine_action_from_emit).collect::<Option<Vec<_>>>() {
        let mut routine = RoutineSpec::default();
        routine.set_actions(steps);
        return routine.action_summary_in(state.devices.unit, Some(state));
    }
    let mut parts: Vec<String> = actions
        .iter()
        .take(MAX_DESCRIBED_ACTIONS)
        .map(|action| describe_emit_action(action, state.devices.unit))
        .collect();
    let remaining = actions.len().saturating_sub(MAX_DESCRIBED_ACTIONS);
    if remaining > 0 {
        parts.push(format!("{remaining} more"));
    }
    parts.join(", then ")
}

fn describe_emit_action(action: &Value, unit: TempUnit) -> String {
    let target = str_field(action, "target_path").unwrap_or_default();
    let schema = str_field(action, "schema").unwrap_or_default();
    let payload = action.get("payload_override");
    let name = if target.trim().is_empty() {
        "a device".to_owned()
    } else {
        human_thing_name(target)
    };
    let field = |key: &str| payload.and_then(|p| p.get(key));

    match schema {
        "thermostat@1" | "thermostat.request@1" if str_field(action, "kind") == Some("emit_request") => {
            let request = crate::routine_model::ActionRequest {
                schema: schema.into(), payload: payload.cloned().unwrap_or_default(),
            };
            crate::routine_model::request_summary(&name, &request, unit)
        }
        "switch@1" => match field("on").and_then(Value::as_bool) {
            Some(false) => format!("Turn off {name}"),
            _ => format!("Turn on {name}"),
        },
        "brightness@1" => match field("level").and_then(Value::as_f64) {
            Some(level) => {
                let pct = (level.clamp(0.0, 1.0) * 100.0).round() as u32;
                format!("Set {name} to {pct}%")
            }
            None => format!("Dim {name}"),
        },
        "lock@1" => match field("locked").and_then(Value::as_bool) {
            Some(false) => format!("Unlock {name}"),
            _ => format!("Lock {name}"),
        },
        "cover@1" | "blind@1" | "garage_door@1" | "cover.request@1" | "blind.request@1" | "garage_door.request@1" =>
            payload.and_then(CoverMove::parse).map_or_else(|| format!("Move {name}"), |movement| movement.words(&format!(" {name}"))),
        "notify.send.request@1" => match field("message").and_then(Value::as_str) {
            Some(message) if !message.trim().is_empty() => {
                format!("Notify \"{}\"", message.trim())
            }
            _ => "Send a notification".to_owned(),
        },
        _ => format!("Update {name}"),
    }
}

fn predicate_equals_bool(predicates: &[Value], pointer: &str, expected: bool) -> bool {
    predicates.iter().any(|pred| {
        str_field(pred, "op") == Some("field_equals")
            && str_field(pred, "pointer") == Some(pointer)
            && pred.get("value").and_then(Value::as_bool) == Some(expected)
    })
}

fn find_time_of_day(predicates: &[Value]) -> Option<(u8, u8)> {
    predicates.iter().find_map(|pred| {
        if str_field(pred, "op") != Some("time_of_day") {
            return None;
        }
        let hour = pred
            .get("hour")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(23) as u8;
        let minute = pred
            .get("minute")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(59) as u8;
        Some((hour, minute))
    })
}

/// Describes a `hold` transform as a calm duration (`"5 min"`).
fn hold_clause(transform: Option<&Value>) -> Option<String> {
    let transform = transform?;
    if str_field(transform, "kind") != Some("hold") {
        return None;
    }
    let duration_ms = transform.get("duration_ms").and_then(Value::as_u64)?;
    if duration_ms == 0 {
        return None;
    }
    if duration_ms % 60_000 == 0 {
        Some(format!("{} min", duration_ms / 60_000))
    } else {
        Some(format!("{} s", (duration_ms / 1_000).max(1)))
    }
}

fn scene_summary_from_value(raw: &Value) -> Option<SceneSummary> {
    let id = str_field(raw, "id")?.trim().to_owned();
    if id.is_empty() {
        return None;
    }
    let name = str_field(raw, "name")
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| humanise_id(&id));
    Some(SceneSummary {
        id,
        name,
        entries: array_field(raw, "entries").len(),
        captured_at: str_field(raw, "captured_at").map(str::to_owned),
        raw: raw.clone(),
    })
}

fn parse_dry_run_report(payload: &Value) -> DryRunReport {
    DryRunReport {
        flow_id: str_field(payload, "flow_id").unwrap_or_default().to_owned(),
        actions: array_field(payload, "actions")
            .iter()
            .map(parse_dry_run_action)
            .collect(),
        traces: array_field(payload, "traces")
            .iter()
            .map(|trace| DryRunTrace {
                at_ms: trace.get("at_ms").and_then(Value::as_u64).unwrap_or(0),
                stage: str_field(trace, "stage").unwrap_or_default().to_owned(),
                detail: str_field(trace, "detail").unwrap_or_default().to_owned(),
                outcome: outcome_flag(trace.get("outcome")),
            })
            .collect(),
        suppressed: array_field(payload, "suppressed")
            .iter()
            .map(|entry| DryRunSuppressed {
                at_ms: entry.get("at_ms").and_then(Value::as_u64).unwrap_or(0),
                event_id: str_field(entry, "event_id").unwrap_or_default().to_owned(),
                reason: str_field(entry, "reason").unwrap_or_default().to_owned(),
            })
            .collect(),
        events_considered: count_field(payload, "events_considered"),
        triggers_matched: count_field(payload, "triggers_matched"),
        truncated: bool_field(payload, "truncated").unwrap_or(false),
        error: str_field(payload, "error")
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned),
    }
}

fn parse_dry_run_action(action: &Value) -> DryRunAction {
    DryRunAction {
        step: str_field(action, "step").unwrap_or_default().to_owned(),
        kind: str_field(action, "kind").unwrap_or_default().to_owned(),
        target_path: str_field(action, "target_path")
            .unwrap_or_default()
            .to_owned(),
        schema: str_field(action, "schema").unwrap_or_default().to_owned(),
        payload: action.get("payload").cloned().unwrap_or(Value::Null),
        deadline_ms: action.get("deadline_ms").and_then(Value::as_u64),
        at_ms: action.get("at_ms").and_then(Value::as_u64).unwrap_or(0),
        at_timestamp: str_field(action, "at_timestamp").map(str::to_owned),
        provenance: provenance_summary(action.get("provenance")),
        unresolved: bool_field(action, "unresolved").unwrap_or(false),
    }
}

fn outcome_flag(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "true" | "pass" | "passed" | "ok" | "matched"
        ),
        _ => false,
    }
}

/// Human summary of a provenance field, accepting either an object or a plain label.
fn provenance_summary(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return "Integration".to_owned();
    };
    if let Some(text) = value.as_str() {
        let trimmed = text.trim();
        return if trimmed.is_empty() {
            "Integration".to_owned()
        } else {
            trimmed.to_owned()
        };
    }
    serde_json::from_value::<Provenance>(value.clone())
        .map(|provenance| provenance.summary().to_owned())
        .unwrap_or_else(|_| "Integration".to_owned())
}

/// Wire description of one resolved trigger.
struct TriggerWire {
    target_kind: &'static str,
    target_value: String,
    schema: &'static str,
    transform: Value,
}

/// The predicates a regenerated trigger needs for its own schema.
fn trigger_predicates(spec: &RoutineSpec) -> Vec<Value> {
    match spec.trigger_kind {
        TriggerKind::Sunset => vec![json!({
            "op": "field_equals",
            "pointer": "above_horizon",
            "value": false
        })],
        TriggerKind::TimeOfDay => vec![json!({
            "op": "time_of_day",
            "hour": spec.time_hour.min(23),
            "minute": spec.time_minute.min(59),
            "timezone": { "kind": "local" }
        })],
        TriggerKind::Motion => vec![json!({
            "op": "field_equals",
            "pointer": "detected",
            "value": true
        })],
        TriggerKind::VacantFor => vec![json!({
            "op": "field_equals",
            "pointer": "occupied",
            "value": false
        })],
        // Written only by `routine_wire::compile`; the merge below refuses these.
        TriggerKind::Sunrise | TriggerKind::Device | TriggerKind::Presence => Vec::new(),
    }
}

/// Resolves the builder's trigger against the live snapshot, falling back to a path glob.
fn resolve_trigger(state: &State, spec: &RoutineSpec) -> TriggerWire {
    match spec.trigger_kind {
        TriggerKind::Sunset | TriggerKind::Sunrise | TriggerKind::Device | TriggerKind::Presence => {
            let (target_kind, target_value) = trigger_target(state, "sun@1", None, "/astronomy/**");
            TriggerWire {
                target_kind,
                target_value,
                schema: "sun@1",
                transform: json!({
                    "kind": "identity"
                }),
            }
        }
        TriggerKind::TimeOfDay => {
            let (target_kind, target_value) =
                trigger_target(state, "clock.tick@1", None, "/adapters/clock/**");
            TriggerWire {
                target_kind,
                target_value,
                schema: "clock.tick@1",
                transform: json!({
                    "kind": "identity"
                }),
            }
        }
        TriggerKind::Motion => {
            let (target_kind, target_value) =
                trigger_target(state, "motion@1", Some(spec.room.as_str()), "/home/**");
            TriggerWire {
                target_kind,
                target_value,
                schema: "motion@1",
                transform: json!({
                    "kind": "identity"
                }),
            }
        }
        TriggerKind::VacantFor => {
            let room = (!spec.room.trim().is_empty()).then_some(spec.room.as_str());
            let (target_kind, target_value) =
                trigger_target(state, "occupancy@1", room, "/home/**");
            let vacant = json!({
                "op": "field_equals",
                "pointer": "occupied",
                "value": false
            });
            let duration_ms = u64::from(spec.vacant_minutes).saturating_mul(60_000);
            TriggerWire {
                target_kind,
                target_value,
                schema: "occupancy@1",
                transform: json!({
                    "kind": "hold",
                    "predicate": vacant,
                    "duration_ms": duration_ms,
                    "retrigger": false
                }),
            }
        }
    }
}

/// Picks the live Thing emitting `schema` (optionally inside `room`), else a path glob.
fn trigger_target(
    state: &State,
    schema: &str,
    room: Option<&str>,
    fallback_glob: &str,
) -> (&'static str, String) {
    let found = state.things.iter().find(|thing| {
        thing.schemas_emitted.iter().any(|s| s == schema)
            && room.is_none_or(|room| state.path_in_room(&thing.primary_path, room))
    });
    match found {
        Some(thing) => ("exact_path", thing.primary_path.clone()),
        // A named room with no matching sensor must never fall back to a house-wide glob: that
        // would silently widen "motion in the bedroom" to "motion anywhere".
        None if room.is_some() => ("exact_path", format!("/nonexistent/{schema}")),
        None => ("path_glob", fallback_glob.to_owned()),
    }
}

/// Serializes one `ONLY IF` condition into a FlowSpec predicate, or `None` when unresolved.
///
/// The engine evaluates predicates against the trigger event's own payload, so only conditions
/// that read that payload are emitted. `RoutineCondition::is_supported_for` is the gate.
fn condition_predicate(_state: &State, condition: &RoutineCondition) -> Option<Value> {
    match condition {
        RoutineCondition::AfterSunset => Some(json!({
            "op": "field_equals",
            "pointer": "above_horizon",
            "value": false
        })),
        RoutineCondition::Daytime => Some(json!({
            "op": "field_equals",
            "pointer": "above_horizon",
            "value": true
        })),
        RoutineCondition::TimeWindow {
            from_hour,
            from_minute,
            to_hour,
            to_minute,
        } => Some(json!({
            "op": "time_of_day",
            "hour": (*from_hour).min(23),
            "minute": (*from_minute).min(59),
            "end_hour": (*to_hour).min(23),
            "end_minute": (*to_minute).min(59),
            "timezone": { "kind": "local" }
        })),
        // The engine cannot read another Thing's retained state from a trigger event, so a
        // cross-Thing condition is refused rather than compiled into something that never fires.
        RoutineCondition::DeviceState { .. } => None,
    }
}

/// The routine to send for a save, or the sentence that says why it can't be saved.
///
/// A new routine, or one whose every part the editor reads, is compiled whole by
/// [`crate::routine_wire::compile`]. A routine made elsewhere is merged into what the hub has, so
/// nothing the editor can't show is lost.
pub(crate) fn routine_save_spec(
    state: &State,
    spec: &RoutineSpec,
    id: &str,
    enabled: bool,
) -> Result<Value, String> {
    let base = state.routine_builder.base_raw.as_ref();
    if base.is_none_or(|raw| crate::routine_wire::read(raw).is_some()) {
        return crate::routine_wire::compile(state, spec, id, enabled);
    }
    synthesise_flow_spec(state, spec, id, base, state.routine_builder.base_spec.as_ref()).ok_or_else(
        || {
            crate::routine_wire::save_blocker(state, spec).unwrap_or_else(|| {
                "This routine was made outside the app, and that change can't be added to it \
                 here. Nothing was changed."
                    .to_owned()
            })
        },
    )
}

/// Merges an edited [`RoutineSpec`] into the live `FlowSpec` it came from.
///
/// The rule is **only replace what the person actually changed**. `base_spec` is what
/// [`routine_spec_from_raw`] derived from `base` when the editor opened, so any clause whose
/// derived form still equals the base is re-emitted byte-for-byte from `base` rather than
/// regenerated. That is what keeps a no-op edit a no-op: script and hold transforms, unknown
/// predicate operators, per-action deadlines and idempotency templates, `emit_fact` actions,
/// delivery, execution mode, `enabled` and any unknown top-level field all survive.
///
/// Returns `None` when an edited clause cannot be resolved to a live Thing, so the caller can
/// refuse the save instead of inventing a path.
fn synthesise_flow_spec(
    state: &State,
    spec: &RoutineSpec,
    id: &str,
    base: Option<&Value>,
    base_spec: Option<&RoutineSpec>,
) -> Option<Value> {
    let base_predicates = array_field(base.unwrap_or(&Value::Null), "filter_predicates");
    let base_actions = array_field(base.unwrap_or(&Value::Null), "emit_actions");

    // ---- WHEN -------------------------------------------------------------------------
    // A trigger the editor could not read (`base_spec` is None for an unknown schema) is left
    // exactly as the hub has it; the same holds for a trigger the person did not touch.
    let trigger_unchanged = base_spec.is_some_and(|original| {
        original.trigger_kind == spec.trigger_kind
            && original.sunset_offset_min == spec.sunset_offset_min
            && original.time_hour == spec.time_hour
            && original.time_minute == spec.time_minute
            && original.room == spec.room
            && original.vacant_minutes == spec.vacant_minutes
            && original.device_hold_minutes() == spec.device_hold_minutes()
            && original.subject == spec.subject
    });
    let keep_base_trigger = base.is_some() && (base_spec.is_none() || trigger_unchanged);
    // Triggers and waits added after this merge was written are only ever compiled whole by
    // `routine_wire::compile`; merging them into a routine it can't read would guess.
    let new_trigger = matches!(
        spec.trigger_kind,
        TriggerKind::Sunrise | TriggerKind::Device | TriggerKind::Presence
    );
    if (new_trigger && !keep_base_trigger)
        || spec.actions().iter().any(|action| action.kind == ActionKind::Wait)
    {
        return None;
    }

    let trigger = resolve_trigger(state, spec);
    if !keep_base_trigger && spec.trigger_kind == TriggerKind::Sunset && spec.sunset_offset_min != 0 {
        // The engine's sun trigger is a level test on `above_horizon`; it cannot express an
        // offset, so refusing beats silently saving "at sunset".
        return None;
    }

    // ---- ONLY IF ----------------------------------------------------------------------
    // This fallback merges legacy trigger predicates, which are always conjunctive.
    if spec.condition_mode == ConditionMode::Any {
        return None;
    }
    // Conditions the person added become predicates; conditions that came from the hub are
    // already in `base_predicates` and are preserved verbatim.
    let mut predicates: Vec<Value> = Vec::new();
    for condition in &spec.conditions {
        // A condition that came from the hub is already in `base_predicates` and is preserved
        // verbatim, so it is never re-checked against what the editor can express.
        let from_base = base_spec
            .is_some_and(|original| original.conditions.iter().any(|c| c.key() == condition.key()));
        if from_base {
            continue;
        }
        if !condition.is_supported_for(spec.trigger_kind) {
            return None;
        }
        predicates.push(condition_predicate(state, condition)?);
    }

    // ---- THEN -------------------------------------------------------------------------
    // Draft rows map onto the *editable* subset of the hub's actions, in order. Indexing the
    // raw `emit_actions` array instead would misalign every row after an unexpressible action
    // and could silently drop one.
    let editable_base: Vec<&Value> = base_actions
        .iter()
        .filter(|original| routine_action_from_emit(original).is_some())
        .collect();
    let draft_actions = spec.actions();
    let mut actions: Vec<Value> = Vec::with_capacity(base_actions.len().max(draft_actions.len()));
    let mut base_cursor = 0usize;
    for action in &draft_actions {
        // Skip any unexpressible hub action that sat before this row, keeping it in place.
        while base_cursor < base_actions.len()
            && routine_action_from_emit(&base_actions[base_cursor]).is_none()
        {
            actions.push(base_actions[base_cursor].clone());
            base_cursor += 1;
        }
        let untouched = editable_base
            .iter()
            .find(|original| routine_action_from_emit(original).as_ref() == Some(action));
        match untouched {
            // Re-emit the hub's own action so deadline, idempotency template and any extra
            // payload fields survive untouched.
            Some(original) => actions.push((*original).clone()),
            None => actions.push(resolve_action(state, action)?),
        }
        if base_cursor < base_actions.len()
            && routine_action_from_emit(&base_actions[base_cursor]).is_some()
        {
            base_cursor += 1;
        }
    }
    // Anything the editor dropped or could not express stays, in its original position.
    while base_cursor < base_actions.len() {
        let original = &base_actions[base_cursor];
        if routine_action_from_emit(original).is_none()
            || !actions.iter().any(|action| action == original)
        {
            actions.push(original.clone());
        }
        base_cursor += 1;
    }
    if actions.len() > MAX_ROUTINE_ACTIONS {
        return None;
    }

    // ---- Assemble ---------------------------------------------------------------------
    let mut merged = base.cloned().unwrap_or_else(|| json!({}));
    if !merged.is_object() {
        merged = json!({});
    }
    let obj = merged.as_object_mut()?;

    obj.insert("id".to_owned(), json!(id));
    // `enabled` follows the switch the person can see, never a stale base value.
    obj.insert(
        "enabled".to_owned(),
        json!(state.flows.iter().any(|f| f.id == id && f.active) || !base.is_some()),
    );

    if !keep_base_trigger {
        let mut route = obj
            .get("trigger_route")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !route.is_object() {
            route = json!({});
        }
        if let Some(route_obj) = route.as_object_mut() {
            route_obj.insert(
                "filter".to_owned(),
                json!({
                    "target": {
                        "kind": trigger.target_kind,
                        "value": trigger.target_value
                    },
                    "schema": { "kind": "exact", "value": trigger.schema },
                    "include_retained": true
                }),
            );
            route_obj
                .entry("delivery".to_owned())
                .or_insert_with(|| json!({ "class": "latest", "capacity": 64 }));
            route_obj
                .entry("execution_mode".to_owned())
                .or_insert_with(|| json!({ "mode": "single" }));
        }
        obj.insert("trigger_route".to_owned(), route);

        // A regenerated trigger needs its own predicate; the old one no longer applies.
        predicates.splice(0..0, trigger_predicates(spec));
        // The old trigger's own predicate no longer applies to the new trigger schema.
        let old_schema = base
            .and_then(|b| b.get("trigger_route"))
            .and_then(|route| route.get("filter"))
            .and_then(|filter| filter.get("schema"))
            .and_then(|schema| schema.get("value"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut trigger_predicate_seen = false;
        let mut kept: Vec<Value> = Vec::new();
        for predicate in base_predicates {
            if is_editor_owned_predicate(predicate, old_schema) && !trigger_predicate_seen {
                trigger_predicate_seen = true;
                continue;
            }
            kept.push(predicate.clone());
        }
        kept.extend(predicates);
        obj.insert("filter_predicates".to_owned(), Value::Array(kept));
        obj.insert("transform".to_owned(), trigger.transform.clone());
    } else {
        let mut kept: Vec<Value> = base_predicates.to_vec();
        kept.extend(predicates);
        obj.insert("filter_predicates".to_owned(), Value::Array(kept));
    }

    obj.insert("emit_actions".to_owned(), Value::Array(actions));

    Some(merged)
}

fn request_schema(state: &State, path: &str, families: &[&str], fallback: &str) -> String {
    state.things.iter().find(|t| t.primary_path == path).and_then(|thing| {
        let target = crate::devices::target_for(state, thing);
        families.iter().find_map(|family| target.pick(family))
    }).unwrap_or_else(|| fallback.to_owned())
}

fn fact_schema(request: &str) -> String {
    request.replace(".request@1", "@1")
}

/// Resolves the request schema and payload for one cover or blind position.
fn cover_request_payload(state: &State, path: &str, clamped: f64) -> (String, Value) {
    let schema = request_schema(state, path, &["blind", "cover", "garage_door"], "cover@1");
    let payload = if fact_schema(&schema) == "blind@1" {
        json!({ "target_position": clamped })
    } else if clamped <= 0.01 {
        json!({ "action": "close" })
    } else if clamped >= 0.99 {
        json!({ "action": "open" })
    } else {
        json!({ "position": clamped })
    };
    (schema, payload)
}

/// Sends one cover or blind position request.
fn send_cover_request(state: &mut State, path: String, position: f32) -> Vec<Effect> {
    if state.showing_stale_state() {
        row_offline(state, &path);
        return Vec::new();
    }
    let clamped = (f64::from(position.clamp(0.0, 1.0)) * 100.0).round() / 100.0;
    let (target_schema, req_payload) = cover_request_payload(state, &path, clamped);
    if !state.connection.is_connected() {
        let label = if clamped <= 0.01 { "closed" } else { "open" };
        state.values.insert(
            (path.clone(), fact_schema(&target_schema)),
            json!({ "position": clamped, "state": label }),
        );
        push_local_preview_event(state, &path, &target_schema, req_payload);
        return Vec::new();
    }
    let set_key = (path.clone(), fact_schema(&target_schema));
    state.pending_sets.insert(
        set_key,
        PendingSet {
            target: clamped as f32,
            dragging: false,
            settle_ticks: CAS_SETTLE_TICKS,
            last_suppressed: None,
            optimistic: None,
        },
    );
    let rollback = row_rollback(state, &path, &fact_schema(&target_schema));
    let pct = (clamped * 100.0).round() as u32;
    state
        .devices
        .mark_pending(&path, crate::devices::command::DeviceAction::MoveCover(pct));
    vec![Effect::SendRequest {
        body: SubmitRequestBody {
            path,
            schema: target_schema.to_owned(),
            payload: req_payload,
            deadline_ms: state.request_deadline(true, COVER_REQUEST_DEADLINE_MS),
            caused_by: None,
        },
        rollback: Some(rollback),
    }]
}

pub(crate) fn push_local_preview_event(state: &mut State, path: &str, schema: &str, payload: Value) {
    if !state.connection.is_demo() {
        return;
    }
    let idx = state.events.len() + 1;
    let thing_id = state
        .things
        .iter()
        .find(|t| t.primary_path == path)
        .map(|t| t.thing_id.clone())
        .unwrap_or(ThingId {
            id: format!("0196a100-0000-7000-8000-{idx:012x}"),
            generation: 1,
        });
    if state.events.len() >= MAX_EVENTS {
        state.events.pop_front();
    }
    state.events.push_back(Event {
        id: format!("0196a1ff-0000-7000-8000-{idx:012x}"),
        thing_id,
        path: path.to_owned(),
        schema: schema.to_owned(),
        timestamp: "2026-12-01T18:45:02Z".to_owned(),
        payload,
        kind: EventKind::Request {
            correlation_id: format!("0196a1ee-0000-7000-8000-{idx:012x}"),
            deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
        },
        causality: Causality {
            trace_id: format!("0196a1dd-0000-7000-8000-{idx:012x}"),
            caused_by: None,
            hop_count: 16,
            visited_buses: vec!["wrath-local".to_owned()],
        },
        provenance: Provenance {
            origin: Origin::Human,
            tainted_by_external: false,
            llm_derived: false,
        },
        emitter: "/principals/root".to_owned(),
        idempotency_key: None,
    });
}

fn derive_adapters_from_snapshot(things: &[ThingRecord], grants: &[Grant]) -> Vec<AdapterSummary> {
    let mut owners: BTreeMap<String, usize> = BTreeMap::new();
    for t in things {
        if let Some(owner) = &t.owner {
            *owners.entry(owner.clone()).or_insert(0) += 1;
        }
    }
    let mut grant_counts: BTreeMap<String, usize> = BTreeMap::new();
    for g in grants {
        *grant_counts.entry(g.principal.clone()).or_insert(0) += 1;
    }
    let mut all_principals: BTreeSet<String> = owners.keys().cloned().collect();
    for p in grant_counts.keys() {
        if p.starts_with("/adapters/") {
            all_principals.insert(p.clone());
        }
    }
    all_principals
        .into_iter()
        .map(|principal| {
            let name = principal
                .rsplit('/')
                .next()
                .unwrap_or(&principal)
                .to_owned();
            AdapterSummary {
                name,
                mounted_paths: owners.get(&principal).copied().unwrap_or(0),
                sandbox: "Not reported".to_owned(),
                grants: grant_counts.get(&principal).copied().unwrap_or(0),
                principal,
                health: AdapterHealthKind::Running,
            }
        })
        .collect()
}

/// A name as search compares it: lowercase in any script, accents dropped from Latin letters
/// (whether a letter was typed with its accent or followed by one), and every apostrophe the
/// same, so "ete", "ÉTÉ" and "jo's" find "Café d’Été" and "Jo’s lamp".
pub fn search_key(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in wrath_routines::same_name::loose_key(text).chars() {
        match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => out.push('a'),
            'æ' => out.push_str("ae"),
            'ç' | 'ć' | 'č' | 'ĉ' | 'ċ' => out.push('c'),
            'ď' | 'đ' => out.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => out.push('e'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => out.push('i'),
            'ł' | 'ľ' | 'ĺ' | 'ļ' => out.push('l'),
            'ñ' | 'ń' | 'ň' | 'ņ' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' => out.push('o'),
            'œ' => out.push_str("oe"),
            'ŕ' | 'ř' => out.push('r'),
            'ś' | 'š' | 'ş' | 'ș' => out.push('s'),
            'ß' => out.push_str("ss"),
            'ť' | 'ţ' | 'ț' => out.push('t'),
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ů' | 'ű' | 'ų' => out.push('u'),
            'ý' | 'ÿ' => out.push('y'),
            'ź' | 'ż' | 'ž' => out.push('z'),
            'ё' => out.push('е'),
            '’' | '‘' | 'ʼ' | '`' | '´' => out.push('\''),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod search_key_tests {
    use super::search_key;

    #[test]
    fn a_name_typed_in_either_unicode_form_is_found_the_same_way() {
        let composed = search_key("Caf\u{e9} d\u{2019}\u{c9}t\u{e9}");
        let decomposed = search_key("Cafe\u{301} d'E\u{301}te\u{301}");
        assert_eq!(composed, decomposed);
        assert!(decomposed.contains(&search_key("ete")));
        assert!(decomposed.contains(&search_key("caf\u{e9}")));
        assert_eq!(search_key("Stra\u{df}e"), "strasse");
    }
}

/// Human actor name for a principal or emitter path.
pub fn human_actor_name(principal: &str) -> String {
    match principal {
        "/principals/root" => "You".to_owned(),
        "/principals/home-agent" => "Assistant".to_owned(),
        "/adapters/flow-engine" => "Routine".to_owned(),
        // The hub's routines and scenes: the hub's list names which one.
        "/adapters/flow" => "A routine".to_owned(),
        "/adapters/http-webhook" => "Outside message".to_owned(),
        "/adapters/homekit-controller" => "HomeKit".to_owned(),
        "/adapters/presence" => "Presence sensor".to_owned(),
        "/system/bus" => "Wrath".to_owned(),
        other => human_thing_name(other),
    }
}

/// Plain-English headline for a pending approval request.
pub fn describe_approval_headline(
    principal: &str,
    path: &str,
    schema: &str,
    payload: Option<&Value>,
) -> String {
    let actor = human_actor_name(principal);
    let target = human_thing_name(path);
    match (schema, payload) {
        ("lock@1", Some(p)) => match p.get("locked").and_then(Value::as_bool) {
            Some(false) => format!("{actor} wants to unlock {target}"),
            Some(true) => format!("{actor} wants to lock {target}"),
            None => format!("{actor} wants to change {target}"),
        },
        ("cover@1", Some(p)) => match p.get("position").and_then(Value::as_f64) {
            Some(pos) if pos >= 0.5 => format!("{actor} wants to open {target}"),
            Some(_) => format!("{actor} wants to close {target}"),
            None => format!("{actor} wants to move {target}"),
        },
        _ => format!("{actor} wants to update {target}"),
    }
}

/// Plain-English timeline headline for an Event (e.g. `"Assistant requested unlock"`).
pub fn human_event_headline(unit: TempUnit, ev: &Event) -> String {
    let actor = human_actor_name(&ev.emitter);
    match ev.schema.as_str() {
        // A routine that did not run as planned says what happened, in its own words.
        "routine.run@1" => ev
            .payload
            .get("summary")
            .and_then(Value::as_str)
            .map_or_else(|| "Routine".to_owned(), str::to_owned),
        // A scene a device refused part of: the hub's reasons (the timeline adds the names).
        SCENE_RUN_SCHEMA => {
            let reasons: Vec<&str> = array_field(&ev.payload, "refused")
                .iter()
                .filter_map(|refused| refused.get("reason").and_then(Value::as_str))
                .collect();
            if reasons.is_empty() {
                "Not every setting changed".to_owned()
            } else {
                format!("Not every setting changed: {}", reasons.join("; "))
            }
        }
        "grant.ask@1" => "Paused for your approval".to_owned(),
        "grant.approved@1" => "Allowed by you".to_owned(),
        "grant.denied@1" => "Denied by you".to_owned(),
        "webhook.inbound@1" => {
            if let Some(note) = ev.payload.get("note").and_then(Value::as_str) {
                format!("Delivery notice: \"{note}\"")
            } else {
                "External message received".to_owned()
            }
        }
        "lock@1" => {
            let unlocking = ev.payload.get("locked").and_then(Value::as_bool) == Some(false);
            match ev.kind {
                EventKind::Request { .. } => {
                    if unlocking {
                        format!("{actor} requested unlock")
                    } else {
                        format!("{actor} requested lock")
                    }
                }
                _ => {
                    if unlocking {
                        "Unlocked".to_owned()
                    } else {
                        "Locked".to_owned()
                    }
                }
            }
        }
        "cover@1" | "blind@1" | "garage_door@1" | "cover.request@1" | "blind.request@1" | "garage_door.request@1" => {
            if matches!(ev.kind, EventKind::Request { .. }) {
                let movement = CoverMove::parse(&ev.payload).map_or_else(|| "move".to_owned(), |m| m.words("").to_lowercase());
                format!("{actor} requested {movement}")
            } else {
                match ev.payload.get("state").and_then(Value::as_str) {
                    Some("open") => "Opened".into(),
                    Some("closed") => "Closed".into(),
                    Some("opening") => "Opening".into(),
                    Some("closing") => "Closing".into(),
                    Some("stopped") => "Stopped".into(),
                    _ => match CoverMove::parse(&ev.payload) {
                        Some(CoverMove::Open) => "Opened".into(),
                        Some(CoverMove::Close) => "Closed".into(),
                        Some(CoverMove::Position(pct)) => format!("At {pct}%"),
                        _ => "Stopped".into(),
                    },
                }
            }
        }
        "brightness@1" => {
            if let Some(level) = ev.payload.get("level").and_then(Value::as_f64) {
                let pct = (normalize_brightness_unit(level) * 100.0).round() as u32;
                format!("Dimmed to {pct}%")
            } else if ev.payload.get("confirmed").and_then(Value::as_bool) == Some(true) {
                "Confirmed".to_owned()
            } else {
                "Brightness updated".to_owned()
            }
        }
        "switch@1" => {
            if let Some(on) = ev.payload.get("on").and_then(Value::as_bool) {
                match ev.kind {
                    EventKind::Request { .. } => {
                        if on {
                            format!("{actor} requested on")
                        } else {
                            format!("{actor} requested off")
                        }
                    }
                    _ => {
                        if on {
                            "Turned on".to_owned()
                        } else {
                            "Turned off".to_owned()
                        }
                    }
                }
            } else if ev.payload.get("confirmed").and_then(Value::as_bool) == Some(true) {
                "Confirmed".to_owned()
            } else {
                "Updated".to_owned()
            }
        }
        "state@1" => {
            if ev.payload.get("confirmed").and_then(Value::as_bool) == Some(true) {
                return "Confirmed".to_owned();
            }
            let raw_state = ev
                .payload
                .get("state")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            if let Some(bright) = ev
                .payload
                .get("attributes")
                .and_then(|a| a.get("brightness"))
                .and_then(Value::as_f64)
                && raw_state.as_deref() == Some("on")
            {
                let pct = ((bright / 255.0).clamp(0.0, 1.0) * 100.0).round() as u32;
                return format!("Dimmed to {pct}%");
            }
            match raw_state.as_deref() {
                Some("on") => "Turned on".to_owned(),
                Some("off") => "Turned off".to_owned(),
                Some("open" | "opening") => "Opened".to_owned(),
                Some("closed" | "closing") => "Closed".to_owned(),
                Some("locked") => "Locked".to_owned(),
                Some("unlocked") => "Unlocked".to_owned(),
                _ => {
                    let fallback = crate::protocol::human_fallback_value(&ev.payload, unit);
                    if fallback == crate::protocol::NO_DATA {
                        "Updated".to_owned()
                    } else {
                        fallback
                    }
                }
            }
        }
        "thermostat@1" => {
            let target = ev
                .payload
                .get("target_celsius")
                .and_then(Value::as_f64)
                .map(|t| format::temp(t, unit))
                .unwrap_or_else(|| "an unknown temperature".to_owned());
            let verb = match ev.payload.get("mode").and_then(Value::as_str) {
                Some("cool") => "Cooling to",
                Some("heat") => "Heating to",
                _ => "Target set to",
            };
            format!("{verb} {target}")
        }
        "temperature@1" => {
            let c = ev
                .payload
                .get("celsius")
                .and_then(Value::as_f64)
                .map(|t| format::temp(t, unit))
                .unwrap_or_else(|| "with no reading".to_owned());
            format!("Temperature {c}")
        }
        "motion@1" => {
            if ev.payload.get("detected").and_then(Value::as_bool) == Some(true) {
                "Motion detected".to_owned()
            } else {
                "Motion cleared".to_owned()
            }
        }
        "occupancy@1" => {
            if ev.payload.get("occupied").and_then(Value::as_bool) == Some(true) {
                "Arrival detected".to_owned()
            } else {
                "Area vacant".to_owned()
            }
        }
        "button@1" => crate::devices::model::button_press_words(&ev.payload),
        "button.press@1" => match ev.kind {
            EventKind::Request { .. } => format!("{actor} requested press"),
            _ => "Pressed".to_owned(),
        },
        "valve@1" | "valve.request@1" => {
            let opening = ev
                .payload
                .get("in_use")
                .or_else(|| ev.payload.get("active"))
                .or_else(|| ev.payload.get("on"))
                .and_then(Value::as_bool)
                .or_else(|| {
                    ev.payload
                        .get("action")
                        .or_else(|| ev.payload.get("state"))
                        .and_then(Value::as_str)
                        .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                            "open" | "opening" => Some(true),
                            "close" | "closed" | "closing" | "stop" => Some(false),
                            _ => None,
                        })
                })
                .or_else(|| ev.payload.get("position").and_then(Value::as_f64).map(|p| p > 0.0));
            match (ev.kind.clone(), opening) {
                (EventKind::Request { .. }, Some(true)) => format!("{actor} requested open"),
                (EventKind::Request { .. }, Some(false)) => format!("{actor} requested close"),
                (EventKind::Request { .. }, None) => format!("{actor} requested update"),
                (_, Some(true)) => "Opened".to_owned(),
                (_, Some(false)) => "Closed".to_owned(),
                (_, None) => "Updated".to_owned(),
            }
        }
        "number@1" | "number.request@1" | "mqtt.number@1" if matches!(ev.kind, EventKind::Request { .. }) => {
            match ev.payload.get("value").and_then(Value::as_f64) {
                Some(v) => {
                    let unit = ev.payload.get("unit").and_then(Value::as_str);
                    let text = crate::devices::model::helper_number_text(v, unit);
                    format!("{actor} requested {text}")
                }
                None => format!("{actor} requested update"),
            }
        }
        "select@1" | "select.request@1" | "mqtt.select@1" if matches!(ev.kind, EventKind::Request { .. }) => {
            match ev.payload.get("option").and_then(Value::as_str) {
                Some(opt) if !opt.trim().is_empty() && !opt.trim().starts_with('{') => {
                    format!("{actor} requested {}", crate::devices::model::humanize_word(opt))
                }
                _ => format!("{actor} requested update"),
            }
        }
        schema if matches!(ev.kind, EventKind::Fact)
            && crate::devices::model::helper_fact_words(schema, &ev.payload).is_some() =>
        {
            crate::devices::model::helper_fact_words(schema, &ev.payload).unwrap_or_default()
        }
        _ => {
            if ev.payload.get("confirmed").and_then(Value::as_bool) == Some(true) {
                return "Confirmed".to_owned();
            }
            let summary = crate::protocol::summarize_payload(&ev.schema, &ev.payload, unit);
            if summary == crate::protocol::NO_DATA || summary.starts_with('{') || summary.starts_with('[') {
                match ev.kind {
                    EventKind::Request { .. } => format!("{actor} requested update"),
                    EventKind::Response { .. } => "Confirmed".to_owned(),
                    _ => "Updated".to_owned(),
                }
            } else {
                summary
            }
        }
    }
}

/// Plain-English context line under a Timeline item.
pub fn human_event_context(s: &State, ev: &Event) -> String {
    let room = s.room_id_of(&ev.path).map(|id| s.room_name(&id));
    if ev.provenance.is_tainted_llm() {
        match room {
            Some(room) => format!("In {room}, started by an outside message"),
            None => "Started by an outside message".to_owned(),
        }
    } else if ev.provenance.tainted_by_external {
        "From an outside message the hub doesn't trust".to_owned()
    } else {
        let actor = human_actor_name(&ev.emitter);
        match room {
            Some(room) => format!("In {room}, by {actor}"),
            None => format!("By {actor}"),
        }
    }
}

/// Returns `true` when `path` sits under an adapter, system or utility namespace.
///
/// Used to keep adapter namespaces (`Energy`, `Weather`, `Simulated`, …) out of routine rooms
/// and targets. Matching is on whole path segments, never on substrings.
pub fn is_namespace_noise(path: &str) -> bool {
    const NOISE: &[&str] = &[
        "adapters",
        "adapter",
        "system",
        "clock",
        "principals",
        "net",
        "vault",
        "recorder",
        "flow",
        "flows",
        "internal",
        "diagnostics",
        "astronomy",
        "energy",
        "weather",
        "simulated",
        "unassigned",
        "hassio",
        "backup",
        "update",
        "updates",
        "tts",
        "automation",
        "automations",
    ];
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .take(2)
        .any(|segment| NOISE.contains(&segment.to_ascii_lowercase().as_str()))
}

/// Returns `true` when a human room label is an adapter namespace rather than a real room.
pub fn is_namespace_noise_label(label: &str) -> bool {
    const NOISE_LABELS: &[&str] = &[
        "adapters",
        "adapter",
        "system",
        "clock",
        "principals",
        "external",
        "vault",
        "recorder",
        "flow",
        "flows",
        "internal",
        "diagnostics",
        "astronomy",
        "energy",
        "weather",
        "simulated",
        "unassigned",
        "hassio",
        "backup",
        "update",
        "updates",
        "tts",
        "automation",
        "automations",
    ];
    NOISE_LABELS.contains(&label.trim().to_ascii_lowercase().as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{GrantsResponse, HealthResponse, PathsResponse, SchemasResponse};

    #[test]
    fn switching_to_demo_or_signing_out_rejects_late_session_replies() {
        let mut state = connected_state();
        assert!(update(&mut state, Msg::SubmitConnect).is_empty());
        update(&mut state, Msg::TransportOffline(HubError::Unreachable));
        let generation = state.session_generation;
        assert!(state.connection.problem().is_some());
        for action in [Msg::ExploreDemo, Msg::SignOut] {
            update(&mut state, action);
            let before = state.connection.clone();
            assert!(state.connection.problem().is_none());
            assert!(update(&mut state, Msg::ReconnectDue(generation)).is_empty());
            assert!(update(&mut state, Msg::SnapshotLoaded(Box::new(crate::empty_snapshot()))).is_empty());
            update(&mut state, Msg::LocalHubProblem("Late reply".into()));
            let config = ConnectionConfig { base_url: DEFAULT_HUB_URL.into(), token: Some("test".into()) };
            assert!(update(&mut state, Msg::LocalHubSignIn(config)).is_empty());
            assert_eq!(state.connection, before);
        }
    }

    #[test]
    fn qr_scan_and_open_url_connect_only_when_appropriate() {
        let mut s = State::new(None, None);
        let fx = update(&mut s, Msg::StartQrScan);
        assert!(s.connect.scanning);
        assert!(fx.iter().any(|e| matches!(e, Effect::ScanQr)));
        // Second press while scanning is ignored.
        assert!(update(&mut s, Msg::StartQrScan).is_empty());
        // Cancel clears scanning without changing notice.
        assert!(update(&mut s, Msg::QrScanned(Ok(None))).is_empty());
        assert!(!s.connect.scanning);
        // Invalid QR shows a helpful notice.
        update(&mut s, Msg::QrScanned(Ok(Some("not-a-wrath-qr".into()))));
        assert!(s.connection.notice().unwrap().contains("Wrath sign-in link"));
        // Camera denied surfaces the error message.
        update(&mut s, Msg::QrScanned(Err("Camera access is turned off.".into())));
        assert_eq!(s.connection.notice(), Some("Camera access is turned off."));
        // External OpenUrl while signed out prefills the form without auto-connecting.
        let fx = update(&mut s, Msg::OpenUrl("wrath://connect#url=http%3A%2F%2F192.0.2.20%3A8787&token=prefill".into()));
        assert!(fx.is_empty());
        assert_eq!(s.connect.address.text, "http://192.0.2.20:8787");
        assert_eq!(s.connect.token.text, "prefill");
        assert!(s.connection.notice().unwrap().contains("192.0.2.20:8787"));
        // Valid scanned link starts connecting with that hub and token.
        let fx = update(&mut s, Msg::QrScanned(Ok(Some("http://192.0.2.10:8787/#token=secret123".into()))));
        assert!(fx.iter().any(|e| matches!(e, Effect::Bootstrap)));
        assert_eq!(s.config.base_url, "http://192.0.2.10:8787");
        assert_eq!(s.config.token.as_deref(), Some("secret123"));
        // An external OpenUrl cannot replace a live non-demo connection.
        update(&mut s, Msg::SnapshotLoaded(Box::new(crate::empty_snapshot())));
        let fx = update(&mut s, Msg::OpenUrl("wrath://connect#url=http%3A%2F%2F192.0.2.99%3A8787&token=evil".into()));
        assert!(fx.is_empty());
        assert_eq!(s.config.base_url, "http://192.0.2.10:8787");
        // TogglePairQr reveals only while connected and clears on sign-out.
        assert!(!s.pair_qr_open);
        update(&mut s, Msg::TogglePairQr);
        assert!(s.pair_qr_open);
        update(&mut s, Msg::SignOut);
        assert!(!s.pair_qr_open);
    }

    #[test]
    fn scene_confirmations_only_apply_to_the_open_saved_scene() {
        let mut state = State::default();
        state.scenes.push(scene_summary_from_value(&json!({"id":"example"})).unwrap());
        let id = state.scenes[0].id.clone();
        update(&mut state, Msg::InspectScene(id));
        update(&mut state, Msg::ArmSceneDelete);
        assert!(state.scene_inspector.delete_armed());
        update(&mut state, Msg::Routine(crate::routine_edit::RoutineMsg::ArmRecapture));
        update(&mut state, Msg::ArmSceneDelete);
        assert!(state.scene_inspector.recapturing());
        assert!(!state.scene_inspector.delete_armed());
        update(&mut state, Msg::CloseSceneInspector);
        update(&mut state, Msg::ArmSceneDelete);
        assert_eq!(state.scene_inspector, SceneInspector::Closed);
        update(&mut state, Msg::PickSceneSettings);
        update(&mut state, Msg::ArmSceneDelete);
        assert!(state.scene_inspector.creating());
        assert!(!state.scene_inspector.delete_armed());
    }

    #[test]
    fn starting_and_clearing_a_dry_run_discard_old_results() {
        let mut state = connected_state();
        update(&mut state, Msg::EventReceived(Box::new(management_event(
            "list-for-replay", FLOW_LIST_RESPONSE_SCHEMA, json!({
                "ok": true, "flows": [sample_flow_spec("first", true)]
            }),
        ))));
        update(&mut state, Msg::EditRoutine("first".into()));
        state.dry_run = DryRunState::Done(DryRunReport::default());
        update(&mut state, Msg::RunDryRun);
        assert_eq!(state.dry_run, DryRunState::Running);
        update(&mut state, Msg::ClearDryRun);
        assert_eq!(state.dry_run, DryRunState::Idle);
        state.dry_run = DryRunState::Failed("Old error".into());
        update(&mut state, Msg::ClearDryRun);
        assert_eq!(state.dry_run, DryRunState::Idle);
    }

    fn connected_state() -> State {
        State {
            connection: SessionState::Connected {
                hub_info: None,
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            ..State::default()
        }
    }

    fn management_event(id: &str, schema: &str, payload: Value) -> Event {
        Event {
            id: id.to_owned(),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-0000000000f1".to_owned(),
                generation: 1,
            },
            path: FLOW_MANAGEMENT_PATH.to_owned(),
            schema: schema.to_owned(),
            timestamp: "2026-12-01T19:00:00Z".to_owned(),
            payload,
            kind: EventKind::Response {
                correlation_id: "0196a1ee-0000-7000-8000-0000000000f1".to_owned(),
            },
            causality: Causality {
                trace_id: "0196a1dd-0000-7000-8000-0000000000f1".to_owned(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["wrath-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/flow".to_owned(),
            idempotency_key: None,
        }
    }

    fn sample_flow_spec(id: &str, enabled: bool) -> Value {
        json!({
            "id": id,
            "enabled": enabled,
            "trigger_route": {
                "filter": {
                    "target": { "kind": "exact_path", "value": "/home/garage/motion" },
                    "schema": { "kind": "exact", "value": "motion@1" },
                    "include_retained": true
                },
                "delivery": { "class": "latest", "capacity": 64 },
                "execution_mode": { "mode": "single" }
            },
            "filter_predicates": [
                { "op": "field_equals", "pointer": "detected", "value": true }
            ],
            "transform": { "kind": "identity" },
            "emit_actions": [
                {
                    "kind": "emit_request",
                    "target_path": "/home/garage/lamp",
                    "schema": "switch@1",
                    "deadline_ms": 5000,
                    "payload_override": { "on": true }
                }
            ]
        })
    }

    fn install_live_flow(s: &mut State, event_id: &str, spec: Value) {
        let _ = update(
            s,
            Msg::EventReceived(Box::new(management_event(
                event_id,
                FLOW_LIST_RESPONSE_SCHEMA,
                json!({ "ok": true, "flows": [spec] }),
            ))),
        );
    }

    #[test]
    fn dimmer_updates_both_brightness_and_switch_state() {
        let mut s = State::default();
        let _ = update(
            &mut s,
            Msg::SetDimmer {
                path: "/home/living/ceiling".to_owned(),
                level: 0.0,
                commit: true,
            },
        );
        assert_eq!(
            s.latest_value("/home/living/ceiling", "switch@1"),
            Some(&json!({ "on": false }))
        );
        // Brightness is preserved for the next switch-on instead of clobbered to 0.
        assert_eq!(
            s.latest_value("/home/living/ceiling", "brightness@1"),
            Some(&json!({ "level": 0.72 }))
        );
    }

    #[test]
    fn toggle_switch_emits_request_and_rolls_back_on_failure() {
        let mut s = State {
            connection: SessionState::Connected {
                hub_info: None,
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            ..State::default()
        };
        let effects = update(
            &mut s,
            Msg::ToggleSwitch {
                path: "/home/kitchen/counter".to_owned(),
                on: true,
            },
        );
        assert_eq!(
            s.latest_value("/home/kitchen/counter", "switch@1"),
            Some(&json!({ "on": true }))
        );
        assert_eq!(effects.len(), 1);
        let rollback = match &effects[0] {
            Effect::SendRequest { body, rollback } => {
                assert_eq!(body.path, "/home/kitchen/counter");
                rollback.clone()
            }
            other => panic!("expected SendRequest, got {other:?}"),
        };
        let _ = update(
            &mut s,
            Msg::RequestFailed {
                message: "denied".to_owned(),
                rollback,
                approval_id: None,
            },
        );
        assert_eq!(
            s.latest_value("/home/kitchen/counter", "switch@1"),
            Some(&json!({ "on": false }))
        );
    }

    fn cover_thing(path: &str) -> ThingRecord {
        ThingRecord {
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-0000000000c1".to_owned(),
                generation: 1,
            },
            primary_path: path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["cover@1".to_owned()],
            schemas_accepted: vec!["cover@1".to_owned()],
            owner: Some("/adapters/aladdin".to_owned()),
            created_at: String::new(),
            mount_timestamps: BTreeMap::new(),
        }
    }

    fn connected_with_cover(path: &str) -> State {
        let mut s = State {
            connection: SessionState::Connected {
                hub_info: None,
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            ..State::default()
        };
        s.things.push(cover_thing(path));
        s.refresh_room_index();
        s
    }

    fn adapter_error_event(id: &str, path: &str, code: &str, message: &str) -> Event {
        Event {
            id: id.to_owned(),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-0000000000c1".to_owned(),
                generation: 1,
            },
            path: path.to_owned(),
            schema: "adapter.error@1".to_owned(),
            timestamp: "2026-12-01T19:00:00Z".to_owned(),
            payload: json!({ "ok": false, "code": code, "message": message }),
            kind: EventKind::Response {
                correlation_id: "0196a1ee-0000-7000-8000-0000000000c2".to_owned(),
            },
            causality: Causality {
                trace_id: "0196a1dd-0000-7000-8000-0000000000c2".to_owned(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["wrath-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: true,
                llm_derived: false,
            },
            emitter: "/adapters/aladdin".to_owned(),
            idempotency_key: None,
        }
    }

    /// The app has no dependency on `wrath-protocol`; `wrath-protocol`'s own test reads this
    /// file to keep the two numbers equal.
    #[test]
    fn a_cover_move_gets_the_hubs_whole_safety_budget() {
        assert_eq!(SAFETY_CONFIRM_BUDGET_MS, 90_000);
        assert_eq!(COVER_REQUEST_DEADLINE_MS, SAFETY_CONFIRM_BUDGET_MS);
        // A token that must wait for approval still leaves the door its budget.
        const { assert!(APPROVAL_WAIT_MS >= SAFETY_CONFIRM_BUDGET_MS) };
    }

    fn answered(event: Event) -> Msg {
        Msg::RequestAnswered {
            correlation_id: event.kind.correlation_id().unwrap().to_owned(),
            outcome: Box::new(event),
        }
    }

    /// Sends a close to the door and answers it with `answer`; returns the row's sentence.
    fn door_row_after(path: &str, answer: Event) -> Option<String> {
        let mut s = connected_with_cover(path);
        s.values.insert((path.to_owned(), "cover@1".to_owned()), json!({ "position": 1.0, "state": "open" }));
        let _ = update(&mut s, Msg::ArmCoverConfirm { path: path.to_owned(), position: 0.0 });
        let _ = update(&mut s, Msg::ConfirmCover { path: path.to_owned(), position: 0.0 });
        let _ = update(&mut s, answered(answer));
        assert_eq!(s.last_error, None, "the row says it; the banner stays quiet");
        s.devices.failures.get(path).cloned()
    }

    #[test]
    fn a_door_that_was_sent_a_change_and_timed_out_may_still_be_moving() {
        let path = "/home/garage/main-door";
        for code in ["confirmation_timeout", "device_timeout", "timeout", "door_reversed"] {
            let row = door_row_after(path, adapter_error_event("ev-door", path, code, "x"));
            assert_eq!(
                row.as_deref(),
                Some("Main Door may still be moving. Check it before trying again."),
                "{code}"
            );
        }
        // The hub stopped waiting for the door: it may still be moving too.
        let mut late = adapter_error_event("ev-late", path, "x", "x");
        late.schema = "request.rejected@1".to_owned();
        late.kind = EventKind::Rejection {
            correlation_id: "0196a1ee-0000-7000-8000-0000000000c2".to_owned(),
            reason: json!({ "code": "timeout" }),
        };
        assert_eq!(
            door_row_after(path, late).as_deref(),
            Some("Main Door may still be moving. Check it before trying again.")
        );
    }

    /// The hub's own deadline for a door is 90 s, which can be far more than
    /// `PENDING_TICKS` state updates: the door stays in flight until the hub answers, and the
    /// answer, in the shape the hub really sends, never says it didn't change.
    #[test]
    fn a_door_the_hub_stopped_waiting_for_after_many_updates_may_still_be_moving() {
        let path = "/home/garage/main-door";
        let mut s = connected_with_cover(path);
        s.values.insert((path.to_owned(), "cover@1".to_owned()), json!({ "position": 1.0, "state": "open" }));
        let _ = update(&mut s, Msg::ArmCoverConfirm { path: path.to_owned(), position: 0.0 });
        let _ = update(&mut s, Msg::ConfirmCover { path: path.to_owned(), position: 0.0 });
        for _ in 0..(crate::devices::ui::PENDING_TICKS + 100) {
            crate::devices::ui::tick(&mut s);
        }
        assert!(s.devices.pending.contains_key(path), "the door is still waiting for the hub");
        let mut late = adapter_error_event("ev-late", path, "x", "x");
        late.schema = "request.rejected@1".to_owned();
        late.kind = EventKind::Rejection {
            correlation_id: "0196a1ee-0000-7000-8000-0000000000c3".to_owned(),
            reason: json!({ "code": "timeout" }),
        };
        let _ = update(&mut s, answered(late.clone()));
        assert_eq!(
            s.devices.failures.get(path).map(String::as_str),
            Some("Main Door may still be moving. Check it before trying again.")
        );
        assert_eq!(s.last_error, None, "the row says it; the banner stays quiet");

        // Had the marker gone anyway, the banner says the same, never "didn't change".
        let mut s = connected_with_cover(path);
        s.values.insert((path.to_owned(), "cover@1".to_owned()), json!({ "position": 1.0, "state": "open" }));
        let _ = update(&mut s, Msg::ArmCoverConfirm { path: path.to_owned(), position: 0.0 });
        let _ = update(&mut s, Msg::ConfirmCover { path: path.to_owned(), position: 0.0 });
        s.devices.pending.clear();
        assert!(asked_here(&s, path));
        let _ = update(&mut s, Msg::EventReceived(Box::new(late)));
        assert_eq!(
            s.last_error.as_deref(),
            Some("Main Door may still be moving. Check it before trying again.")
        );
    }

    #[test]
    fn s1_1_valve_alarm_blind_lock_and_door_never_say_nothing_changed() {
        let codes = [
            "not_confirmed",
            "device_timeout",
            "confirmation_timeout",
            "timeout",
            "door_reversed",
            "device_unreachable",
        ];
        // Garage door row path
        for code in codes {
            let row = door_row_after(
                "/home/garage/main-door",
                adapter_error_event("ev-s1", "/home/garage/main-door", code, "x"),
            );
            assert_eq!(
                row.as_deref(),
                Some("Main Door may still be moving. Check it before trying again."),
                "door {code}"
            );
        }

        // Banner fallback when pending was cleared for valve, alarm, lock, blind
        let device_cases: &[(&str, &str, &str)] = &[
            (
                "/home/garden/front-lawn",
                "valve@1",
                "Front Lawn may still be changing. Check it before trying again.",
            ),
            (
                "/home/hallway/alarm",
                "security_system@1",
                "Alarm may still be changing. Check it before trying again.",
            ),
            (
                "/home/entry/front-lock",
                "lock@1",
                "Front Lock may still be changing. Check it before trying again.",
            ),
            (
                "/home/living/blinds",
                "blind@1",
                "Blinds may still be moving. Check it before trying again.",
            ),
        ];
        for (path, schema, expected) in device_cases {
            for code in codes {
                let mut s = State {
                    connection: SessionState::Connected {
                        hub_info: None,
                        bus_id: "home".to_owned(),
                        principal: "/principals/owner".to_owned(),
                        grant_epoch: 1,
                    },
                    ..State::default()
                };
                s.inflight_rollbacks.insert(
                    (*path).to_owned(),
                    vec![OptimisticRollback {
                        path: (*path).to_owned(),
                        schema: (*schema).to_owned(),
                        previous: None,
                        optimistic: None,
                    }],
                );
                let _ = update(
                    &mut s,
                    Msg::EventReceived(Box::new(adapter_error_event("ev-s1", path, code, "x"))),
                );
                assert_eq!(
                    s.last_error.as_deref(),
                    Some(*expected),
                    "banner fallback {path} {code}"
                );
            }
        }
    }

    #[test]
    fn button_number_select_and_valve_events_have_clean_human_headlines() {
        let make = |schema: &str, kind: EventKind, payload: Value| Event {
            id: "ev-trait".to_owned(),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-00000000aaaa".to_owned(),
                generation: 1,
            },
            path: "/home/living/remote".to_owned(),
            schema: schema.to_owned(),
            timestamp: "2026-12-07T12:00:00Z".to_owned(),
            payload,
            kind,
            causality: Causality {
                trace_id: "t-1".to_owned(),
                caused_by: None,
                hop_count: 1,
                visited_buses: Vec::new(),
            },
            provenance: Provenance::default(),
            emitter: "/adapters/zigbee".to_owned(),
            idempotency_key: None,
        };

        // button@1 presses: never raw JSON, always clean everyday words
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("button@1", EventKind::Fact, json!({ "action": "press" }))),
            "Pressed"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("button@1", EventKind::Fact, json!({ "action": "double_press" }))),
            "Pressed twice"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("button@1", EventKind::Fact, json!({ "action": "triple_press" }))),
            "Pressed three times"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("button@1", EventKind::Fact, json!({ "action": "long_press" }))),
            "Long-pressed"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("button@1", EventKind::Fact, json!({ "action": "hold_press" }))),
            "Held"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("button@1", EventKind::Fact, json!({ "action": "hold_release" }))),
            "Released"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make(
                "button@1",
                EventKind::Fact,
                json!({ "action": "double_press", "button": 2 })
            )),
            "Button 2 pressed twice"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make(
                "button@1",
                EventKind::Fact,
                json!({ "action": "brightness_up", "button": 1 })
            )),
            "Button 1: brightness up"
        );
        let malformed = human_event_headline(TempUnit::default(), &make(
            "button@1",
            EventKind::Fact,
            json!({ "action": r#"{"raw":1}"# }),
        ));
        assert_eq!(malformed, "Pressed");
        assert!(!malformed.contains('{'));

        // button.press@1 (ESPHome)
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("button.press@1", EventKind::Fact, json!({ "pressed": true }))),
            "Pressed"
        );

        // number@1 and select@1 facts & requests
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("number@1", EventKind::Fact, json!({ "value": 42.0, "unit": "%" }))),
            "42%"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make(
                "select@1",
                EventKind::Fact,
                json!({ "option": "warm_white", "options": ["warm_white", "cool"] })
            )),
            "Warm white"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("valve@1", EventKind::Fact, json!({ "active": true }))),
            "Opened"
        );
        assert_eq!(
            human_event_headline(TempUnit::default(), &make("valve@1", EventKind::Fact, json!({ "active": false }))),
            "Closed"
        );
    }

    #[test]
    fn a_lamp_still_ages_out_of_flight_but_a_lock_does_not() {
        use crate::devices::command::DeviceAction;
        let mut s = State::default();
        s.devices.mark_pending("/home/lamp", DeviceAction::TurnOn);
        s.devices.mark_pending("/home/front-lock", DeviceAction::Lock);
        for _ in 0..crate::devices::ui::PENDING_TICKS {
            crate::devices::ui::tick(&mut s);
        }
        assert!(!s.devices.pending.contains_key("/home/lamp"));
        assert!(s.devices.pending.contains_key("/home/front-lock"));
    }

    #[test]
    fn a_doors_own_codes_are_said_plainly_on_its_row() {
        let path = "/home/garage/main-door";
        for (code, sentence) in [
            ("obstruction", "Main Door stopped because something is in the way. Check it before trying again."),
            ("device_fault", "Main Door reported a fault. Check it before trying again."),
            ("open_timeout", "Main Door didn't finish opening. Check it before trying again."),
            ("closed_timeout", "Main Door didn't finish closing. Check it before trying again."),
            (
                "device_not_configured",
                "Main Door isn't fully set up in its maker's app. Finish setting it up there, then check it \
                 before trying again.",
            ),
        ] {
            let row = door_row_after(path, adapter_error_event("ev-door", path, code, "x"));
            assert_eq!(row.as_deref(), Some(sentence), "{code}");
        }
    }

    #[test]
    fn a_cover_move_gets_a_deadline_long_enough_for_the_adapter_to_confirm_it() {
        let path = "/home/garage/main-door";
        let mut s = connected_with_cover(path);
        s.values.insert(
            (path.to_owned(), "cover@1".to_owned()),
            json!({ "position": 1.0, "state": "open" }),
        );
        // A cover move is always two steps: arm the confirmation, then send it.
        let _ = update(
            &mut s,
            Msg::ArmCoverConfirm {
                path: path.to_owned(),
                position: 0.0,
            },
        );
        assert!(s.cover_confirm.is_some(), "the second step must be armed");
        let effects = update(
            &mut s,
            Msg::ConfirmCover {
                path: path.to_owned(),
                position: 0.0,
            },
        );
        let body = match effects.iter().find(|effect| {
            matches!(effect, Effect::SendRequest { body, .. } if body.path == path)
        }) {
            Some(Effect::SendRequest { body, .. }) => body,
            other => panic!("expected a cover SendRequest, got {other:?}"),
        };
        assert_eq!(body.schema, "cover@1");
        assert_eq!(
            body.deadline_ms, COVER_REQUEST_DEADLINE_MS,
            "a cover move must outlast the adapter's end-state confirmation"
        );
        assert!(body.deadline_ms > DEFAULT_REQUEST_DEADLINE_MS);
    }

    /// Shelly and Zigbee covers refuse a request carrying both an action and a position: open
    /// and close send the action alone, anything between sends the position alone.
    #[test]
    fn a_cover_is_opened_and_closed_by_its_action_alone_and_moved_by_its_position_alone() {
        let path = "/home/garage/main-door";
        let s = connected_with_cover(path);
        assert_eq!(cover_request_payload(&s, path, 0.0), ("cover@1".to_owned(), json!({ "action": "close" })));
        assert_eq!(cover_request_payload(&s, path, 1.0), ("cover@1".to_owned(), json!({ "action": "open" })));
        assert_eq!(cover_request_payload(&s, path, 0.4), ("cover@1".to_owned(), json!({ "position": 0.4 })));
    }

    /// `blind@1` counts from 0.0 fully closed to 1.0 fully open, like `cover@1`.
    #[test]
    fn a_blind_is_moved_by_a_fraction() {
        let path = "/home/bedroom/blind";
        let mut s = connected_with_cover(path);
        s.things.last_mut().expect("the blind").schemas_accepted = vec!["blind@1".to_owned()];
        assert_eq!(
            cover_request_payload(&s, path, 0.4),
            ("blind@1".to_owned(), json!({ "target_position": 0.4 }))
        );
        assert_eq!(
            cover_request_payload(&s, path, 1.0),
            ("blind@1".to_owned(), json!({ "target_position": 1.0 }))
        );
    }

    #[test]
    fn toggles_and_covers_choose_the_accepted_request_family() {
        let path = "/home/room/device";
        for family in ["switch", "outlet", "fan"] {
            let mut s = connected_with_cover(path);
            let request = format!("{family}.request@1");
            s.things.last_mut().unwrap().schemas_accepted = vec![request.clone()];
            let effects = update(&mut s, Msg::ToggleSwitch { path: path.into(), on: true });
            let [Effect::SendRequest { body, .. }] = effects.as_slice() else { panic!() };
            assert_eq!(body.schema, request);
            assert_eq!(s.latest_value(path, &format!("{family}@1")), Some(&json!({"on":true})));
        }
        for schema in ["cover.request@1", "garage_door.request@1"] {
            let mut s = connected_with_cover(path);
            s.things.last_mut().unwrap().schemas_accepted = vec![schema.into()];
            assert_eq!(cover_request_payload(&s, path, 1.0), (schema.into(), json!({"action":"open"})));
        }
    }

    #[test]
    fn request_only_devices_keep_their_wire_schema_and_canonical_display() {
        let path = "/home/room/device";
        let mut s = connected_with_cover(path);
        s.things.last_mut().unwrap().schemas_accepted = vec!["blind.request@1".into(), "switch.request@1".into(), "brightness.request@1".into(), "lock.command.request@1".into()];
        assert_eq!(cover_request_payload(&s, path, 0.4), ("blind.request@1".into(), json!({"target_position":0.4})));
        let key = (path.to_owned(), "switch@1".to_owned());
        s.values.insert(key.clone(), json!({"on":false}));
        let effects = update(&mut s, Msg::SetDimmer { path: path.into(), level: 0.01, commit: true });
        let [Effect::SendRequest { body, rollback }] = effects.as_slice() else { panic!() };
        assert_eq!(body.schema, "brightness.request@1");
        assert_eq!(body.payload, json!({"level":1}));
        let _ = update(&mut s, Msg::RequestFailed { message: "offline".into(), rollback: rollback.clone(), approval_id: None });
        assert_eq!(s.values[&key], json!({"on":false}));
        assert!(s.latest_value(path, "brightness@1").is_none());
        let effects = send_lock_request(&mut s, path.into(), false);
        let [Effect::SendRequest { body, .. }] = effects.as_slice() else { panic!() };
        assert_eq!(body.schema, "lock.command.request@1");
        assert_eq!(body.payload, json!({"action":"unlock"}));
    }

    #[test]
    fn routines_and_timeline_describe_the_requested_movement() {
        let action = json!({"target_path":"/home/room/shade", "schema":"blind.request@1","payload_override":{"target_position":0.4}});
        assert_eq!(describe_emit_action(&action, TempUnit::Celsius), "Move Shade to 40%");
        let mut event = adapter_error_event("move", "/home/room/shade", "x", "x");
        event.schema = "cover@1".into();
        event.kind = EventKind::Request { correlation_id: "c".into(), deadline_ms: 1000 };
        event.payload = json!({"action":"open"});
        assert!(human_event_headline(TempUnit::default(), &event).ends_with("requested open"));
        let predicate = json!({"op":"field_equals","pointer":"open","value":true});
        assert!(matches!(condition_from_predicate(&predicate, "contact@1", "/home/room/contact"),
            Some(RoutineCondition::DeviceState { schema, target, .. }) if schema == "contact@1" && target == "/home/room/contact"));
    }

    const HUB_REFUSAL: &str = "Your access does not allow that change, or no one approved it. \
                               Ask someone in the household with full access.";

    fn refusal_403() -> crate::hub_error::HubError {
        crate::hub_error::classify_status(
            403,
            &json!({ "error": { "code": "not_allowed", "message": HUB_REFUSAL } }).to_string(),
        )
    }

    /// The hub answers a refused change with 403 and a sentence: the door is not shown moved,
    /// and its row says the hub's sentence, never that the hub could not be reached.
    #[test]
    fn a_change_the_hub_refuses_with_403_is_a_refusal_in_its_own_words() {
        let path = "/home/garage/main-door";
        let mut s = connected_with_cover(path);
        s.values.insert(
            (path.to_owned(), "cover@1".to_owned()),
            json!({ "position": 1.0, "state": "open" }),
        );
        let _ = update(&mut s, Msg::ArmCoverConfirm { path: path.to_owned(), position: 0.0 });
        let effects = update(&mut s, Msg::ConfirmCover { path: path.to_owned(), position: 0.0 });
        let Some(Effect::SendRequest { body, rollback }) = effects
            .into_iter()
            .find(|effect| matches!(effect, Effect::SendRequest { body, .. } if body.path == path))
        else {
            panic!("a cover request");
        };
        let err = refusal_403();
        let message = crate::hub_error::describe(&err, "127.0.0.1:8787").sentence();
        let _ = update(&mut s, request_failed(&body.path, &err, message, rollback));
        assert_eq!(s.devices.failures.get(path).map(String::as_str), Some(HUB_REFUSAL));
        assert_eq!(s.last_error, None, "the row says it; the banner stays quiet");
        assert!(s.devices.pending.is_empty());
        assert!(!s.pending_sets.keys().any(|(pending_path, _)| pending_path == path));
        assert_eq!(
            s.latest_value(path, "cover@1"),
            Some(&json!({ "position": 1.0, "state": "open" })),
            "a refused close never leaves the door shown as closed"
        );
    }

    /// With no row waiting on it, the refusal is the banner, in the hub's words.
    #[test]
    fn a_refusal_with_no_row_waiting_is_the_banner() {
        let mut s = connected_with_cover("/home/garage/main-door");
        let err = refusal_403();
        let message = crate::hub_error::describe(&err, "127.0.0.1:8787").sentence();
        let _ = update(&mut s, request_failed("/home/garage/main-door", &err, message, None));
        assert_eq!(s.last_error.as_deref(), Some(HUB_REFUSAL));
    }

    /// Any other failure is still a failure to reach the hub.
    #[test]
    fn a_failure_that_is_not_a_refusal_stays_a_request_failure() {
        let err = crate::hub_error::HubError::Unreachable;
        assert!(matches!(
            request_failed("/home/garage/main-door", &err, "x".to_owned(), None),
            Msg::RequestFailed { .. }
        ));
        assert!(matches!(
            management_request_failed(FLOW_MANAGEMENT_PATH, &err, "x".to_owned()),
            Msg::ManagementRequestFailed { .. }
        ));
    }

    /// A guest's routines list is refused with 403 now: Routines says so, with no banner.
    #[test]
    fn a_routines_list_refused_with_403_is_said_on_routines() {
        let mut s = State::default();
        let err = refusal_403();
        let message = crate::hub_error::describe(&err, "127.0.0.1:8787").sentence();
        let _ = update(&mut s, management_request_failed(FLOW_MANAGEMENT_PATH, &err, message));
        assert_eq!(s.last_error, None, "no banner");
        assert_eq!(s.routines_status.as_deref(), Some(ROUTINES_NOT_ALLOWED));
    }

    #[test]
    fn an_adapter_error_response_never_leaves_a_door_looking_moved() {
        let path = "/home/garage/main-door";
        let mut s = connected_with_cover(path);
        s.values.insert(
            (path.to_owned(), "cover@1".to_owned()),
            json!({ "position": 1.0, "state": "open" }),
        );

        let _ = update(
            &mut s,
            Msg::ArmCoverConfirm {
                path: path.to_owned(),
                position: 0.0,
            },
        );
        let _ = update(
            &mut s,
            Msg::ConfirmCover {
                path: path.to_owned(),
                position: 0.0,
            },
        );
        let _ = update(
            &mut s,
            answered(adapter_error_event(
                "ev-confirm-timeout",
                path,
                "confirmation_timeout",
                "command was accepted but the requested end state was never observed",
            )),
        );

        let row = s.devices.failures.get(path).map(String::as_str);
        assert_eq!(
            row,
            Some("Main Door may still be moving. Check it before trying again."),
            "an unconfirmed move must be reported in words on the door's row"
        );
        assert_eq!(s.last_error, None, "the row says it; the banner stays quiet");
        assert!(s.devices.pending.is_empty(), "the door is no longer shown as moving");
        assert!(
            !s.pending_sets
                .keys()
                .any(|(pending_path, _)| pending_path == path),
            "the compare-and-set hold must end so the real state wins"
        );
        assert_eq!(
            s.latest_value(path, "cover@1"),
            Some(&json!({ "position": 1.0, "state": "open" })),
            "an unconfirmed close must never leave the door shown as closed"
        );
    }

    #[test]
    fn critical_lock_does_not_optimistically_unlock_when_connected() {
        let mut s = State {
            connection: SessionState::Connected {
                hub_info: None,
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            ..State::default()
        };
        let effects = update(
            &mut s,
            Msg::RequestLock {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
        assert_eq!(effects.len(), 1);
        assert_eq!(
            s.latest_value("/home/entry/front-lock", "lock@1"),
            Some(&json!({ "locked": true, "state": 1 }))
        );
    }

    #[test]
    fn snapshot_loaded_clears_preview_fixtures_and_starts_sse() {
        let mut s = State { connection: SessionState::connecting(), ..State::default() };
        let effects = update(
            &mut s,
            Msg::SnapshotLoaded(Box::new(ServerSnapshot {
                health: HealthResponse {
                    status: "ok".to_owned(),
                    bus_id: "bus-live".to_owned(),
                    adapters_running: 1,
                },
                paths: PathsResponse { paths: Vec::new() },
                schemas: SchemasResponse {
                    schemas: Vec::new(),
                },
                grants: GrantsResponse {
                    principal: "/principals/root".to_owned(),
                    grant_epoch: 4,
                    grants: Vec::new(),
                },
            })),
        );
        assert!(!s.connection.is_demo());
        assert!(s.values.is_empty());
        assert!(s.events.is_empty());
        assert!(s.approvals.is_empty());
        assert!(s.flows.is_empty());
        assert!(s.scenes.is_empty());
        assert!(!s.routines_live);
        assert_eq!(effects.len(), 6);
        assert_eq!(effects[0], Effect::StartSse);
        assert!(
            effects[3..5].iter().all(|e| matches!(e, Effect::Admin(c) if c.path == "/v1/devices" || c.path == "/v1/rooms")),
            "each device's room and the rooms come from the hub"
        );
        assert!(
            matches!(&effects[5], Effect::SaveConnection(saved) if saved.url == s.config.base_url),
            "a working connection is saved for the next launch"
        );
        for effect in &effects[1..3] {
            match effect {
                Effect::SendManagementRequest { body } => {
                    assert_eq!(body.path, FLOW_MANAGEMENT_PATH);
                    assert!(matches!(
                        body.schema.as_str(),
                        FLOW_LIST_REQUEST_SCHEMA | SCENE_LIST_REQUEST_SCHEMA
                    ));
                }
                other => panic!("expected SendManagementRequest, got {other:?}"),
            }
        }
    }

    #[test]
    fn live_flow_list_response_parses_specs_into_summaries_with_raw_spec() {
        let mut s = State::default();
        let effects = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-list-live",
                FLOW_LIST_RESPONSE_SCHEMA,
                json!({
                    "ok": true,
                    "flows": [
                        sample_flow_spec("flow-garage-motion", true),
                        sample_flow_spec("flow-night-lock", false)
                    ]
                }),
            ))),
        );
        assert!(effects.is_empty());
        assert!(s.routines_live);
        assert!(s.routines_status.is_none());
        assert_eq!(s.flows.len(), 2);

        let first = &s.flows[0];
        assert_eq!(first.id, "flow-garage-motion");
        assert_eq!(first.name, "Garage motion");
        assert!(first.active);
        assert!(first.raw_spec.is_some());
        assert_eq!(first.trigger_summary, "Motion in Garage");
        assert_eq!(first.action_summary, "Turn on Garage Lamp");
        assert!(!first.trigger_summary.contains('{'));
        assert!(!first.action_summary.contains('{'));
        assert!(!s.flows[1].active);
    }

    #[test]
    fn empty_flow_list_is_a_calm_empty_state_not_an_error() {
        let mut s = State::default();
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-list-empty",
                FLOW_LIST_RESPONSE_SCHEMA,
                json!({ "ok": true, "flows": [] }),
            ))),
        );
        assert!(s.flows.is_empty());
        assert!(s.routines_live);
        assert!(s.routines_status.is_none());
        assert!(s.last_error.is_none());
    }

    #[test]
    fn failed_flow_list_keeps_the_current_list_and_sets_a_quiet_status() {
        let mut s = State::default();
        let before = s.flows.len();
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-list-fail",
                FLOW_LIST_RESPONSE_SCHEMA,
                json!({ "ok": false, "flows": [], "error": "flow engine not running" }),
            ))),
        );
        assert_eq!(s.flows.len(), before);
        assert!(!s.routines_live);
        assert_eq!(
            s.routines_status.as_deref(),
            Some("flow engine not running")
        );
        assert!(s.last_error.is_none());
    }

    #[test]
    fn toggling_a_live_flow_sends_upsert_and_reverts_when_the_hub_rejects_it() {
        let mut s = connected_state();
        install_live_flow(
            &mut s,
            "ev-list-toggle",
            sample_flow_spec("flow-garage-motion", true),
        );

        let effects = update(
            &mut s,
            Msg::ToggleFlow {
                flow_id: "flow-garage-motion".to_owned(),
            },
        );
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.path, FLOW_MANAGEMENT_PATH);
                assert_eq!(body.schema, FLOW_UPSERT_REQUEST_SCHEMA);
                assert_eq!(body.payload["spec"]["id"], json!("flow-garage-motion"));
                assert_eq!(body.payload["spec"]["enabled"], json!(false));
            }
            other => panic!("expected SendManagementRequest, got {other:?}"),
        }
        assert!(!s.flows[0].active);
        assert_eq!(s.flow_rollback.get("flow-garage-motion"), Some(&true));

        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-upsert-fail",
                FLOW_UPSERT_RESPONSE_SCHEMA,
                json!({
                    "ok": false,
                    "id": "flow-garage-motion",
                    "replaced": false,
                    "active_flows": 0,
                    "error": "target not permitted"
                }),
            ))),
        );
        assert!(
            s.flows[0].active,
            "a rejected upsert must revert the optimistic toggle"
        );
        assert_eq!(
            s.routines_status.as_deref(),
            Some("The hub didn't save that change. The routine is as it was.")
        );
        assert!(s.last_error.is_none());
    }

    #[test]
    fn deleting_a_live_flow_sends_remove_and_restores_it_when_the_hub_rejects_it() {
        let mut s = connected_state();
        install_live_flow(
            &mut s,
            "ev-list-delete",
            sample_flow_spec("flow-garage-motion", true),
        );
        assert_eq!(s.flows.len(), 1);

        // Delete is two steps: unarmed, nothing happens.
        let _ = update(&mut s, Msg::EditRoutine("flow-garage-motion".to_owned()));
        let refused = update(&mut s, Msg::DeleteRoutine("flow-garage-motion".to_owned()));
        assert!(refused.is_empty());
        assert_eq!(s.flows.len(), 1, "an unconfirmed delete removes nothing");
        let _ = update(
            &mut s,
            Msg::Routine(crate::routine_edit::RoutineMsg::ArmDelete),
        );
        let effects = update(&mut s, Msg::DeleteRoutine("flow-garage-motion".to_owned()));
        assert!(s.flows.is_empty());
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.schema, FLOW_REMOVE_REQUEST_SCHEMA);
                assert_eq!(body.payload, json!({ "id": "flow-garage-motion" }));
            }
            other => panic!("expected SendManagementRequest, got {other:?}"),
        }

        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-remove-fail",
                FLOW_REMOVE_RESPONSE_SCHEMA,
                json!({
                    "ok": false,
                    "id": "flow-garage-motion",
                    "removed": false,
                    "active_flows": 1,
                    "error": "unknown flow"
                }),
            ))),
        );
        assert_eq!(s.flows.len(), 1);
        assert_eq!(s.flows[0].id, "flow-garage-motion");
        assert_eq!(
            s.routines_status.as_deref(),
            Some("The hub didn't remove that routine, so it's back in the list.")
        );
        assert!(s.last_error.is_none());
    }

    #[test]
    fn replay_targets_the_open_saved_routine_and_ignores_an_earlier_reply() {
        let mut s = connected_state();
        let _ = update(&mut s, Msg::EventReceived(Box::new(management_event(
            "list-for-replay", FLOW_LIST_RESPONSE_SCHEMA, json!({
                "ok": true, "flows": [sample_flow_spec("first", true), sample_flow_spec("second", true)]
            }),
        ))));
        assert!(update(&mut s, Msg::RunDryRun).is_empty());
        let _ = update(&mut s, Msg::EditRoutine("first".into()));
        let _ = update(&mut s, Msg::RunDryRun);
        let _ = update(&mut s, Msg::EditRoutine("second".into()));
        let effects = update(&mut s, Msg::RunDryRun);
        let [Effect::SendManagementRequest { body }] = effects.as_slice() else { panic!("one replay") };
        assert_eq!(body.payload["spec"]["id"], "second");
        let _ = update(&mut s, Msg::EventReceived(Box::new(management_event(
            "earlier-replay", FLOW_SIMULATE_RESPONSE_SCHEMA, json!({ "ok": true, "flow_id": "first" }),
        ))));
        assert!(s.dry_run.running());
        assert!(s.dry_run.report().is_none());
    }

    #[test]
    fn unsupported_routine_parts_do_not_freeze_the_temperature_unit() {
        let mut s = connected_state();
        let mut raw = sample_flow_spec("heating", true);
        raw["trigger_route"]["filter"]["schema"]["value"] = json!("temperature@1");
        raw["filter_predicates"] = json!([{"op":"less_than","pointer":"celsius","threshold":20}]);
        raw["emit_actions"] = json!([{
            "kind":"emit_request", "target_path":"/home/hall/thermostat", "schema":"thermostat@1",
            "payload_override":{"target_celsius":21}, "idempotency_key_template":"heating"
        }]);
        assert!(crate::routine_wire::read(&raw).is_none());
        install_live_flow(&mut s, "temperature-flow", raw);
        let _ = update(&mut s, Msg::SetTempUnit(TempUnit::Fahrenheit));
        assert!(s.flows[0].trigger_summary.contains("68°F"));
        assert!(s.flows[0].action_summary.contains("70°F"));
        let _ = update(&mut s, Msg::SetTempUnit(TempUnit::Celsius));
        assert!(s.flows[0].trigger_summary.contains("20.0°C"));
        assert!(s.flows[0].action_summary.contains("21.0°C"));
    }

    #[test]
    fn live_occupancy_and_grouped_actions_use_room_names() {
        let s = State::default();
        let mut raw = sample_flow_spec("outside", true);
        raw["trigger_route"]["filter"]["schema"]["value"] = json!("occupancy@1");
        raw["filter_predicates"][0]["pointer"] = json!("occupied");
        raw["emit_actions"] = Value::Array((0..6).map(|i| json!({
            "kind": "emit_request", "target_path": format!("/home/outside/lamp-{i}"),
            "schema": "switch@1", "payload_override": { "on": false }
        })).collect());
        let flow = flow_summary_from_spec(&s, &raw).unwrap();
        assert_eq!(flow.trigger_summary, "Garage occupied");
        assert_eq!(flow.action_summary, "Turn off 6 lights in Outside");
        raw["filter_predicates"][0]["value"] = json!(false);
        assert_eq!(flow_summary_from_spec(&s, &raw).unwrap().trigger_summary, "Garage clear");
    }

    #[test]
    fn simulate_response_parses_actions_traces_and_suppressions() {
        let mut s = connected_state();
        install_live_flow(
            &mut s,
            "ev-list-sim",
            sample_flow_spec("flow-garage-motion", true),
        );

        let _ = update(&mut s, Msg::EditRoutine("flow-garage-motion".into()));
        let effects = update(&mut s, Msg::RunDryRun);
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.schema, FLOW_SIMULATE_REQUEST_SCHEMA);
                assert!(body.payload["spec"].is_object());
                assert!(body.payload["events"].is_array());
                assert_eq!(
                    body.payload["options"]["include_condition_traces"],
                    json!(true)
                );
                assert_eq!(body.payload["options"]["include_suppressed"], json!(true));
                assert_eq!(body.payload["options"]["flush_pending_at_end"], json!(true));
                assert_eq!(body.payload["options"]["unresolved_paths"], json!([]));
            }
            other => panic!("expected SendManagementRequest, got {other:?}"),
        }
        assert!(s.dry_run.running());
        assert!(update(&mut s, Msg::RunDryRun).is_empty(), "one replay at a time");

        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-simulate",
                FLOW_SIMULATE_RESPONSE_SCHEMA,
                json!({
                    "ok": true,
                    "flow_id": "flow-garage-motion",
                    "actions": [{
                        "step": "emit",
                        "kind": "emit_request",
                        "target_path": "/home/garage/lamp",
                        "schema": "switch@1",
                        "payload": { "on": true },
                        "deadline_ms": 5000,
                        "trigger_event_id": "0196a1c0-0000-7000-8000-00000000a001",
                        "caused_by": "0196a1c0-0000-7000-8000-00000000a001",
                        "trace_id": "0196a1c0-0000-7000-8000-00000000b001",
                        "hop_count": 15,
                        "provenance": {
                            "origin": "adapter",
                            "tainted_by_external": false,
                            "llm_derived": false
                        },
                        "at_ms": 120,
                        "at_timestamp": "2026-12-01T19:00:00Z",
                        "unresolved": false
                    }],
                    "traces": [{
                        "at_ms": 10,
                        "trigger_event_id": "0196a1c0-0000-7000-8000-00000000a001",
                        "stage": "predicate",
                        "detail": "detected is true",
                        "outcome": true
                    }],
                    "suppressed": [{
                        "at_ms": 20,
                        "event_id": "0196a1c0-0000-7000-8000-00000000a002",
                        "reason": "debounced"
                    }],
                    "events_considered": 4,
                    "triggers_matched": 1,
                    "truncated": false
                }),
            ))),
        );

        assert!(!s.dry_run.running());
        assert!(s.dry_run.error().is_none());
        let report = s.dry_run.report().expect("dry-run report");
        assert_eq!(report.flow_id, "flow-garage-motion");
        assert_eq!(report.actions.len(), 1);
        assert_eq!(report.actions[0].target_path, "/home/garage/lamp");
        assert_eq!(report.actions[0].schema, "switch@1");
        assert_eq!(report.actions[0].deadline_ms, Some(5_000));
        assert_eq!(report.actions[0].at_ms, 120);
        assert_eq!(
            report.actions[0].at_timestamp.as_deref(),
            Some("2026-12-01T19:00:00Z")
        );
        assert_eq!(report.actions[0].provenance, "Integration");
        assert!(!report.actions[0].unresolved);
        assert_eq!(report.traces.len(), 1);
        assert_eq!(report.traces[0].stage, "predicate");
        assert!(report.traces[0].outcome);
        assert_eq!(report.suppressed.len(), 1);
        assert_eq!(report.suppressed[0].reason, "debounced");
        assert_eq!(report.events_considered, 4);
        assert_eq!(report.triggers_matched, 1);
        assert!(!report.truncated);
    }

    #[test]
    fn dry_run_offline_reports_a_calm_message_and_sends_nothing() {
        let mut s = State::default();
        let id = s.flows[0].id.clone();
        let _ = update(&mut s, Msg::EditRoutine(id));
        let effects = update(&mut s, Msg::RunDryRun);
        assert!(effects.is_empty());
        assert!(!s.dry_run.running());
        assert_eq!(
            s.dry_run.error(),
            Some("Connect to your hub to test a routine.")
        );
        assert!(s.last_error.is_none());
    }

    #[test]
    fn a_refused_routines_list_is_said_on_routines_not_as_a_device_that_did_not_change() {
        let mut s = State::default();
        let mut refused = management_event("ev-flow-refused", "request.rejected@1", json!({}));
        refused.kind = EventKind::Rejection {
            correlation_id: "0196a1ee-0000-7000-8000-0000000000f9".to_owned(),
            reason: json!({"message": "no grant for this principal"}),
        };
        let _ = update(&mut s, Msg::EventReceived(Box::new(refused)));
        assert_eq!(s.last_error, None, "no banner");
        assert_eq!(s.routines_status.as_deref(), Some(ROUTINES_NOT_ALLOWED));
    }

    #[test]
    fn management_events_never_enter_thing_state_or_the_timeline() {
        let mut s = State::default();
        let before_values = s.values.len();

        let mut request = management_event("ev-mgmt-req", FLOW_LIST_REQUEST_SCHEMA, json!({}));
        request.kind = EventKind::Request {
            correlation_id: "0196a1ee-0000-7000-8000-0000000000f2".to_owned(),
            deadline_ms: 5_000,
        };
        let _ = update(&mut s, Msg::EventReceived(Box::new(request)));
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-mgmt-resp",
                FLOW_LIST_RESPONSE_SCHEMA,
                json!({ "ok": true, "flows": [] }),
            ))),
        );

        assert_eq!(s.values.len(), before_values);
        assert!(!s.values.contains_key(&(
            FLOW_MANAGEMENT_PATH.to_owned(),
            FLOW_LIST_RESPONSE_SCHEMA.to_owned()
        )));
        assert!(
            s.filtered_events()
                .iter()
                .all(|ev| !is_management_traffic(&ev.path, &ev.schema))
        );
        assert!(s.last_error.is_none());
    }

    #[test]
    fn management_request_failures_stay_out_of_the_global_error_banner() {
        let mut s = connected_state();
        s.dry_run = DryRunState::Running;
        let _ = update(
            &mut s,
            Msg::ManagementRequestFailed {
                message: "HTTP 503".to_owned(),
            },
        );
        assert!(s.last_error.is_none());
        assert_eq!(s.routines_status.as_deref(), Some("HTTP 503"));
        assert!(!s.dry_run.running());
    }

    #[test]
    fn saving_a_routine_without_a_live_target_is_refused_with_a_reason() {
        let mut s = connected_state();
        // Only Sunrise and sunset, so a sunset routine has what it runs from and no device.
        s.things.retain(|thing| thing.primary_path == "/astronomy/sun");
        s.refresh_room_index();
        let before = s.flows.len();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        // With no discovered Things there is no hardcoded fallback group to offer, so the
        // target stays empty.
        assert!(s.routine_builder.spec.target.is_empty());

        // An unresolvable target blocks the save with a reason rather than degrading to a
        // local-only routine the hub never accepted.
        let effects = update(&mut s, Msg::SaveRoutine);
        assert!(effects.is_empty());
        assert_eq!(s.flows.len(), before, "nothing may be added optimistically");
        assert!(
            s.routine_builder.open,
            "the builder stays open so the reason is visible"
        );
        assert!(
            s.routines_status
                .as_deref()
                .is_some_and(|status| status == "Choose a device for action 1."),
            "{:?}",
            s.routines_status
        );
        assert!(s.last_error.is_none());
    }

    #[test]
    fn routine_target_options_come_only_from_real_discovered_things() {
        let mut s = State::default();
        let lights = s.routine_target_options(ActionKind::Light);
        assert!(!lights.is_empty(), "preview fixtures expose dimmable things");
        for option in &lights {
            assert!(
                s.things
                    .iter()
                    .any(|thing| thing.primary_path == option.path),
                "every offered target must resolve to a live Thing: {option:?}"
            );
            assert!(
                !option.label.contains("Exterior Lights")
                    && !option.label.contains("Garage Lights"),
                "hardcoded household light groups must not be offered"
            );
        }

        // Adapter namespaces never become rooms or motion sources.
        s.things.push(ThingRecord {
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-00000000e001".to_owned(),
                generation: 1,
            },
            primary_path: "/energy/meter".to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["energy@1".to_owned()],
            schemas_accepted: vec!["switch@1".to_owned()],
            owner: Some("/adapters/energy".to_owned()),
            created_at: String::new(),
            mount_timestamps: BTreeMap::new(),
        });
        s.things.push(ThingRecord {
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-00000000e002".to_owned(),
                generation: 1,
            },
            primary_path: "/weather/forecast".to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["weather@1".to_owned()],
            schemas_accepted: vec!["switch@1".to_owned()],
            owner: Some("/adapters/weather".to_owned()),
            created_at: String::new(),
            mount_timestamps: BTreeMap::new(),
        });
        s.refresh_room_index();
        assert!(!s.routine_room_options().iter().any(|r| r == "Energy"));
        assert!(!s.routine_room_options().iter().any(|r| r == "Weather"));
        assert!(
            !s.routine_target_options(ActionKind::Light)
                .iter()
                .any(|option| option.path.starts_with("/energy/")
                    || option.path.starts_with("/weather/")),
            "adapter namespaces must never be offered as routine targets"
        );
    }

    #[test]
    fn editing_a_hub_routine_preserves_fields_the_editor_cannot_express() {
        let mut s = connected_state();
        let hub_spec = json!({
            "id": "flow-hub",
            "enabled": false,
            "trigger_route": {
                "filter": {
                    "target": { "kind": "exact_path", "value": "/home/studio/motion" },
                    "schema": { "kind": "exact", "value": "motion@1" },
                    "include_retained": true
                },
                "delivery": { "class": "reliable", "capacity": 8 },
                "execution_mode": { "mode": "restart" }
            },
            "filter_predicates": [
                { "op": "field_equals", "pointer": "detected", "value": true },
                { "op": "origin_is", "value": "human" }
            ],
            "transform": {
                "kind": "script",
                "steps": [{ "kind": "delay", "duration_ms": 500 }]
            },
            "emit_actions": [
                {
                    "kind": "emit_request",
                    "target_path": "/home/studio/desk-lamp",
                    "schema": "brightness@1",
                    "deadline_ms": 9000,
                    "idempotency_key": "key-1",
                    "payload_override": { "level": 0.4 }
                },
                {
                    "kind": "emit_fact",
                    "target_path": "/home/studio/motion",
                    "schema": "state@1",
                    "payload_override": { "state": "on" }
                }
            ]
        });
        install_live_flow(&mut s, "ev-list-hub", hub_spec);

        let flow = s.flows.first().expect("hub flow").clone();
        assert!(flow.spec.is_some(), "a hub flow must carry an editable spec");
        assert!(!flow.active, "enabled: false must survive the list parse");

        let _ = update(&mut s, Msg::EditRoutine("flow-hub".to_owned()));
        let effects = update(&mut s, Msg::SaveRoutine);
        assert_eq!(effects.len(), 1);
        let Effect::SendManagementRequest { body } = &effects[0] else {
            panic!("expected an upsert");
        };
        let saved = &body.payload["spec"];
        assert_eq!(saved["enabled"], json!(false), "enabled must not be reset");
        assert_eq!(saved["trigger_route"]["delivery"]["class"], json!("reliable"));
        assert_eq!(
            saved["trigger_route"]["execution_mode"]["mode"],
            json!("restart")
        );
        assert_eq!(saved["transform"]["kind"], json!("script"));
        assert_eq!(saved["transform"]["steps"][0]["duration_ms"], json!(500));
        assert!(
            saved["filter_predicates"]
                .as_array()
                .is_some_and(|p| p.iter().any(|pred| pred["op"] == json!("origin_is"))),
            "predicates the editor cannot express must survive"
        );
        assert_eq!(saved["emit_actions"][0]["deadline_ms"], json!(9000));
        assert_eq!(saved["emit_actions"][0]["idempotency_key"], json!("key-1"));
        assert!(
            saved["emit_actions"]
                .as_array()
                .is_some_and(|a| a.iter().any(|action| action["kind"] == json!("emit_fact"))),
            "unexpressible actions must survive"
        );
    }

    #[test]
    fn multi_action_then_cascade_round_trips_through_the_flow_spec() {
        let mut s = connected_state();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        s.routine_builder.spec.target = "Living Ceiling".to_owned();
        s.routine_builder.spec.target_path = Some("/home/living/ceiling".to_owned());
        s.routine_builder.spec.turn_on = true;
        s.routine_builder.spec.brightness_pct = 80;
        let _ = update(
            &mut s,
            Msg::AddRoutineAction(RoutineAction {
                kind: ActionKind::Light,
                target: "Kitchen Pendants".to_owned(),
                target_path: Some("/home/kitchen/pendants".to_owned()),
                turn_on: false,
                brightness_pct: 100,
                notify_message: String::new(),
                request: None,
                wait_seconds: 0,
            }),
        );
        let _ = update(
            &mut s,
            Msg::AddRoutineAction(RoutineAction::new(ActionKind::Lock, "Entry Front Lock")),
        );
        let _ = update(
            &mut s,
            Msg::AddRoutineCondition(RoutineCondition::TimeWindow {
                from_hour: 18,
                from_minute: 0,
                to_hour: 23,
                to_minute: 0,
            }),
        );
        assert_eq!(s.routine_builder.spec.action_count(), 3);

        let effects = update(&mut s, Msg::SaveRoutine);
        let Effect::SendManagementRequest { body } = &effects[0] else {
            panic!("expected an upsert");
        };
        let actions = body.payload["spec"]["emit_actions"]
            .as_array()
            .expect("emit_actions");
        assert_eq!(actions.len(), 3, "every cascade action must be emitted");
        assert_eq!(actions[0]["target_path"], json!("/home/living/ceiling"));
        assert_eq!(actions[0]["schema"], json!("brightness@1"));
        assert_eq!(actions[1]["target_path"], json!("/home/kitchen/pendants"));
        assert_eq!(actions[1]["payload_override"]["on"], json!(false));
        assert_eq!(actions[2]["target_path"], json!("/home/entry/front-lock"));
        assert_eq!(actions[2]["schema"], json!("lock@1"));
        assert!(
            body.payload["spec"]["conditions"]
                .as_array()
                .is_some_and(|p| p.len() == 1),
            "the ONLY IF condition must become one of the hub's checks"
        );

        // Reading the saved spec back must rebuild the same cascade.
        let saved = body.payload["spec"].clone();
        let rebuilt = routine_spec_from_raw(&s, &saved);
        assert_eq!(rebuilt.action_count(), 3);
        assert_eq!(rebuilt.actions()[1].target, "Kitchen Pendants");
        assert!(!rebuilt.actions()[1].turn_on);
        assert_eq!(rebuilt.actions()[2].kind, ActionKind::Lock);
        assert!(!rebuilt.conditions.is_empty());
    }

    #[test]
    fn natural_language_prompt_builds_a_proposal_without_mutating_the_draft() {
        let mut s = State::default();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        let draft_before = s.routine_builder.spec.clone();
        s.routine_builder.prompt = TextEdit::new(
            "When motion is detected in Studio, turn on Studio Desk Lamp to 80%",
        );

        let _ = update(&mut s, Msg::SubmitRoutinePrompt);
        let proposal = s.routine_proposal.clone().expect("a proposal");
        assert!(!proposal.stale);
        assert!(proposal.unresolved.is_empty(), "{:?}", proposal.unresolved);
        assert_eq!(
            s.routine_builder.spec, draft_before,
            "a proposal must never mutate the draft"
        );
        assert!(
            proposal
                .items
                .iter()
                .any(|item| item.kind == ProposalClauseKind::When)
        );
        assert!(
            proposal
                .items
                .iter()
                .any(|item| item.kind == ProposalClauseKind::Then)
        );
        assert_eq!(proposal.candidate.trigger_kind, TriggerKind::Motion);
        assert_eq!(proposal.candidate.room, "Studio");

        let _ = update(&mut s, Msg::ApplyRoutineProposal);
        assert!(s.routine_proposal.is_none());
        assert_eq!(s.routine_builder.spec.trigger_kind, TriggerKind::Motion);
        assert_eq!(s.routine_builder.spec.target, "Studio Desk Lamp");
        assert_eq!(s.routine_builder.spec.brightness_pct, 80);
    }

    #[test]
    fn a_stale_proposal_can_be_discarded_but_never_applied() {
        let mut s = State::default();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        s.routine_builder.prompt =
            TextEdit::new("When motion is detected in Studio, turn on Studio Desk Lamp");
        let _ = update(&mut s, Msg::SubmitRoutinePrompt);
        assert!(s.routine_proposal.is_some());

        // Editing the draft after the proposal was built pins it to an older draft.
        let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::TimeOfDay));
        assert!(s.routine_proposal.as_ref().is_some_and(|p| p.stale));

        let before = s.routine_builder.spec.clone();
        let _ = update(&mut s, Msg::ApplyRoutineProposal);
        assert_eq!(s.routine_builder.spec, before, "a stale proposal must not apply");
        assert!(s.routine_proposal.is_some(), "it stays visible so it can be read");
        assert!(s.routines_status.is_some());

        let _ = update(&mut s, Msg::DiscardRoutineProposal);
        assert!(s.routine_proposal.is_none());
    }

    #[test]
    fn cas_slider_ignores_stale_facts_until_the_server_confirms_the_target() {
        let mut s = connected_state();
        let fact = |id: &str, level: f64| Event {
            id: id.to_owned(),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-000000000001".to_owned(),
                generation: 1,
            },
            path: "/home/living/ceiling".to_owned(),
            schema: "brightness@1".to_owned(),
            timestamp: "2026-12-01T19:00:00Z".to_owned(),
            payload: json!({ "level": level }),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: "0196a1dd-0000-7000-8000-0000000000aa".to_owned(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["wrath-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/homekit-controller".to_owned(),
            idempotency_key: None,
        };

        // Dragging: intermediate facts must not move the thumb.
        let _ = update(
            &mut s,
            Msg::SetDimmer {
                path: "/home/living/ceiling".to_owned(),
                level: 0.4,
                commit: false,
            },
        );
        let _ = update(&mut s, Msg::EventReceived(Box::new(fact("ev-stale-1", 0.72))));
        assert_eq!(
            s.latest_value("/home/living/ceiling", "brightness@1"),
            Some(&json!({ "level": 0.4 })),
            "a stale fact must not bounce a dragged slider"
        );
        assert_eq!(s.effective_dimmer_level("/home/living/ceiling"), Some(0.4));

        // Committed: stale facts are still ignored while the server settles.
        let _ = update(
            &mut s,
            Msg::SetDimmer {
                path: "/home/living/ceiling".to_owned(),
                level: 0.4,
                commit: true,
            },
        );
        let _ = update(&mut s, Msg::EventReceived(Box::new(fact("ev-stale-2", 0.72))));
        assert_eq!(
            s.latest_value("/home/living/ceiling", "brightness@1"),
            Some(&json!({ "level": 0.4 }))
        );
        assert!(s.is_settling("/home/living/ceiling", "brightness@1"));

        // Confirmation within tolerance ends the hold and lets the server win.
        let _ = update(&mut s, Msg::EventReceived(Box::new(fact("ev-confirm", 0.41))));
        assert_eq!(
            s.latest_value("/home/living/ceiling", "brightness@1"),
            Some(&json!({ "level": 0.41 }))
        );
        assert!(!s.is_settling("/home/living/ceiling", "brightness@1"));

        // A later, genuinely different fact is accepted again.
        let _ = update(&mut s, Msg::EventReceived(Box::new(fact("ev-after", 0.1))));
        assert_eq!(
            s.latest_value("/home/living/ceiling", "brightness@1"),
            Some(&json!({ "level": 0.1 }))
        );
    }

    #[test]
    fn cas_hold_expires_and_a_rejection_clears_it_immediately() {
        let mut s = connected_state();
        let _ = update(
            &mut s,
            Msg::SetDimmer {
                path: "/home/living/ceiling".to_owned(),
                level: 0.3,
                commit: true,
            },
        );
        assert!(s.is_settling("/home/living/ceiling", "brightness@1"));
        for _ in 0..=CAS_SETTLE_TICKS {
            let _ = update(&mut s, Msg::DismissError);
        }
        assert!(
            !s.is_settling("/home/living/ceiling", "brightness@1"),
            "a committed hold must expire so the server eventually wins"
        );

        let _ = update(
            &mut s,
            Msg::SetDimmer {
                path: "/home/living/ceiling".to_owned(),
                level: 0.6,
                commit: true,
            },
        );
        let rejection = Event {
            id: "ev-reject".to_owned(),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-000000000001".to_owned(),
                generation: 1,
            },
            path: "/home/living/ceiling".to_owned(),
            schema: "brightness@1".to_owned(),
            timestamp: "2026-12-01T19:00:00Z".to_owned(),
            payload: json!({ "level": 0.6 }),
            kind: EventKind::Rejection {
                correlation_id: "0196a1ee-0000-7000-8000-0000000000bb".to_owned(),
                reason: json!("busy"),
            },
            causality: Causality {
                trace_id: "0196a1dd-0000-7000-8000-0000000000bb".to_owned(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["wrath-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/homekit-controller".to_owned(),
            idempotency_key: None,
        };
        // The second drag is still queued. A reply to the first must leave
        // its hold intact until the second POST has actually been sent.
        let mut earlier = rejection.clone();
        earlier.id = "earlier".into();
        earlier.kind = EventKind::Rejection { correlation_id: "earlier".into(), reason: json!("busy") };
        let _ = update(&mut s, answered(earlier));
        assert!(s.is_settling("/home/living/ceiling", "brightness@1"));
        let sends = update(&mut s, Msg::RequestSettled { path: rejection.path.clone() });
        assert!(matches!(sends.as_slice(), [Effect::SendRequest { .. }]));
        let _ = update(&mut s, answered(rejection));
        assert!(!s.is_settling("/home/living/ceiling", "brightness@1"));
        assert!(s.last_error.is_some());
    }

    #[test]
    fn lock_change_needs_an_armed_confirmation_and_rechecks_its_precondition() {
        let mut s = connected_state();

        // A bare click only arms the inline strip; nothing is sent.
        let effects = update(
            &mut s,
            Msg::ArmLockConfirm {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
        assert!(effects.is_empty(), "arming must not send a request");
        assert!(s.lock_confirm.is_some());

        let effects = update(
            &mut s,
            Msg::ConfirmLock {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
        assert_eq!(effects.len(), 1, "confirming sends exactly one request");
        match &effects[0] {
            Effect::SendRequest { body, .. } => {
                assert_eq!(body.schema, "lock@1");
                assert_eq!(body.payload, json!({ "locked": false }));
            }
            other => panic!("expected SendRequest, got {other:?}"),
        }
        assert!(s.lock_confirm.is_none());

        // Cancelling sends nothing.
        let _ = update(
            &mut s,
            Msg::ArmLockConfirm {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
        let effects = update(&mut s, Msg::CancelLockConfirm);
        assert!(effects.is_empty());
        assert!(s.lock_confirm.is_none());

        // If the lock moved while the strip was open, confirming sends nothing.
        let _ = update(
            &mut s,
            Msg::ArmLockConfirm {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
        s.values.insert(
            ("/home/entry/front-lock".to_owned(), "lock@1".to_owned()),
            json!({ "locked": false, "state": 0 }),
        );
        let effects = update(
            &mut s,
            Msg::ConfirmLock {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
        assert!(
            effects.is_empty(),
            "a changed precondition must cancel the request"
        );
        assert!(
            s.devices
                .failures
                .get("/home/entry/front-lock")
                .is_some_and(|m| m.contains("changed since you asked")),
            "the refusal is said on the lock's own row"
        );

        // An unanswered strip disarms itself.
        let _ = update(
            &mut s,
            Msg::ArmLockConfirm {
                path: "/home/entry/front-lock".to_owned(),
                locked: true,
            },
        );
        for _ in 0..=LOCK_CONFIRM_TICKS {
            let _ = update(&mut s, Msg::DismissError);
        }
        let effects = update(
            &mut s,
            Msg::ConfirmLock {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
        assert!(effects.is_empty(), "an expired confirmation must send nothing");
    }

    #[test]
    fn scene_inspector_lists_every_entry_and_delete_rolls_back_on_rejection() {
        let mut s = connected_state();
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-scene-inspect",
                SCENE_LIST_RESPONSE_SCHEMA,
                json!({
                    "ok": true,
                    "scenes": [{
                        "id": "scene-movie-night",
                        "name": "Movie Night",
                        "entries": [
                            {
                                "target_path": "/home/living/ceiling",
                                "schema": "brightness@1",
                                "payload": { "level": 0.2 }
                            },
                            {
                                "target_path": "/home/kitchen/pendants",
                                "schema": "switch@1",
                                "payload": { "on": false }
                            }
                        ],
                        "captured_at": "2026-12-01T19:00:00Z"
                    }]
                }),
            ))),
        );

        let _ = update(&mut s, Msg::InspectScene("scene-movie-night".to_owned()));
        let inspector = s.scene_inspector.draft().expect("open scene");
        assert_eq!(inspector.entries.len(), 2, "every entry must be inspectable");
        assert_eq!(inspector.entries[0].label(&s), "Living Ceiling");
        assert_eq!(inspector.entries[0].state_label(TempUnit::default()), "20%");
        assert_eq!(inspector.entries[1].state_label(TempUnit::default()), "Off");

        let _ = update(&mut s, Msg::ToggleSceneEntry(1));
        assert_eq!(s.scene_inspector.draft().unwrap().excluded.len(), 1);
        let _ = update(&mut s, Msg::ToggleSceneEntry(1));
        assert!(s.scene_inspector.draft().unwrap().excluded.is_empty());

        // Delete is two-step, enforced in the reducer rather than only by the view.
        let refused = update(&mut s, Msg::DeleteScene("scene-movie-night".to_owned()));
        assert!(refused.is_empty(), "an unarmed delete must send nothing");
        assert_eq!(s.scenes.len(), 1);
        assert!(s.routines_status.is_some());

        let _ = update(&mut s, Msg::ArmSceneDelete);
        let effects = update(&mut s, Msg::DeleteScene("scene-movie-night".to_owned()));
        assert!(s.scenes.is_empty());
        assert!(s.scene_inspector.draft().is_none());
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.schema, SCENE_REMOVE_REQUEST_SCHEMA);
                assert_eq!(body.payload, json!({ "id": "scene-movie-night" }));
            }
            other => panic!("expected SendManagementRequest, got {other:?}"),
        }
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-scene-remove-fail",
                SCENE_REMOVE_RESPONSE_SCHEMA,
                json!({
                    "ok": false,
                    "id": "scene-movie-night",
                    "removed": false,
                    "scenes": 1,
                    "error": "scene is in use"
                }),
            ))),
        );
        assert_eq!(s.scenes.len(), 1, "a rejected delete must restore the scene");
        assert_eq!(s.scenes[0].id, "scene-movie-night");
        assert_eq!(s.routines_status.as_deref(), Some("scene is in use"));
    }

    #[test]
    fn scene_edit_plan_keeps_exact_settings_across_rooms() {
        let mut s = connected_state();
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-scene-plan",
                SCENE_LIST_RESPONSE_SCHEMA,
                json!({
                    "ok": true,
                    "scenes": [{
                        "id": "scene-evening",
                        "name": "Evening",
                        "entries": [
                            {
                                "target_path": "/home/living/ceiling",
                                "schema": "brightness@1",
                                "payload": { "level": 0.3 }
                            },
                            {
                                "target_path": "/home/living/ambient",
                                "schema": "switch@1",
                                "payload": { "on": true }
                            },
                            {
                                "target_path": "/home/kitchen/pendants",
                                "schema": "switch@1",
                                "payload": { "on": true }
                            }
                        ]
                    }]
                }),
            ))),
        );
        let _ = update(&mut s, Msg::InspectScene("scene-evening".to_owned()));

        update(&mut s, Msg::ToggleSceneEntry(1));
        let plan = s.scene_edit_plan().expect("an exact plan");
        assert_eq!(plan.entries.len(), 2);
        assert_eq!(plan.entries[0].target_path, "/home/living/ceiling");
        assert_eq!(plan.entries[1].target_path, "/home/kitchen/pendants");
        update(&mut s, Msg::ToggleSceneEntry(0));
        update(&mut s, Msg::ToggleSceneEntry(2));
        assert!(s.scene_edit_plan().is_err());
    }

    #[test]
    fn saving_a_routine_with_a_live_target_sends_an_upsert_with_resolved_paths() {
        let mut s = connected_state();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        s.routine_builder.spec.target = "Living Ceiling".to_owned();
        s.routine_builder.spec.target_path = Some("/home/living/ceiling".to_owned());
        s.routine_builder.spec.turn_on = true;
        s.routine_builder.spec.brightness_pct = 80;

        let effects = update(&mut s, Msg::SaveRoutine);
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.schema, FLOW_UPSERT_REQUEST_SCHEMA);
                let spec = &body.payload["spec"];
                // Sunset is the sun's one crossing event, so the routine runs once a day rather
                // than on every position update while the sun is down.
                assert_eq!(
                    spec["trigger_route"]["filter"]["schema"]["value"],
                    json!("sun.transition@1")
                );
                assert_eq!(
                    spec["trigger_route"]["filter"]["target"]["value"],
                    json!("/astronomy/sun")
                );
                assert_eq!(
                    spec["filter_predicates"][0],
                    json!({ "op": "field_equals", "pointer": "transition", "value": "sunset" })
                );
                assert_eq!(
                    spec["emit_actions"][0]["target_path"],
                    json!("/home/living/ceiling")
                );
                assert_eq!(spec["emit_actions"][0]["schema"], json!("brightness@1"));
                assert_eq!(
                    spec["emit_actions"][0]["payload_override"]["level"],
                    json!(0.8)
                );
            }
            other => panic!("expected SendManagementRequest, got {other:?}"),
        }
        assert!(s.routines_status.is_none());
        assert!(s.flows.last().expect("created routine").raw_spec.is_some());
    }

    #[test]
    fn scene_choices_recheck_each_device_before_saving() {
        let mut s = connected_state();
        let path = "/home/living/ceiling";
        update(&mut s, Msg::PickSceneSettings);
        assert!(update(&mut s, Msg::SaveSceneEdits).is_empty());
        s.scene_name = TextEdit::new("Evening");
        let choose = |s: &mut State, setting| {
            update(s, Msg::SetSceneSetting(path.to_owned(), setting));
        };
        choose(&mut s, SceneSetting::Power(true));
        choose(&mut s, SceneSetting::Brightness(45));
        choose(&mut s, SceneSetting::Power(false));
        choose(&mut s, SceneSetting::Brightness(75));
        let plan = s.scene_edit_plan().unwrap();
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(plan.entries[0].payload, json!({"on":false}));
        choose(&mut s, SceneSetting::Exclude);
        assert!(update(&mut s, Msg::SaveSceneEdits).is_empty());

        let idx = s.things.iter().position(|thing| thing.primary_path == path).unwrap();
        for schema in ["lock@1", "cover.request@1", "valve@1", "alarm@1", "security_system@1"] {
            s.things[idx].schemas_emitted.push(schema.into());
            choose(&mut s, SceneSetting::Power(true));
            assert!(s.scene_edit_plan().is_err());
            s.things[idx].schemas_emitted.pop();
        }
        choose(&mut s, SceneSetting::Power(true));
        assert!(s.scene_edit_plan().is_ok());
        s.schemas.get_mut("switch@1").unwrap().safety = SafetyClass::Critical;
        assert!(update(&mut s, Msg::SaveSceneEdits).is_empty());
    }

    #[test]
    fn a_picked_scene_sends_only_the_chosen_settings() {
        let mut s = connected_state();
        let path = "/home/living/ceiling";
        update(&mut s, Msg::PickSceneSettings);
        s.scene_name = TextEdit::new("Reading");
        update(&mut s, Msg::SetSceneSetting(path.into(), SceneSetting::Power(true)));
        update(&mut s, Msg::SetSceneSetting(path.into(), SceneSetting::Brightness(35)));
        update(&mut s, Msg::SetSceneSetting("/home/entry/front-lock".into(), SceneSetting::Power(false)));
        let effects = update(&mut s, Msg::SaveSceneEdits);
        let [Effect::SendManagementRequest { body }] = effects.as_slice() else {
            panic!("expected one capture: {:?}", s.routines_status);
        };
        assert_eq!(body.schema, "scene.capture.request@1");
        assert_eq!(body.payload, json!({
            "id":"scene-1", "name":"Reading", "entries":[
                {"target_path":path, "schema":"switch@1", "payload":{"on":true}},
                {"target_path":path, "schema":"brightness@1", "payload":{"level":0.35}}
            ]
        }));
    }

    #[test]
    fn scene_list_capture_and_activate_keep_routines_status_quiet() {
        let mut s = connected_state();
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-scene-list",
                SCENE_LIST_RESPONSE_SCHEMA,
                json!({
                    "ok": true,
                    "scenes": [{
                        "id": "scene-movie-night",
                        "name": "Movie Night",
                        "entries": [{
                            "target_path": "/home/living/ceiling",
                            "schema": "brightness@1",
                            "payload": { "level": 0.2 },
                            "provenance": "human"
                        }],
                        "captured_at": "2026-12-01T19:00:00Z"
                    }]
                }),
            ))),
        );
        assert_eq!(s.scenes.len(), 1);
        assert_eq!(s.scenes[0].id, "scene-movie-night");
        assert_eq!(s.scenes[0].name, "Movie Night");
        assert_eq!(s.scenes[0].entries, 1);
        assert_eq!(
            s.scenes[0].captured_at.as_deref(),
            Some("2026-12-01T19:00:00Z")
        );

        let capture = update(
            &mut s,
            Msg::CaptureScene {
                id: String::new(),
                name: "Goodnight".to_owned(),
            },
        );
        assert_eq!(capture.len(), 1);
        match &capture[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.schema, SCENE_CAPTURE_REQUEST_SCHEMA);
                assert_eq!(body.payload["id"], json!("scene-1"));
                assert_eq!(body.payload["name"], json!("Goodnight"));
            }
            other => panic!("expected SendManagementRequest, got {other:?}"),
        }

        let refresh = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-scene-capture",
                SCENE_CAPTURE_RESPONSE_SCHEMA,
                json!({ "ok": true, "id": "scene-1", "entries": 3, "scenes": 1 }),
            ))),
        );
        assert_eq!(s.routines_status.as_deref(), Some("Saved the scene with 3 devices."));
        assert_eq!(refresh.len(), 1);
        match &refresh[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.schema, SCENE_LIST_REQUEST_SCHEMA);
            }
            other => panic!("expected SendManagementRequest, got {other:?}"),
        }

        let activate = update(
            &mut s,
            Msg::ActivateScene {
                id: "scene-movie-night".to_owned(),
            },
        );
        assert_eq!(activate.len(), 1);
        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(management_event(
                "ev-scene-activate",
                SCENE_ACTIVATE_RESPONSE_SCHEMA,
                json!({
                    "ok": true,
                    "id": "scene-movie-night",
                    "requested": 2,
                    "confirmed": 1,
                    "rejected": 1,
                    "unresolved": 0
                }),
            ))),
        );
        assert_eq!(
            s.routines_status.as_deref(),
            Some("Scene set, but 1 device didn't change. Check it on Home.")
        );
        assert!(s.last_error.is_none());
    }

    #[test]
    fn a_scene_whose_device_did_not_answer_in_time_says_so() {
        let mut s = connected_state();
        let answer = |s: &mut State, n: &str, payload: Value| {
            let _ = update(
                s,
                Msg::EventReceived(Box::new(management_event(n, SCENE_ACTIVATE_RESPONSE_SCHEMA, payload))),
            );
            s.routines_status.clone().unwrap_or_default()
        };
        assert_eq!(
            answer(&mut s, "ev-scene-no-answer", json!({
                "ok": true, "id": "scene-movie-night", "requested": 2, "confirmed": 1,
                "rejected": 0, "unresolved": 0, "no_answer": 1, "not_sent": 0
            })),
            "Scene set, but 1 device didn't answer in time, so it may not have changed. Check it on Home."
        );
        assert_eq!(
            answer(&mut s, "ev-scene-mixed", json!({
                "ok": true, "id": "scene-movie-night", "requested": 5, "confirmed": 1,
                "rejected": 1, "unresolved": 0, "no_answer": 2, "not_sent": 1
            })),
            "Scene set, but 1 device didn't change, 2 didn't answer in time and 1 wasn't reached in \
             time. Check them on Home."
        );
    }

    #[test]
    fn a_scene_says_why_each_setting_was_refused_in_the_hubs_words() {
        let mut s = connected_state();
        let answer = |s: &mut State, n: &str, payload: Value| {
            let _ = update(
                s,
                Msg::EventReceived(Box::new(management_event(n, SCENE_ACTIVATE_RESPONSE_SCHEMA, payload))),
            );
            s.routines_status.clone().unwrap_or_default()
        };
        let lamp = s.device_name("/home/living/lamp");
        let lock = s.device_name("/home/entry/front-door");
        // A reason that names the device is said as the hub says it.
        assert_eq!(
            answer(&mut s, "ev-scene-refused-named", json!({
                "ok": true, "id": "scene-movie-night", "requested": 3, "confirmed": 2,
                "rejected": 1, "unresolved": 0, "refused_paths": ["/home/living/lamp"],
                "refused": [{ "path": "/home/living/lamp",
                              "reason": format!("{lamp} did not take its colour: the device does not take that value") }]
            })),
            format!("Scene set, but {lamp} did not take its colour: the device does not take that value. Check it on Home.")
        );
        // A reason without the device's name follows it.
        assert_eq!(
            answer(&mut s, "ev-scene-refused-two", json!({
                "ok": true, "id": "scene-movie-night", "requested": 4, "confirmed": 1,
                "rejected": 2, "unresolved": 0, "no_answer": 1,
                "refused_paths": ["/home/living/lamp", "/home/entry/front-door"],
                "no_answer_paths": [],
                "refused": [
                    { "path": "/home/living/lamp", "reason": "the device did not answer in time" },
                    { "path": "/home/entry/front-door", "reason": "not allowed for the one who activated the scene" }
                ]
            })),
            format!(
                "Scene set, but {lamp} didn't change: the device did not answer in time; {lock} didn't change: \
                 not allowed for the one who activated the scene and 1 didn't answer in time. Check them on Home."
            )
        );
        // An answer without reasons, from an older hub, still names the devices.
        assert_eq!(
            answer(&mut s, "ev-scene-refused-old", json!({
                "ok": true, "id": "scene-movie-night", "requested": 2, "confirmed": 1,
                "rejected": 1, "unresolved": 0, "refused_paths": ["/home/living/lamp"]
            })),
            format!("Scene set, but {lamp} didn't change. Check it on Home.")
        );
    }

    #[test]
    fn offline_scenes_and_dry_run_send_nothing_and_stay_calm() {
        let mut s = State::default();
        assert!(update(&mut s, Msg::RefreshRoutines).is_empty());
        assert!(
            update(
                &mut s,
                Msg::CaptureScene {
                    id: "scene-movie-night".to_owned(),
                    name: "Movie Night".to_owned(),
                }
            )
            .is_empty()
        );
        assert!(
            update(
                &mut s,
                Msg::ActivateScene {
                    id: "scene-movie-night".to_owned()
                }
            )
            .is_empty()
        );
        assert!(s.scenes.is_empty());
        assert!(s.routines_status.is_some());
        assert!(s.last_error.is_none());
    }

    #[test]
    fn causal_chain_follows_caused_by_edges_only() {
        let mut s = State::default();
        let mut branch = s.events.back().expect("last").clone();
        branch.id = "0196a1c2-9999-7000-8000-000000009999".to_owned();
        branch.causality.caused_by = Some("0196a1c2-0001-7000-8000-00000000b010".to_owned());
        s.events.push_back(branch);

        let chain = s.causal_chain("0196a1c2-0003-7000-8000-00000000b012");
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].schema, "webhook.inbound@1");
        assert_eq!(chain[1].schema, "lock@1");
        assert_eq!(chain[2].schema, "grant.ask@1");
    }

    #[test]
    fn blind_approval_without_request_payload_cannot_be_approved() {
        let mut s = State::default();
        s.approvals[0].payload = None;
        let id = s.approvals[0].ask.approval_id.clone();
        let effects = update(
            &mut s,
            Msg::DecideApproval {
                approval_id: id.clone(),
                approved: true,
            },
        );
        assert!(effects.is_empty());
        assert!(s.approvals.iter().any(|a| a.ask.approval_id == id));
        assert!(s.last_error.is_some());
    }

    #[test]
    fn rooms_list_and_filter_work_for_home_and_requests() {
        let mut s = State::default();
        let rooms = s.rooms();
        assert!(rooms.iter().any(|r| r.label == "Living" && r.count == 3));
        assert!(rooms.iter().any(|r| r.label == "Entry" && r.count == 2));
        let _ = update(&mut s, Msg::SelectRoom(Some("/home/entry".to_owned())));
        let groups = s.grouped_things();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].1.len(), 2);
        assert_eq!(s.filtered_approvals().len(), 1);
    }
}
