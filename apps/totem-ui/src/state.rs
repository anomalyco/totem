//! Pure functional state machine for `totem-ui`.
//!
//! `update(&mut State, Msg) -> Vec<Effect>` contains zero I/O or rendering calls so the exact
//! same transitions run natively, on `wasm32`, and in headless unit tests.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use rune::{AppHandle, ColorScheme, TextEdit, Tx};
use serde_json::{Value, json};

use crate::client::{ConnectionConfig, ServerSnapshot, run_effects};
use crate::fixtures::build_preview_bundle;
use crate::protocol::{
    ApprovalDecisionRequest, Causality, Event, EventKind, FLOW_LIST_REQUEST_SCHEMA,
    FLOW_LIST_RESPONSE_SCHEMA, FLOW_MANAGEMENT_PATH, FLOW_REMOVE_REQUEST_SCHEMA,
    FLOW_REMOVE_RESPONSE_SCHEMA, FLOW_SIMULATE_REQUEST_SCHEMA, FLOW_SIMULATE_RESPONSE_SCHEMA,
    FLOW_UPSERT_REQUEST_SCHEMA, FLOW_UPSERT_RESPONSE_SCHEMA, Grant, GrantApprovalPayload,
    GrantAskPayload, MAX_DRY_RUN_EVENTS, Origin, Provenance, SCENE_ACTIVATE_REQUEST_SCHEMA,
    SCENE_ACTIVATE_RESPONSE_SCHEMA, SCENE_CAPTURE_REQUEST_SCHEMA, SCENE_CAPTURE_RESPONSE_SCHEMA,
    SCENE_LIST_REQUEST_SCHEMA, SCENE_LIST_RESPONSE_SCHEMA, SafetyClass, SchemaDescriptor,
    StreamControl, SubmitRequestBody, ThingId, ThingRecord, human_schema_label,
    is_management_traffic,
};

/// Default request deadline for `POST /v1/requests`.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;
/// Maximum retained events kept in the in-memory live stream ring buffer.
pub const MAX_EVENTS: usize = 500;
/// Maximum number of emit actions described in a routine's plain-English action summary.
const MAX_DESCRIBED_ACTIONS: usize = 3;
/// Status shown when a routine could only be kept on this computer.
const LOCAL_ONLY_STATUS: &str = "Saved on this computer only — no matching live thing yet";
/// Thermostat setpoint bounds and step increment in degrees Celsius.
pub const THERMOSTAT_MIN_C: f64 = 10.0;
pub const THERMOSTAT_MAX_C: f64 = 30.0;
pub const THERMOSTAT_STEP_C: f64 = 0.5;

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
            Self::Requests => "Requests",
            Self::Timeline => "Timeline",
            Self::Routines => "Routines",
            Self::System => "System",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Home => "nav-home",
            Self::Requests => "nav-requests",
            Self::Timeline => "nav-timeline",
            Self::Routines => "nav-routines",
            Self::System => "nav-system",
        }
    }
}

/// Sub-tabs inside the System view (where technical Paths, Schemas, Adapters, and Grants live).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SystemTab {
    #[default]
    Adapters,
    Paths,
    Grants,
}

impl SystemTab {
    pub const ALL: [SystemTab; 3] = [SystemTab::Adapters, SystemTab::Paths, SystemTab::Grants];

    pub fn label(self) -> &'static str {
        match self {
            Self::Adapters => "Adapters",
            Self::Paths => "Paths & Schemas",
            Self::Grants => "Grants",
        }
    }
}

/// Live connection state against `/v1/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionStatus {
    Connecting,
    Connected {
        bus_id: String,
        principal: String,
        grant_epoch: u64,
    },
    Offline {
        preview: bool,
        reason: Option<String>,
    },
}

impl ConnectionStatus {
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Connecting => "Connecting",
            Self::Connected { .. } => "Connected",
            Self::Offline { preview: true, .. } => "Preview mode",
            Self::Offline { preview: false, .. } => "Offline",
        }
    }
}

/// Sub-tabs inside the Routines view (routine list, captured scenes, and dry-run).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RoutinesTab {
    #[default]
    Routines,
    Scenes,
    DryRun,
}

impl RoutinesTab {
    pub const ALL: [RoutinesTab; 3] = [
        RoutinesTab::Routines,
        RoutinesTab::Scenes,
        RoutinesTab::DryRun,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Routines => "Routines",
            Self::Scenes => "Scenes",
            Self::DryRun => "Dry-run",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Routines => "routines-tab-routines",
            Self::Scenes => "routines-tab-scenes",
            Self::DryRun => "routines-tab-dryrun",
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
            Self::Activity => "Activity",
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
}

/// Pending human approval (`grant.ask@1`) enriched with plain-English headline and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApproval {
    pub ask: GrantAskPayload,
    pub provenance: Provenance,
    /// `None` when the originating request event was not observed; Allow stays disabled.
    pub payload: Option<Value>,
    pub headline: String,
    pub submitting: bool,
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

/// Trigger type supported by the visual Routine builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerKind {
    Sunset,
    TimeOfDay,
    Motion,
    VacantFor,
}

impl TriggerKind {
    pub const ALL: [TriggerKind; 4] = [
        Self::Sunset,
        Self::TimeOfDay,
        Self::Motion,
        Self::VacantFor,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Sunset => "Sunset",
            Self::TimeOfDay => "Time of day",
            Self::Motion => "Motion",
            Self::VacantFor => "When vacant",
        }
    }
}

/// Action type supported by the visual Routine builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Light,
    Lock,
    Cover,
    Notify,
}

impl ActionKind {
    pub const ALL: [ActionKind; 4] = [Self::Light, Self::Lock, Self::Cover, Self::Notify];

    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Light",
            Self::Lock => "Lock",
            Self::Cover => "Cover",
            Self::Notify => "Notify",
        }
    }
}

/// Structured trigger + action recipe edited in the visual Routine builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutineSpec {
    pub trigger_kind: TriggerKind,
    pub sunset_offset_min: i16,
    pub time_hour: u8,
    pub time_minute: u8,
    pub room: String,
    pub vacant_minutes: u16,
    pub action_kind: ActionKind,
    pub target: String,
    pub turn_on: bool,
    pub brightness_pct: u8,
    pub notify_message: String,
}

impl Default for RoutineSpec {
    fn default() -> Self {
        Self {
            trigger_kind: TriggerKind::VacantFor,
            sunset_offset_min: 0,
            time_hour: 22,
            time_minute: 0,
            room: "Garage".to_owned(),
            vacant_minutes: 5,
            action_kind: ActionKind::Light,
            target: "Garage Lights".to_owned(),
            turn_on: false,
            brightness_pct: 80,
            notify_message: "Front door was left unlocked".to_owned(),
        }
    }
}

impl RoutineSpec {
    /// Short trigger clause for routine rows and summaries.
    pub fn trigger_summary(&self) -> String {
        match self.trigger_kind {
            TriggerKind::Sunset => match self.sunset_offset_min {
                0 => "At sunset".to_owned(),
                n if n < 0 => format!("{} min before sunset", -n),
                n => format!("{n} min after sunset"),
            },
            TriggerKind::TimeOfDay => {
                format!("Every day at {}", format_time_12h(self.time_hour, self.time_minute))
            }
            TriggerKind::Motion => format!("Motion in {}", self.room),
            TriggerKind::VacantFor => format!("{} vacant for {} min", self.room, self.vacant_minutes),
        }
    }

    /// Short action clause for routine rows and summaries.
    pub fn action_summary(&self) -> String {
        match self.action_kind {
            ActionKind::Light => {
                if self.turn_on {
                    if self.brightness_pct >= 100 {
                        format!("Turn on {}", self.target)
                    } else {
                        format!("Turn on {} to {}%", self.target, self.brightness_pct)
                    }
                } else {
                    format!("Turn off {}", self.target)
                }
            }
            ActionKind::Lock => {
                if self.turn_on {
                    format!("Lock {}", self.target)
                } else {
                    format!("Ask to unlock {}", self.target)
                }
            }
            ActionKind::Cover => {
                if self.turn_on {
                    format!("Ask to open {}", self.target)
                } else {
                    format!("Close {}", self.target)
                }
            }
            ActionKind::Notify => {
                let msg = self.notify_message.trim();
                if msg.is_empty() {
                    "Send notification".to_owned()
                } else {
                    format!("Notify \"{msg}\"")
                }
            }
        }
    }

    /// Complete natural-language preview sentence rendered inside the step builder.
    pub fn preview_sentence(&self) -> String {
        let when = match self.trigger_kind {
            TriggerKind::Sunset => match self.sunset_offset_min {
                0 => "At sunset".to_owned(),
                n if n < 0 => format!("{} minutes before sunset", -n),
                n => format!("{n} minutes after sunset"),
            },
            TriggerKind::TimeOfDay => {
                format!("Every day at {}", format_time_12h(self.time_hour, self.time_minute))
            }
            TriggerKind::Motion => format!("When motion is detected in {}", self.room),
            TriggerKind::VacantFor => {
                format!("When {} is vacant for {} min", self.room, self.vacant_minutes)
            }
        };
        let then = lowercase_first(&self.action_summary());
        format!("{when}, {then}.")
    }

    /// Auto-suggested routine title when the user leaves the name blank.
    pub fn suggested_name(&self) -> String {
        match (self.trigger_kind, self.action_kind) {
            (TriggerKind::Sunset, ActionKind::Light) if self.turn_on => {
                format!("{} at sunset", self.target)
            }
            (TriggerKind::TimeOfDay, ActionKind::Light) if !self.turn_on => {
                format!(
                    "{} off at {}",
                    self.target,
                    format_time_12h(self.time_hour, self.time_minute)
                )
            }
            (TriggerKind::Motion, ActionKind::Light) if self.turn_on => {
                format!("{} on motion", self.target)
            }
            (TriggerKind::VacantFor, ActionKind::Light) if !self.turn_on => {
                format!("{} off after {} min vacant", self.target, self.vacant_minutes)
            }
            _ => format!("{} · {}", self.target, self.trigger_kind.label()),
        }
    }
}

/// Interactive Routine builder panel state.
pub struct RoutineBuilderState {
    pub open: bool,
    pub editing_id: Option<String>,
    pub name: TextEdit,
    pub notify_text: TextEdit,
    pub spec: RoutineSpec,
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
            spec,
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

/// Dry-run sub-view state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DryRunState {
    pub selected_flow_id: Option<String>,
    pub running: bool,
    pub report: Option<DryRunReport>,
    pub error: Option<String>,
}

/// Discovered local network bridge kind for guided onboarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryKind {
    PhilipsHue,
    LutronCaseta,
    HomeKit,
    HomeAssistant,
}

/// Local bridge discovered on the user's network in System -> Adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredBridge {
    pub id: String,
    pub kind: DiscoveryKind,
    pub name: String,
    pub protocol: String,
    pub detail: String,
    pub adapter_name: String,
    pub configured: bool,
    pub read_only_mirror: bool,
}

/// Modal setup state for guided local bridge onboarding.
pub struct SetupModalState {
    pub bridge_id: Option<String>,
    pub host_input: TextEdit,
    pub token_input: TextEdit,
    pub pairing_code: TextEdit,
    pub read_only_mirror: bool,
}

impl Default for SetupModalState {
    fn default() -> Self {
        Self {
            bridge_id: None,
            host_input: TextEdit::new("http://homeassistant.local:8123"),
            token_input: TextEdit::new(""),
            pairing_code: TextEdit::new(""),
            read_only_mirror: true,
        }
    }
}

impl SetupModalState {
    /// Returns whether the required fields for `bridge` are present to proceed with setup.
    pub fn can_submit(&self, bridge: &DiscoveredBridge) -> bool {
        match bridge.kind {
            DiscoveryKind::HomeAssistant => {
                !self.host_input.text.trim().is_empty() && !self.token_input.text.trim().is_empty()
            }
            DiscoveryKind::HomeKit => !self.pairing_code.text.trim().is_empty(),
            DiscoveryKind::PhilipsHue | DiscoveryKind::LutronCaseta => true,
        }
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

/// Configured Home / Totem hub profile shown in the sidebar Home Switcher.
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

/// One room entry in the left-rail ROOMS list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomNode {
    pub prefix: String,
    pub label: String,
    pub count: usize,
}

/// Side effects emitted by [`update`] and executed by the platform transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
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
}

/// Messages driving every state transition in `totem-ui`.
#[derive(Debug, Clone)]
pub enum Msg {
    SelectSection(Section),
    SelectRoom(Option<String>),
    SetHomeLayout(HomeLayout),
    SelectSystemTab(SystemTab),
    ToggleColorScheme,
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
    SelectDryRunFlow(String),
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
    SetRoutineActionKind(ActionKind),
    SetRoutineTarget(String),
    SetRoutineTurnOn(bool),
    SetRoutineBrightness(u8),
    SaveRoutine,
    DeleteRoutine(String),
    // Guided device discovery & setup sheet
    OpenDeviceSetup(String),
    CloseDeviceSetup,
    ToggleSetupReadOnlyMirror,
    CompleteDeviceSetup,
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
    ApprovalConfirmed {
        approval_id: String,
        approved: bool,
    },
    TransportOffline(String),
    RequestFailed {
        message: String,
        rollback: Option<OptimisticRollback>,
        approval_id: Option<String>,
    },
}

/// Complete UI application state.
pub struct State {
    pub config: ConnectionConfig,
    pub app_handle: Option<AppHandle<State>>,
    pub color_scheme: ColorScheme,
    pub section: Section,
    pub home_layout: HomeLayout,
    pub system_tab: SystemTab,
    pub selected_room: Option<String>,
    pub connection: ConnectionStatus,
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
    pub things: Vec<ThingRecord>,
    pub schemas: BTreeMap<String, SchemaDescriptor>,
    /// Latest retained/observed payload per `(path, schema)`.
    pub values: BTreeMap<(String, String), Value>,
    pub events: VecDeque<Event>,
    pub approvals: Vec<PendingApproval>,
    pub resolved_approvals: Vec<ResolvedApproval>,
    pub grants: Vec<Grant>,
    pub flows: Vec<FlowSummary>,
    pub adapters: Vec<AdapterSummary>,
    pub discovered: Vec<DiscoveredBridge>,
    pub setup_modal: SetupModalState,
    pub routine_builder: RoutineBuilderState,
    pub next_flow_seq: u64,
    /// Active Routines sub-view.
    pub routines_tab: RoutinesTab,
    /// Captured scenes reported by the hub.
    pub scenes: Vec<SceneSummary>,
    /// Dry-run sub-view state.
    pub dry_run: DryRunState,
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
    pub add_home_open: bool,
    pub add_home_name: TextEdit,
    pub add_home_url: TextEdit,
    pub add_home_token: TextEdit,
    pub next_home_seq: u64,
    pub timeline_lag_note: Option<String>,
    pub last_error: Option<String>,
    pub preview_mode: bool,
}

impl Default for State {
    fn default() -> Self {
        Self::new_preview(ConnectionConfig::default())
    }
}

impl State {
    /// Creates a live-ready state preloaded with deterministic offline preview until `/v1/*` answers.
    pub fn new(config: ConnectionConfig, app_handle: Option<AppHandle<State>>) -> Self {
        let mut s = Self::new_preview(config);
        s.app_handle = app_handle;
        s
    }

    /// Creates deterministic offline preview state used for headless snaps and offline startup.
    pub fn new_preview(config: ConnectionConfig) -> Self {
        let bundle = build_preview_bundle();
        let default_home = HomeProfile {
            id: "home-primary".to_owned(),
            name: "Home".to_owned(),
            url: config.base_url.clone(),
            token: config.token.clone(),
        };
        Self {
            config,
            app_handle: None,
            color_scheme: ColorScheme::Dark,
            section: Section::Home,
            home_layout: HomeLayout::Grid,
            system_tab: SystemTab::Adapters,
            selected_room: None,
            connection: ConnectionStatus::Offline {
                preview: true,
                reason: None,
            },
            thing_search: TextEdit::new(""),
            event_search: TextEdit::new(""),
            event_filter: EventFilter::All,
            selected_event_id: None,
            timeline_frozen_head_id: None,
            inspector_raw_json_open: false,
            expanded_request_traces: BTreeSet::new(),
            cover_drag: BTreeMap::new(),
            drag_origin: BTreeMap::new(),
            things: bundle.things,
            schemas: bundle.schemas,
            values: bundle.values,
            events: bundle.events.into_iter().collect(),
            approvals: bundle.approvals,
            resolved_approvals: Vec::new(),
            grants: bundle.grants,
            flows: bundle.flows,
            adapters: bundle.adapters,
            discovered: bundle.discovered,
            setup_modal: SetupModalState::default(),
            routine_builder: RoutineBuilderState::default(),
            next_flow_seq: 1,
            routines_tab: RoutinesTab::Routines,
            scenes: Vec::new(),
            dry_run: DryRunState::default(),
            routines_status: None,
            routines_live: false,
            flow_rollback: BTreeMap::new(),
            flow_removed: BTreeMap::new(),
            next_scene_seq: 1,
            homes: vec![default_home],
            active_home_id: "home-primary".to_owned(),
            home_switcher_open: false,
            add_home_open: false,
            add_home_name: TextEdit::new(""),
            add_home_url: TextEdit::new(""),
            add_home_token: TextEdit::new(""),
            next_home_seq: 2,
            timeline_lag_note: None,
            last_error: None,
            preview_mode: true,
        }
    }

    /// Returns the display name of the currently selected Home profile.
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
        matches!(schema, "lock@1" | "cover@1")
    }

    /// Looks up the latest payload for `(path, schema)`.
    pub fn latest_value(&self, path: &str, schema: &str) -> Option<&Value> {
        self.values.get(&(path.to_owned(), schema.to_owned()))
    }

    /// Builds the clean human ROOMS list for the left rail (excluding system/adapter/utility paths).
    pub fn rooms(&self) -> Vec<RoomNode> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for thing in &self.things {
            if !is_home_thing(thing) {
                continue;
            }
            let prefix = parent_prefix(&thing.primary_path);
            *counts.entry(prefix).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(prefix, count)| RoomNode {
                label: human_room_name(&prefix),
                prefix,
                count,
            })
            .collect()
    }

    /// Count of consumer household Things displayed in Home.
    pub fn home_things_count(&self) -> usize {
        self.things.iter().filter(|t| is_home_thing(t)).count()
    }

    /// Returns Things filtered by active room and search query, grouped by room prefix.
    pub fn grouped_things(&self) -> Vec<(String, Vec<&ThingRecord>)> {
        let query = self.thing_search.text.trim().to_ascii_lowercase();
        let mut groups: BTreeMap<String, Vec<&ThingRecord>> = BTreeMap::new();
        for thing in &self.things {
            if !is_home_thing(thing) {
                continue;
            }
            if let Some(room_prefix) = &self.selected_room
                && !path_matches_prefix(&thing.primary_path, room_prefix)
            {
                continue;
            }
            if !query.is_empty() {
                let name_hit = human_thing_name(&thing.primary_path)
                    .to_ascii_lowercase()
                    .contains(&query);
                let room_hit = human_room_name(&parent_prefix(&thing.primary_path))
                    .to_ascii_lowercase()
                    .contains(&query);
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
            let group = parent_prefix(&thing.primary_path);
            groups.entry(group).or_default().push(thing);
        }
        groups.into_iter().collect()
    }

    /// Returns pending approvals filtered by active room.
    pub fn filtered_approvals(&self) -> Vec<&PendingApproval> {
        self.approvals
            .iter()
            .filter(|a| {
                self.selected_room
                    .as_deref()
                    .is_none_or(|p| path_matches_prefix(&a.ask.path, p))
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
                if let Some(room_prefix) = &self.selected_room
                    && !path_matches_prefix(&ev.path, room_prefix)
                {
                    return false;
                }
                match self.event_filter {
                    EventFilter::All => true,
                    EventFilter::Activity => {
                        !ev.schema.starts_with("grant.")
                            && !matches!(ev.kind, EventKind::Rejection { .. })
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
                let headline = human_event_headline(ev).to_ascii_lowercase();
                let room = human_room_name(&parent_prefix(&ev.path)).to_ascii_lowercase();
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
}

/// Pure state transition function: mutates `state` and returns any transport [`Effect`]s to run.
pub fn update(state: &mut State, msg: Msg) -> Vec<Effect> {
    match msg {
        Msg::SelectSection(sec) => {
            state.section = sec;
            if sec != Section::Timeline {
                state.selected_event_id = None;
            }
            Vec::new()
        }
        Msg::SelectRoom(room) => {
            state.selected_room = room;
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
            Vec::new()
        }
        Msg::ToggleColorScheme => {
            state.color_scheme = match state.color_scheme {
                ColorScheme::Dark => ColorScheme::Light,
                ColorScheme::Light | ColorScheme::System => ColorScheme::Dark,
            };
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
            state.last_error = None;
            state.connection = ConnectionStatus::Connecting;
            vec![Effect::Bootstrap]
        }
        Msg::ToggleSwitch { path, on } => {
            if !state.preview_mode && !state.connection.is_connected() {
                state.last_error = Some("Offline — unable to update device".to_owned());
                return Vec::new();
            }
            let target_schema = state
                .things
                .iter()
                .find(|t| t.primary_path == path)
                .map(|t| {
                    if t.schemas_accepted
                        .iter()
                        .any(|s| s == "outlet@1" || s == "outlet.request@1")
                    {
                        "outlet@1"
                    } else if t
                        .schemas_accepted
                        .iter()
                        .any(|s| s == "fan@1" || s == "fan.request@1")
                    {
                        "fan@1"
                    } else {
                        "switch@1"
                    }
                })
                .unwrap_or("switch@1");
            let payload = json!({ "on": on });
            let key = (path.clone(), target_schema.to_owned());
            let previous = state.values.insert(key, payload.clone());
            if state.connection.is_connected() {
                vec![Effect::SendRequest {
                    body: SubmitRequestBody {
                        path: path.clone(),
                        schema: target_schema.to_owned(),
                        payload,
                        deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                        caused_by: None,
                    },
                    rollback: Some(OptimisticRollback {
                        path,
                        schema: target_schema.to_owned(),
                        previous,
                    }),
                }]
            } else {
                push_local_preview_event(state, &path, target_schema, payload);
                Vec::new()
            }
        }
        Msg::SetDimmer {
            path,
            level,
            commit,
        } => {
            if !state.preview_mode && !state.connection.is_connected() {
                if commit {
                    state.last_error = Some("Offline — unable to update light".to_owned());
                }
                return Vec::new();
            }
            let clamped = (f64::from(level.clamp(0.0, 1.0)) * 100.0).round() / 100.0;
            let is_on = clamped > 0.0;
            let bright_key = (path.clone(), "brightness@1".to_owned());
            let switch_key = (path.clone(), "switch@1".to_owned());

            // Stash pre-drag originals once per drag so rollback restores the true prior value.
            state
                .drag_origin
                .entry(bright_key.clone())
                .or_insert_with(|| state.values.get(&bright_key).cloned());
            state
                .drag_origin
                .entry(switch_key.clone())
                .or_insert_with(|| state.values.get(&switch_key).cloned());

            let bright_payload = json!({ "level": clamped });
            let switch_payload = json!({ "on": is_on });

            // Leave brightness@1 untouched when turning off so a later switch-on keeps last level.
            if is_on {
                state.values.insert(bright_key.clone(), bright_payload.clone());
            }
            state.values.insert(switch_key.clone(), switch_payload.clone());

            if commit {
                let prev_bright = state.drag_origin.remove(&bright_key).flatten();
                let prev_switch = state.drag_origin.remove(&switch_key).flatten();
                if state.connection.is_connected() {
                    // When dimming on (level > 0), send ONLY brightness@1 — never send a parallel
                    // switch@1 { on: true }, which causes dimmers (e.g. Insteon via HA) to revert
                    // to their hardware default preset level.
                    if is_on {
                        return vec![Effect::SendRequest {
                            body: SubmitRequestBody {
                                path: path.clone(),
                                schema: "brightness@1".to_owned(),
                                payload: bright_payload,
                                deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                                caused_by: None,
                            },
                            rollback: Some(OptimisticRollback {
                                path,
                                schema: "brightness@1".to_owned(),
                                previous: prev_bright,
                            }),
                        }];
                    }
                    return vec![Effect::SendRequest {
                        body: SubmitRequestBody {
                            path: path.clone(),
                            schema: "switch@1".to_owned(),
                            payload: switch_payload,
                            deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                            caused_by: None,
                        },
                        rollback: Some(OptimisticRollback {
                            path,
                            schema: "switch@1".to_owned(),
                            previous: prev_switch,
                        }),
                    }];
                }
                if is_on {
                    push_local_preview_event(state, &path, "brightness@1", bright_payload);
                } else {
                    push_local_preview_event(state, &path, "switch@1", switch_payload);
                }
            }
            Vec::new()
        }
        Msg::StepThermostat { path, delta_c } => {
            if !state.preview_mode && !state.connection.is_connected() {
                state.last_error = Some("Offline — unable to update thermostat".to_owned());
                return Vec::new();
            }
            let key = (path.clone(), "thermostat@1".to_owned());
            let previous = state.values.get(&key).cloned();
            let current_target = previous
                .as_ref()
                .and_then(|v| v.get("target_celsius"))
                .and_then(Value::as_f64)
                .unwrap_or(21.0);
            let updated_target =
                ((current_target + delta_c).clamp(THERMOSTAT_MIN_C, THERMOSTAT_MAX_C) * 2.0)
                    .round()
                    / 2.0;
            let mut next = previous.clone().unwrap_or_else(|| json!({}));
            if let Some(obj) = next.as_object_mut() {
                obj.insert("target_celsius".to_owned(), json!(updated_target));
            }
            state.values.insert(key, next);
            let req_payload = json!({ "target_celsius": updated_target });
            if state.connection.is_connected() {
                vec![Effect::SendRequest {
                    body: SubmitRequestBody {
                        path: path.clone(),
                        schema: "thermostat@1".to_owned(),
                        payload: req_payload,
                        deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                        caused_by: None,
                    },
                    rollback: Some(OptimisticRollback {
                        path,
                        schema: "thermostat@1".to_owned(),
                        previous,
                    }),
                }]
            } else {
                push_local_preview_event(state, &path, "thermostat@1", req_payload);
                Vec::new()
            }
        }
        Msg::RequestLock { path, locked } => {
            if !state.preview_mode && !state.connection.is_connected() {
                state.last_error = Some("Offline — unable to update lock".to_owned());
                return Vec::new();
            }
            let payload = json!({ "locked": locked });
            if state.connection.is_connected() {
                vec![Effect::SendRequest {
                    body: SubmitRequestBody {
                        path,
                        schema: "lock@1".to_owned(),
                        payload,
                        deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                        caused_by: None,
                    },
                    rollback: None,
                }]
            } else {
                state
                    .values
                    .insert((path.clone(), "lock@1".to_owned()), payload.clone());
                push_local_preview_event(state, &path, "lock@1", payload);
                Vec::new()
            }
        }
        Msg::SetCoverPosition {
            path,
            position,
            commit,
        } => {
            if !state.preview_mode && !state.connection.is_connected() {
                if commit {
                    state.last_error = Some("Offline — unable to move door".to_owned());
                }
                return Vec::new();
            }
            let clamped = (f64::from(position.clamp(0.0, 1.0)) * 100.0).round() / 100.0;
            if commit {
                state.cover_drag.remove(&path);
            } else {
                state.cover_drag.insert(path.clone(), clamped as f32);
            }
            let is_blind = state.things.iter().any(|t| {
                t.primary_path == path
                    && t.schemas_accepted
                        .iter()
                        .any(|s| s == "blind@1" || s == "blind.request@1")
            });
            let (target_schema, req_payload) = if is_blind {
                ("blind@1", json!({ "target_position": (clamped * 100.0).round() as u8 }))
            } else {
                ("cover@1", json!({ "position": clamped }))
            };
            let label = if clamped <= 0.01 { "closed" } else { "open" };
            if !state.connection.is_connected() {
                state.values.insert(
                    (path.clone(), target_schema.to_owned()),
                    json!({ "position": clamped, "state": label }),
                );
                if commit {
                    push_local_preview_event(state, &path, target_schema, req_payload);
                }
                return Vec::new();
            }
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
                    "Cannot allow without the originating request payload (blind approval blocked)"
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
                            "Allowed via Totem".to_owned()
                        } else {
                            "Dismissed via Totem".to_owned()
                        }),
                    },
                }];
            }
            if !state.preview_mode {
                state.last_error = Some("Offline — unable to send decision".to_owned());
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
                    room: human_room_name(&parent_prefix(&item.ask.path)),
                    approved,
                    decided_at: "Just now".to_owned(),
                },
            );
            Vec::new()
        }
        Msg::ToggleFlow { flow_id } => {
            let Some(pos) = state.flows.iter().position(|f| f.id == flow_id) else {
                return Vec::new();
            };
            let previous = state.flows[pos].active;
            state.flows[pos].active = !previous;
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
            if !state.connection.is_connected() {
                state.routines_status = Some("Connect to a hub to capture a scene".to_owned());
                return Vec::new();
            }
            let scene_id = if id.trim().is_empty() {
                // Pick the first free `scene-<n>` id so a fresh session (or a second
                // client) never silently overwrites a Scene that already exists on the hub.
                let taken: std::collections::HashSet<&str> = state
                    .scenes
                    .iter()
                    .map(|scene| scene.id.as_str())
                    .collect();
                let mut seq = state.next_scene_seq.max(1);
                let mut candidate = format!("scene-{seq}");
                while taken.contains(candidate.as_str()) {
                    seq = seq.saturating_add(1);
                    candidate = format!("scene-{seq}");
                }
                state.next_scene_seq = seq.saturating_add(1);
                candidate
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
            vec![management_effect(
                SCENE_ACTIVATE_REQUEST_SCHEMA,
                json!({ "id": scene_id }),
            )]
        }
        Msg::SelectDryRunFlow(flow_id) => {
            state.dry_run.selected_flow_id = Some(flow_id);
            Vec::new()
        }
        Msg::ClearDryRun => {
            state.dry_run.report = None;
            state.dry_run.error = None;
            state.dry_run.running = false;
            Vec::new()
        }
        Msg::RunDryRun => {
            if !state.connection.is_connected() {
                state.dry_run.running = false;
                state.dry_run.error = Some("Connect to a hub to dry-run a routine".to_owned());
                return Vec::new();
            }
            let selected = state
                .dry_run
                .selected_flow_id
                .clone()
                .or_else(|| state.flows.first().map(|f| f.id.clone()));
            let Some(flow_id) = selected else {
                state.dry_run.running = false;
                state.dry_run.error = Some("Add a routine first".to_owned());
                return Vec::new();
            };
            state.dry_run.selected_flow_id = Some(flow_id.clone());
            let Some(flow) = state.flows.iter().find(|f| f.id == flow_id) else {
                state.dry_run.running = false;
                state.dry_run.error = Some("That routine is no longer available".to_owned());
                return Vec::new();
            };
            let raw_spec = flow.raw_spec.clone();
            let routine_spec = flow.spec.clone();
            let spec_json = match raw_spec {
                Some(raw) => Some(raw),
                None => routine_spec
                    .as_ref()
                    .and_then(|spec| synthesise_flow_spec(state, spec, &flow_id)),
            };
            let Some(spec_json) = spec_json else {
                state.dry_run.running = false;
                state.dry_run.error = Some("This routine cannot be dry-run yet".to_owned());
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
            state.dry_run.running = true;
            state.dry_run.report = None;
            state.dry_run.error = None;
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
            state.dry_run.running = false;
            Vec::new()
        }
        Msg::OpenNewRoutine => {
            let spec = RoutineSpec {
                trigger_kind: TriggerKind::Sunset,
                sunset_offset_min: 0,
                time_hour: 22,
                time_minute: 0,
                room: "Garage".to_owned(),
                vacant_minutes: 5,
                action_kind: ActionKind::Light,
                target: "Exterior Lights".to_owned(),
                turn_on: true,
                brightness_pct: 80,
                notify_message: "Front door left unlocked".to_owned(),
            };
            state.routine_builder.open = true;
            state.routine_builder.editing_id = None;
            state.routine_builder.name = TextEdit::new("");
            state.routine_builder.notify_text = TextEdit::new(&spec.notify_message);
            state.routine_builder.spec = spec;
            Vec::new()
        }
        Msg::EditRoutine(flow_id) => {
            if let Some(flow) = state.flows.iter().find(|f| f.id == flow_id) {
                let spec = flow.spec.clone().unwrap_or_default();
                state.routine_builder.open = true;
                state.routine_builder.editing_id = Some(flow.id.clone());
                state.routine_builder.name = TextEdit::new(&flow.name);
                state.routine_builder.notify_text = TextEdit::new(&spec.notify_message);
                state.routine_builder.spec = spec;
            }
            Vec::new()
        }
        Msg::CloseRoutineBuilder => {
            state.routine_builder.open = false;
            state.routine_builder.editing_id = None;
            Vec::new()
        }
        Msg::SetRoutineTriggerKind(kind) => {
            state.routine_builder.spec.trigger_kind = kind;
            Vec::new()
        }
        Msg::StepRoutineSunsetOffset(delta) => {
            state.routine_builder.spec.sunset_offset_min =
                (state.routine_builder.spec.sunset_offset_min + delta).clamp(-60, 60);
            Vec::new()
        }
        Msg::StepRoutineTime { delta_minutes } => {
            let total = i32::from(state.routine_builder.spec.time_hour) * 60
                + i32::from(state.routine_builder.spec.time_minute)
                + i32::from(delta_minutes);
            let wrapped = total.rem_euclid(24 * 60);
            state.routine_builder.spec.time_hour = (wrapped / 60) as u8;
            state.routine_builder.spec.time_minute = (wrapped % 60) as u8;
            Vec::new()
        }
        Msg::SetRoutineRoom(room) => {
            state.routine_builder.spec.room = room;
            Vec::new()
        }
        Msg::StepRoutineVacantMinutes(delta) => {
            let next = i32::from(state.routine_builder.spec.vacant_minutes) + i32::from(delta);
            state.routine_builder.spec.vacant_minutes = next.clamp(1, 120) as u16;
            Vec::new()
        }
        Msg::SetRoutineActionKind(kind) => {
            if state.routine_builder.spec.action_kind == kind {
                return Vec::new();
            }
            state.routine_builder.spec.action_kind = kind;
            state.routine_builder.spec.target = match kind {
                ActionKind::Light => state
                    .things
                    .iter()
                    .find(|t| {
                        t.schemas_accepted
                            .iter()
                            .any(|sc| sc == "brightness@1" || sc == "switch@1")
                    })
                    .map(|t| {
                        format!(
                            "{} {}",
                            human_room_name(&parent_prefix(&t.primary_path)),
                            human_thing_name(&t.primary_path)
                        )
                    })
                    .unwrap_or_else(|| "Exterior Lights".to_owned()),
                ActionKind::Lock => state
                    .things
                    .iter()
                    .find(|t| t.schemas_accepted.iter().any(|sc| sc == "lock@1"))
                    .map(|t| human_thing_name(&t.primary_path))
                    .unwrap_or_else(|| "Front Lock".to_owned()),
                ActionKind::Cover => state
                    .things
                    .iter()
                    .find(|t| t.schemas_accepted.iter().any(|sc| sc == "cover@1"))
                    .map(|t| human_thing_name(&t.primary_path))
                    .unwrap_or_else(|| "Main Door".to_owned()),
                ActionKind::Notify => "Household".to_owned(),
            };
            state.routine_builder.spec.turn_on = matches!(kind, ActionKind::Light | ActionKind::Lock);
            Vec::new()
        }
        Msg::SetRoutineTarget(target) => {
            state.routine_builder.spec.target = target;
            Vec::new()
        }
        Msg::SetRoutineTurnOn(turn_on) => {
            state.routine_builder.spec.turn_on = turn_on;
            Vec::new()
        }
        Msg::SetRoutineBrightness(pct) => {
            state.routine_builder.spec.brightness_pct = pct.clamp(10, 100);
            state.routine_builder.spec.turn_on = true;
            Vec::new()
        }
        Msg::SaveRoutine => {
            state.routine_builder.spec.notify_message =
                state.routine_builder.notify_text.text.trim().to_owned();
            let spec = state.routine_builder.spec.clone();
            let custom_name = state.routine_builder.name.text.trim();
            let name = if custom_name.is_empty() {
                spec.suggested_name()
            } else {
                custom_name.to_owned()
            };
            let trigger_summary = spec.trigger_summary();
            let action_summary = spec.action_summary();

            let id = match state.routine_builder.editing_id.clone() {
                Some(existing) => existing,
                None => {
                    let seq = state.next_flow_seq;
                    state.next_flow_seq = seq.saturating_add(1);
                    format!("flow-{}-{seq}", slugify(&name))
                }
            };
            let previous_active = state
                .flows
                .iter()
                .find(|f| f.id == id)
                .map(|f| f.active)
                .unwrap_or(true);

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
                });
            }
            state.routine_builder.open = false;
            state.routine_builder.editing_id = None;

            let synthesised = synthesise_flow_spec(state, &spec, &id);
            match synthesised {
                Some(spec_json) if state.connection.is_connected() => {
                    if let Some(flow) = state.flows.iter_mut().find(|f| f.id == id) {
                        flow.raw_spec = Some(spec_json.clone());
                    }
                    state.flow_rollback.insert(id, previous_active);
                    state.routines_status = None;
                    vec![management_effect(
                        FLOW_UPSERT_REQUEST_SCHEMA,
                        json!({ "spec": spec_json }),
                    )]
                }
                _ => {
                    state.routines_status = Some(LOCAL_ONLY_STATUS.to_owned());
                    Vec::new()
                }
            }
        }
        Msg::DeleteRoutine(flow_id) => {
            let removed = state
                .flows
                .iter()
                .position(|f| f.id == flow_id)
                .map(|index| (index, state.flows.remove(index)));
            if state.routine_builder.editing_id.as_deref() == Some(flow_id.as_str()) {
                state.routine_builder.open = false;
                state.routine_builder.editing_id = None;
            }
            if state.dry_run.selected_flow_id.as_deref() == Some(flow_id.as_str()) {
                state.dry_run.selected_flow_id = None;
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
        Msg::OpenDeviceSetup(bridge_id) => {
            if let Some(bridge) = state.discovered.iter().find(|d| d.id == bridge_id) {
                state.setup_modal.bridge_id = Some(bridge_id);
                state.setup_modal.read_only_mirror =
                    bridge.kind == DiscoveryKind::HomeAssistant && bridge.read_only_mirror;
                state.setup_modal.pairing_code.clear();
                state.setup_modal.token_input.clear();
            }
            Vec::new()
        }
        Msg::CloseDeviceSetup => {
            state.setup_modal.bridge_id = None;
            state.setup_modal.token_input.clear();
            state.setup_modal.pairing_code.clear();
            Vec::new()
        }
        Msg::ToggleSetupReadOnlyMirror => {
            state.setup_modal.read_only_mirror = !state.setup_modal.read_only_mirror;
            Vec::new()
        }
        Msg::CompleteDeviceSetup => {
            let Some(bridge_id) = state.setup_modal.bridge_id.clone() else {
                return Vec::new();
            };
            let Some(pos) = state.discovered.iter().position(|d| d.id == bridge_id) else {
                state.setup_modal.bridge_id = None;
                return Vec::new();
            };
            if !state.setup_modal.can_submit(&state.discovered[pos]) {
                state.last_error = Some("Enter the required local pairing credentials first.".to_owned());
                return Vec::new();
            }
            if !state.preview_mode {
                state.setup_modal.bridge_id = None;
                state.setup_modal.token_input.clear();
                state.setup_modal.pairing_code.clear();
                state.last_error = Some(
                    "Live adapter pairing is not yet exposed by this hub endpoint.".to_owned(),
                );
                return Vec::new();
            }
            state.setup_modal.bridge_id = None;
            state.setup_modal.token_input.clear();
            state.setup_modal.pairing_code.clear();
            let bridge = &mut state.discovered[pos];
            bridge.configured = true;
            bridge.read_only_mirror =
                bridge.kind == DiscoveryKind::HomeAssistant && state.setup_modal.read_only_mirror;
            let principal = format!("/adapters/{}", bridge.adapter_name);
            let sandbox =
                if bridge.kind == DiscoveryKind::HomeAssistant && bridge.read_only_mirror {
                    "Local network · Read-only mirror".to_owned()
                } else {
                    "Local network only".to_owned()
                };
            let grants = if bridge.kind == DiscoveryKind::HomeAssistant && bridge.read_only_mirror {
                2
            } else {
                3
            };
            let adapter_name = bridge.adapter_name.clone();
            if let Some(existing) = state.adapters.iter_mut().find(|a| a.principal == principal) {
                existing.sandbox = sandbox;
                existing.grants = grants;
                existing.health = AdapterHealthKind::Running;
            } else {
                state.adapters.push(AdapterSummary {
                    name: adapter_name,
                    principal,
                    mounted_paths: 4,
                    sandbox,
                    grants,
                    health: AdapterHealthKind::Running,
                });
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
                if switching_hub {
                    state.things.clear();
                    state.values.clear();
                    state.events.clear();
                    state.approvals.clear();
                    state.selected_room = None;
                }
                state.connection = ConnectionStatus::Connecting;
                return vec![Effect::Bootstrap];
            }
            Vec::new()
        }
        Msg::SubmitAddHome => {
            let name = state.add_home_name.text.trim().to_owned();
            let raw_url = state.add_home_url.text.trim().trim_end_matches('/').to_owned();
            if name.is_empty() || raw_url.is_empty() {
                return Vec::new();
            }
            let url = if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
                raw_url
            } else {
                format!("http://{raw_url}")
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
            state.things.clear();
            state.values.clear();
            state.events.clear();
            state.approvals.clear();
            state.selected_room = None;
            state.connection = ConnectionStatus::Connecting;
            vec![Effect::Bootstrap]
        }
        Msg::SnapshotLoaded(snap) => {
            state.preview_mode = false;
            state.last_error = None;
            state.timeline_lag_note = None;
            state.connection = ConnectionStatus::Connected {
                bus_id: snap.health.bus_id.clone(),
                principal: snap.grants.principal.clone(),
                grant_epoch: snap.grants.grant_epoch,
            };
            state.things = snap.paths.paths;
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
            state.dry_run = DryRunState::default();
            state.routines_status = None;
            state.routines_live = false;
            state.flow_rollback.clear();
            state.flow_removed.clear();
            state.discovered.clear();
            state.setup_modal.bridge_id = None;
            state.setup_modal.token_input.clear();
            state.setup_modal.pairing_code.clear();
            state.selected_event_id = None;
            if let Some(selected) = state.selected_room.as_deref()
                && !state.rooms().iter().any(|r| r.prefix == selected)
            {
                state.selected_room = None;
            }
            state.adapters = derive_adapters_from_snapshot(&state.things, &state.grants);
            let mut effects = vec![Effect::StartSse];
            effects.extend(routines_list_effects());
            effects
        }
        Msg::SseControl(ctrl) => {
            match ctrl {
                StreamControl::Connected {
                    principal,
                    grant_epoch,
                } => {
                    if let ConnectionStatus::Connected { bus_id, .. } = &state.connection {
                        state.connection = ConnectionStatus::Connected {
                            bus_id: bus_id.clone(),
                            principal,
                            grant_epoch,
                        };
                    }
                }
                StreamControl::Revoked { reason } => {
                    state.connection = ConnectionStatus::Offline {
                        preview: state.preview_mode,
                        reason: Some(reason.clone()),
                    };
                    state.last_error = Some(format!("Session revoked: {reason}"));
                }
                StreamControl::Lagged { dropped } => {
                    // Surface lag quietly in Timeline rather than showing an alarming error banner.
                    state.timeline_lag_note = Some(format!("{dropped} earlier events omitted"));
                }
                StreamControl::Heartbeat { .. } => {}
            }
            Vec::new()
        }
        Msg::EventReceived(event) => apply_incoming_event(state, *event),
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
                        room: human_room_name(&parent_prefix(&item.ask.path)),
                        approved,
                        decided_at: "Confirmed".to_owned(),
                    },
                );
            }
            Vec::new()
        }
        Msg::TransportOffline(reason) => {
            state.connection = ConnectionStatus::Offline {
                preview: state.preview_mode,
                reason: Some(reason),
            };
            Vec::new()
        }
        Msg::RequestFailed {
            message,
            rollback,
            approval_id,
        } => {
            state.last_error = Some(message);
            if let Some(rb) = rollback {
                let key = (rb.path, rb.schema);
                match rb.previous {
                    Some(prev) => {
                        state.values.insert(key, prev);
                    }
                    None => {
                        state.values.remove(&key);
                    }
                }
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
    let scheme_before = state.color_scheme;
    let effects = update(state, msg);
    if state.color_scheme != scheme_before {
        tx.set_color_scheme(state.color_scheme);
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

    let mut effects = Vec::new();
    let mut skip_timeline_dup = false;
    if is_management_traffic(&event.path, &event.schema) {
        // Adapter management traffic never becomes thing state and never raises the banner.
        effects = apply_management_response(state, &event);
    } else {
        if let EventKind::Rejection { ref reason, .. } = event.kind {
            state.last_error = Some(format!(
                "{} could not be updated: {reason}",
                human_thing_name(&event.path)
            ));
        } else if matches!(event.kind, EventKind::Fact)
            && !event.schema.starts_with("grant.")
            && event.schema != "request.rejected@1"
        {
            let prev = state.values.insert(
                (event.path.clone(), event.schema.clone()),
                event.payload.clone(),
            );
            if prev.as_ref() == Some(&event.payload) {
                skip_timeline_dup = true;
            }
        }

        if event.schema == "grant.ask@1"
            && let Ok(ask) = serde_json::from_value::<GrantAskPayload>(event.payload.clone())
        {
            let req_payload = state
                .find_event(&ask.request_event_id)
                .map(|e| e.payload.clone());
            let headline = describe_approval_headline(
                &ask.principal,
                &ask.path,
                &ask.schema,
                req_payload.as_ref(),
            );
            if !state
                .approvals
                .iter()
                .any(|a| a.ask.approval_id == ask.approval_id)
            {
                state.approvals.push(PendingApproval {
                    provenance: event.provenance,
                    payload: req_payload,
                    headline,
                    submitting: false,
                    ask,
                });
            }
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
                    room: human_room_name(&parent_prefix(&item.ask.path)),
                    approved: decision.approved,
                    decided_at: crate::protocol::human_time_12h(&event.timestamp),
                },
            );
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

/// Builds one management request effect aimed at the Flow adapter's management Thing.
fn management_effect(schema: &str, payload: Value) -> Effect {
    Effect::SendManagementRequest {
        body: SubmitRequestBody {
            path: FLOW_MANAGEMENT_PATH.to_owned(),
            schema: schema.to_owned(),
            payload,
            deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
            caused_by: None,
        },
    }
}

/// The two list requests that hydrate the Routines and Scenes sub-views.
fn routines_list_effects() -> Vec<Effect> {
    vec![
        management_effect(FLOW_LIST_REQUEST_SCHEMA, json!({})),
        management_effect(SCENE_LIST_REQUEST_SCHEMA, json!({})),
    ]
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn bool_field(value: &Value, key: &str) -> Option<bool> {
    value.get(key).and_then(Value::as_bool)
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
                state.flows = array_field(payload, "flows")
                    .iter()
                    .filter_map(flow_summary_from_spec)
                    .collect();
                state.routines_live = true;
                state.routines_status = None;
                state.flow_rollback.clear();
                state.flow_removed.clear();
                if let Some(selected) = state.dry_run.selected_flow_id.clone()
                    && !state.flows.iter().any(|f| f.id == selected)
                {
                    state.dry_run.selected_flow_id = None;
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
                state.routines_status = Some("Routine saved".to_owned());
            } else {
                if let Some(previous) = state.flow_rollback.remove(&id)
                    && let Some(flow) = state.flows.iter_mut().find(|f| f.id == id)
                {
                    flow.active = previous;
                }
                state.routines_status =
                    Some(error.unwrap_or_else(|| "That routine could not be saved".to_owned()));
            }
            Vec::new()
        }
        FLOW_REMOVE_RESPONSE_SCHEMA => {
            let id = str_field(payload, "id").unwrap_or_default().to_owned();
            if ok {
                state.flow_removed.remove(&id);
                state.flow_rollback.remove(&id);
                state.routines_status = Some("Routine removed".to_owned());
            } else {
                if let Some(removed) = state.flow_removed.remove(&id) {
                    let index = removed.index.min(state.flows.len());
                    state.flows.insert(index, removed.summary);
                }
                state.routines_status =
                    Some(error.unwrap_or_else(|| "That routine could not be removed".to_owned()));
            }
            Vec::new()
        }
        SCENE_LIST_RESPONSE_SCHEMA => {
            if ok {
                state.scenes = array_field(payload, "scenes")
                    .iter()
                    .filter_map(scene_summary_from_value)
                    .collect();
            } else {
                state.routines_status =
                    Some(error.unwrap_or_else(|| "Scenes are unavailable on this hub".to_owned()));
            }
            Vec::new()
        }
        SCENE_CAPTURE_RESPONSE_SCHEMA => {
            if ok {
                let entries = count_field(payload, "entries");
                state.routines_status = Some(format!("Captured {entries} states"));
                vec![management_effect(SCENE_LIST_REQUEST_SCHEMA, json!({}))]
            } else {
                state.routines_status =
                    Some(error.unwrap_or_else(|| "That scene could not be captured".to_owned()));
                Vec::new()
            }
        }
        SCENE_ACTIVATE_RESPONSE_SCHEMA => {
            if ok {
                let confirmed = count_field(payload, "confirmed");
                let rejected = count_field(payload, "rejected");
                let unresolved = count_field(payload, "unresolved");
                state.routines_status = Some(format!(
                    "Scene activated: {confirmed} confirmed, {rejected} rejected, {unresolved} unresolved"
                ));
            } else {
                state.routines_status =
                    Some(error.unwrap_or_else(|| "That scene could not be activated".to_owned()));
            }
            Vec::new()
        }
        FLOW_SIMULATE_RESPONSE_SCHEMA => {
            state.dry_run.running = false;
            let report = parse_dry_run_report(payload);
            if ok {
                state.dry_run.error = None;
                state.dry_run.report = Some(report);
            } else {
                let message = report
                    .error
                    .clone()
                    .unwrap_or_else(|| "That routine could not be dry-run".to_owned());
                state.dry_run.report = None;
                state.dry_run.error = Some(message);
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// Builds a routine row from a server-provided flow specification JSON document.
fn flow_summary_from_spec(spec: &Value) -> Option<FlowSummary> {
    let id = str_field(spec, "id")?.trim().to_owned();
    if id.is_empty() {
        return None;
    }
    Some(FlowSummary {
        name: humanise_id(&id),
        active: bool_field(spec, "enabled").unwrap_or(true),
        trigger_summary: describe_trigger_spec(spec),
        action_summary: describe_emit_actions(spec),
        spec: None,
        raw_spec: Some(spec.clone()),
        id,
    })
}

/// Turns a routine/scene id into a calm title (`flow-garage-motion` -> `"Garage Motion"`).
fn humanise_id(id: &str) -> String {
    let trimmed = id.trim();
    let body = ["flow-", "flow_", "scene-", "scene_", "routine-", "routine_"]
        .iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix))
        .unwrap_or(trimmed);
    let name = human_thing_name(body);
    if name.is_empty() {
        "Routine".to_owned()
    } else {
        name
    }
}

/// Plain-English trigger clause derived from `trigger_route`, predicates and transform.
fn describe_trigger_spec(spec: &Value) -> String {
    let filter = spec
        .get("trigger_route")
        .and_then(|route| route.get("filter"));
    let schema = filter.and_then(|f| f.get("schema"));
    let schema_kind = schema
        .and_then(|s| s.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("any");
    let schema_value = schema
        .and_then(|s| s.get("value"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let target_value = filter
        .and_then(|f| f.get("target"))
        .and_then(|t| t.get("value"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let predicates = array_field(spec, "filter_predicates");

    let mut summary = match schema_value {
        "sun@1" => {
            if predicate_equals_bool(predicates, "above_horizon", true) {
                "At sunrise".to_owned()
            } else {
                "At sunset".to_owned()
            }
        }
        "clock.tick@1" => match find_time_of_day(predicates) {
            Some((hour, minute)) => {
                format!("Every day at {}", format_time_12h(hour, minute))
            }
            None => "On a daily schedule".to_owned(),
        },
        "motion@1" => {
            if predicate_equals_bool(predicates, "detected", false) {
                "Motion cleared".to_owned()
            } else {
                "Motion detected".to_owned()
            }
        }
        "occupancy@1" => {
            if predicate_equals_bool(predicates, "occupied", true) {
                "Area becomes occupied".to_owned()
            } else {
                "Area becomes vacant".to_owned()
            }
        }
        other => {
            if schema_kind == "any" || other.is_empty() {
                "Any change".to_owned()
            } else {
                format!("{} changes", human_schema_label(other))
            }
        }
    };

    if let Some(room) = room_clause(target_value) {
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
fn describe_emit_actions(spec: &Value) -> String {
    let actions = array_field(spec, "emit_actions");
    if actions.is_empty() {
        return "No action".to_owned();
    }
    let mut parts: Vec<String> = actions
        .iter()
        .take(MAX_DESCRIBED_ACTIONS)
        .map(describe_emit_action)
        .collect();
    let remaining = actions.len().saturating_sub(MAX_DESCRIBED_ACTIONS);
    if remaining > 0 {
        parts.push(format!("{remaining} more"));
    }
    parts.join(", then ")
}

fn describe_emit_action(action: &Value) -> String {
    let target = str_field(action, "target_path").unwrap_or_default();
    let schema = str_field(action, "schema").unwrap_or_default();
    let payload = action.get("payload_override");
    let name = if target.trim().is_empty() {
        "a thing".to_owned()
    } else {
        human_thing_name(target)
    };
    let field = |key: &str| payload.and_then(|p| p.get(key));

    match schema {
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
            Some(false) => format!("Ask to unlock {name}"),
            _ => format!("Lock {name}"),
        },
        "cover@1" => match field("position").and_then(Value::as_f64) {
            Some(position) if position >= 0.5 => format!("Ask to open {name}"),
            Some(_) => format!("Close {name}"),
            None => format!("Move {name}"),
        },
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

/// Resolves the household room a trigger target belongs to, skipping infrastructure roots.
fn room_clause(target: &str) -> Option<String> {
    const INFRA_ROOTS: &[&str] = &[
        "adapters",
        "adapter",
        "astronomy",
        "clock",
        "flow",
        "flows",
        "net",
        "principals",
        "recorder",
        "system",
        "vault",
    ];
    let cleaned = target
        .trim()
        .trim_end_matches("/**")
        .trim_end_matches("/*")
        .trim_end_matches('/');
    if cleaned.is_empty() || cleaned == "/" {
        return None;
    }
    let root = cleaned
        .split('/')
        .nth(1)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if INFRA_ROOTS.contains(&root.as_str()) {
        return None;
    }
    let parent = parent_prefix(cleaned);
    let label = if parent == "/" || parent == "/home" {
        human_thing_name(cleaned.rsplit('/').next().unwrap_or(cleaned))
    } else {
        human_room_name(&parent)
    };
    if label.is_empty() || label == "Home" {
        None
    } else {
        Some(label)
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
        return "adapter".to_owned();
    };
    if let Some(text) = value.as_str() {
        let trimmed = text.trim();
        return if trimmed.is_empty() {
            "adapter".to_owned()
        } else {
            trimmed.to_owned()
        };
    }
    serde_json::from_value::<Provenance>(value.clone())
        .map(|provenance| provenance.summary().to_owned())
        .unwrap_or_else(|_| "adapter".to_owned())
}

/// Lowercase, dash-separated slug bounded in length (`"Movie Night"` -> `"movie-night"`).
fn slugify(raw: &str) -> String {
    const MAX_SLUG_CHARS: usize = 48;
    let bounded: String = raw.chars().take(MAX_SLUG_CHARS).collect();
    let mut out = String::with_capacity(bounded.len());
    let mut pending_dash = false;
    for ch in bounded.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }
    if out.is_empty() {
        "routine".to_owned()
    } else {
        out
    }
}

/// Wire description of one resolved trigger.
struct TriggerWire {
    target_kind: &'static str,
    target_value: String,
    schema: &'static str,
    predicates: Vec<Value>,
    transform: Value,
}

/// Resolves the builder's trigger against the live snapshot, falling back to a path glob.
fn resolve_trigger(state: &State, spec: &RoutineSpec) -> TriggerWire {
    let identity = json!({ "kind": "identity" });
    match spec.trigger_kind {
        TriggerKind::Sunset => {
            let (target_kind, target_value) = trigger_target(state, "sun@1", None, "/astronomy/**");
            TriggerWire {
                target_kind,
                target_value,
                schema: "sun@1",
                predicates: vec![json!({
                    "op": "field_equals",
                    "pointer": "above_horizon",
                    "value": false
                })],
                transform: identity,
            }
        }
        TriggerKind::TimeOfDay => {
            let (target_kind, target_value) =
                trigger_target(state, "clock.tick@1", None, "/adapters/clock/**");
            TriggerWire {
                target_kind,
                target_value,
                schema: "clock.tick@1",
                predicates: vec![json!({
                    "op": "time_of_day",
                    "hour": spec.time_hour.min(23),
                    "minute": spec.time_minute.min(59),
                    "timezone": { "kind": "utc" }
                })],
                transform: identity,
            }
        }
        TriggerKind::Motion => {
            let (target_kind, target_value) =
                trigger_target(state, "motion@1", Some(spec.room.as_str()), "/home/**");
            TriggerWire {
                target_kind,
                target_value,
                schema: "motion@1",
                predicates: vec![json!({
                    "op": "field_equals",
                    "pointer": "detected",
                    "value": true
                })],
                transform: identity,
            }
        }
        TriggerKind::VacantFor => {
            let (target_kind, target_value) =
                trigger_target(state, "occupancy@1", None, "/home/**");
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
                predicates: vec![vacant.clone()],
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
            && room.is_none_or(|room| {
                human_room_name(&parent_prefix(&thing.primary_path)).eq_ignore_ascii_case(room)
            })
    });
    match found {
        Some(thing) => ("exact_path", thing.primary_path.clone()),
        None => ("path_glob", fallback_glob.to_owned()),
    }
}

/// Resolves the builder's action to one live Thing and its request schema + payload.
fn resolve_action(state: &State, spec: &RoutineSpec) -> Option<Value> {
    let (path, schema, payload) = match spec.action_kind {
        ActionKind::Light => {
            let thing = find_target_thing(state, &spec.target, &["brightness@1", "switch@1"])?;
            let accepts_brightness = thing.schemas_accepted.iter().any(|s| s == "brightness@1");
            let accepts_switch = thing.schemas_accepted.iter().any(|s| s == "switch@1");
            let path = thing.primary_path.clone();
            if spec.turn_on {
                if accepts_brightness {
                    let level = f64::from(spec.brightness_pct.min(100)) / 100.0;
                    (path, "brightness@1", json!({ "level": level }))
                } else if accepts_switch {
                    (path, "switch@1", json!({ "on": true }))
                } else {
                    return None;
                }
            } else if accepts_switch {
                (path, "switch@1", json!({ "on": false }))
            } else if accepts_brightness {
                (path, "brightness@1", json!({ "level": 0.0 }))
            } else {
                return None;
            }
        }
        ActionKind::Lock => {
            let thing = find_target_thing(state, &spec.target, &["lock@1"])?;
            (
                thing.primary_path.clone(),
                "lock@1",
                json!({ "locked": spec.turn_on }),
            )
        }
        ActionKind::Cover => {
            let thing = find_target_thing(state, &spec.target, &["cover@1"])?;
            let position = if spec.turn_on { 1.0 } else { 0.0 };
            (
                thing.primary_path.clone(),
                "cover@1",
                json!({ "position": position }),
            )
        }
        ActionKind::Notify => {
            let thing = state.things.iter().find(|t| {
                t.schemas_accepted
                    .iter()
                    .any(|s| s == "notify.send.request@1")
            })?;
            (
                thing.primary_path.clone(),
                "notify.send.request@1",
                // `notify.send.request@1` requires a non-empty `body` field.
                json!({ "body": spec.notify_message }),
            )
        }
    };

    Some(json!({
        "kind": "emit_request",
        "target_path": path,
        "schema": schema,
        "deadline_ms": DEFAULT_REQUEST_DEADLINE_MS,
        "payload_override": payload
    }))
}

fn find_target_thing<'a>(
    state: &'a State,
    target: &str,
    accepted: &[&str],
) -> Option<&'a ThingRecord> {
    let wanted = target.trim();
    if wanted.is_empty() {
        return None;
    }
    state.things.iter().find(|thing| {
        thing
            .schemas_accepted
            .iter()
            .any(|schema| accepted.contains(&schema.as_str()))
            && (thing_label(thing).eq_ignore_ascii_case(wanted)
                || human_thing_name(&thing.primary_path).eq_ignore_ascii_case(wanted)
                || thing.primary_path.eq_ignore_ascii_case(wanted))
    })
}

/// `"{Room} {Name}"` label used by the routine builder's target chips.
fn thing_label(thing: &ThingRecord) -> String {
    format!(
        "{} {}",
        human_room_name(&parent_prefix(&thing.primary_path)),
        human_thing_name(&thing.primary_path)
    )
}

/// Synthesises a flow specification JSON document from the visual builder.
///
/// Returns `None` when the action target cannot be resolved to a live Thing, so the caller
/// keeps the routine local-only instead of inventing a path.
fn synthesise_flow_spec(state: &State, spec: &RoutineSpec, id: &str) -> Option<Value> {
    let trigger = resolve_trigger(state, spec);
    let action = resolve_action(state, spec)?;
    Some(json!({
        "id": id,
        "enabled": true,
        "trigger_route": {
            "filter": {
                "target": {
                    "kind": trigger.target_kind,
                    "value": trigger.target_value
                },
                "schema": { "kind": "exact", "value": trigger.schema },
                "include_retained": true
            },
            "delivery": { "class": "latest", "capacity": 64 },
            "execution_mode": { "mode": "single" }
        },
        "filter_predicates": trigger.predicates,
        "transform": trigger.transform,
        "emit_actions": [action]
    }))
}

fn push_local_preview_event(state: &mut State, path: &str, schema: &str, payload: Value) {
    if !state.preview_mode {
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
            visited_buses: vec!["totem-local".to_owned()],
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
                sandbox: "—".to_owned(),
                grants: grant_counts.get(&principal).copied().unwrap_or(0),
                principal,
                health: AdapterHealthKind::Running,
            }
        })
        .collect()
}

/// Human actor name for a principal or emitter path.
pub fn human_actor_name(principal: &str) -> String {
    match principal {
        "/principals/root" => "You".to_owned(),
        "/principals/home-agent" => "Assistant".to_owned(),
        "/adapters/flow-engine" => "Routine".to_owned(),
        "/adapters/http-webhook" => "External message".to_owned(),
        "/adapters/presence" => "Presence sensor".to_owned(),
        "/system/bus" => "Totem".to_owned(),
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
pub fn human_event_headline(ev: &Event) -> String {
    let actor = human_actor_name(&ev.emitter);
    match ev.schema.as_str() {
        "grant.ask@1" => "Paused for your approval".to_owned(),
        "grant.approved@1" => "Allowed by you".to_owned(),
        "grant.denied@1" => "Dismissed by you".to_owned(),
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
        "cover@1" => {
            let opening = ev
                .payload
                .get("position")
                .and_then(Value::as_f64)
                .is_some_and(|p| p >= 0.5);
            match ev.kind {
                EventKind::Request { .. } => {
                    if opening {
                        format!("{actor} requested open")
                    } else {
                        format!("{actor} requested close")
                    }
                }
                _ => {
                    if opening {
                        "Opened".to_owned()
                    } else {
                        "Closed".to_owned()
                    }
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
                    let fallback = crate::protocol::human_fallback_value(&ev.payload);
                    if fallback == "—" {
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
                .map(|t| format!("{t:.1}°"))
                .unwrap_or_else(|| "—".to_owned());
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
                .map(|t| format!("{t:.1}°"))
                .unwrap_or_else(|| "—".to_owned());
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
        _ => {
            if ev.payload.get("confirmed").and_then(Value::as_bool) == Some(true) {
                return "Confirmed".to_owned();
            }
            let summary = crate::protocol::summarize_payload(&ev.schema, &ev.payload);
            if summary == "—" || summary.starts_with('{') || summary.starts_with('[') {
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
pub fn human_event_context(ev: &Event) -> String {
    let room = human_room_name(&parent_prefix(&ev.path));
    if ev.provenance.is_tainted_llm() {
        format!("{room} · Triggered by an external message")
    } else if ev.provenance.tainted_by_external {
        "External webhook · Untrusted source".to_owned()
    } else {
        let actor = human_actor_name(&ev.emitter);
        format!("{room} · {actor}")
    }
}

/// Returns `true` when `thing` accepts at least one controllable consumer device schema.
pub fn is_controllable_thing(thing: &ThingRecord) -> bool {
    thing.schemas_accepted.iter().any(|sc| {
        matches!(
            sc.as_str(),
            "switch@1" | "brightness@1" | "thermostat@1" | "lock@1" | "cover@1"
        )
    })
}

/// Returns `true` when `thing` represents a consumer household device/sensor for the Home view.
///
/// Filters out internal adapters, bus/system internals, Home Assistant diagnostic/utility
/// entities (`automation.*`, `update.*`, `tts.*`, `backup.*`, `hassio.*`, `sun.*`, `weather.*`,
/// phone/kiosk telemetry, etc.), and any non-controllable `Unassigned` noise so Home and the
/// ROOMS sidebar stay focused on real household rooms & devices (all paths remain visible under
/// System -> Paths & Schemas).
/// Normalizes brightness `level` values from either `0.0..=1.0` fractional scale
/// or `0..=100` integer percent scale into `[0.0, 1.0]`.
pub fn normalize_brightness_unit(raw: f64) -> f64 {
    if !raw.is_finite() {
        return 0.0;
    }
    if raw > 1.0 {
        (raw / 100.0).clamp(0.0, 1.0)
    } else {
        raw.clamp(0.0, 1.0)
    }
}

pub fn is_home_thing(thing: &ThingRecord) -> bool {
    if !thing.schemas_emitted.is_empty()
        && thing
            .schemas_emitted
            .iter()
            .all(|s| s == "adapter.health@1")
    {
        return false;
    }
    let lower = thing.primary_path.to_ascii_lowercase();
    const INFRA_PREFIXES: &[&str] = &[
        "/adapters/",
        "/adapters",
        "/clock/",
        "/clock",
        "/system/",
        "/system",
        "/principals/",
        "/principals",
        "/net/",
        "/net",
        "/vault/",
        "/recorder/",
        "/flow/",
        "/flows/",
    ];
    if INFRA_PREFIXES
        .iter()
        .any(|p| lower == *p || (p.ends_with('/') && lower.starts_with(p)))
    {
        return false;
    }

    let parent = parent_prefix(&lower);
    let room_leaf = parent.rsplit('/').next().unwrap_or("");
    const INFRA_ROOMS: &[&str] = &[
        "adapters",
        "adapter",
        "clock",
        "system",
        "vault",
        "recorder",
        "flow",
        "flows",
        "principals",
        "net",
        "internal",
        "diagnostics",
        "hassio",
        "backup",
        "update",
        "updates",
        "tts",
        "automation",
        "automations",
    ];
    if INFRA_ROOMS.contains(&room_leaf) {
        return false;
    }

    let leaf = lower.rsplit('/').next().unwrap_or(lower.as_str());
    const UTILITY_PREFIXES: &[&str] = &[
        "automation.",
        "automation_",
        "update.",
        "update_",
        "tts.",
        "tts_",
        "stt.",
        "stt_",
        "backup.",
        "backup_",
        "hassio.",
        "hassio_",
        "script.",
        "scene.",
        "todo.",
        "zone.",
        "sun.",
        "sun_",
        "weather.",
        "weather_",
        "person.",
        "device_tracker.",
        "conversation.",
        "persistent_notification.",
        "diagnostics.",
        "button.reboot",
        "button.restart",
    ];
    if UTILITY_PREFIXES.iter().any(|p| leaf.starts_with(p)) {
        return false;
    }

    const UTILITY_SEGMENTS: &[&str] = &[
        "/automation/",
        "/automations/",
        "/update/",
        "/updates/",
        "/tts/",
        "/backup/",
        "/hassio/",
        "/vault/",
        "/recorder/",
        "/clock/",
        "/flow/",
    ];
    if UTILITY_SEGMENTS.iter().any(|seg| lower.contains(seg)) {
        return false;
    }

    let controllable = is_controllable_thing(thing);

    // Hide non-controllable Unassigned sensors/diagnostics completely from Home & ROOMS sidebar.
    if room_leaf == "unassigned" && !controllable {
        return false;
    }

    // Filter diagnostic/telemetry sensors (phone battery, SIM, kiosk, geocoded, sun-next, etc.)
    // when the Thing is not controllable.
    if !controllable {
        const DIAGNOSTIC_KEYWORDS: &[&str] = &[
            "battery",
            "kiosk",
            "geocoded",
            "sim_",
            "_sim",
            "sun_next",
            "next_dawn",
            "next_dusk",
            "next_midnight",
            "next_noon",
            "next_rising",
            "next_setting",
            "last_update_trigger",
            "ssid",
            "bssid",
            "storage",
            "uptime",
            "weather",
            "backup",
            "update",
            "tts",
        ];
        if DIAGNOSTIC_KEYWORDS.iter().any(|kw| leaf.contains(kw)) {
            return false;
        }
    }

    true
}

/// Converts `/home/entry/front-lock` -> `"Front Lock"` and strips leading HA domain prefixes
/// (e.g. `light.kitchen_pendants` -> `"Kitchen Pendants"`).
pub fn human_thing_name(path: &str) -> String {
    let raw_leaf = path.rsplit('/').next().unwrap_or(path);
    let leaf = strip_domain_prefix(raw_leaf);
    leaf.split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn strip_domain_prefix(leaf: &str) -> &str {
    const DOMAIN_PREFIXES: &[&str] = &[
        "light.",
        "switch.",
        "cover.",
        "climate.",
        "sensor.",
        "binary_sensor.",
        "lock.",
        "fan.",
        "media_player.",
        "vacuum.",
        "number.",
        "select.",
        "input_boolean.",
        "input_number.",
    ];
    let lower = leaf.to_ascii_lowercase();
    for prefix in DOMAIN_PREFIXES {
        if lower.starts_with(prefix) && leaf.len() > prefix.len() {
            return &leaf[prefix.len()..];
        }
    }
    leaf
}

/// Converts `/home/living` -> `"Living"`, `/net/webhook` -> `"External"`.
pub fn human_room_name(prefix: &str) -> String {
    if prefix.starts_with("/net") {
        return "External".to_owned();
    }
    let leaf = prefix.rsplit('/').next().unwrap_or(prefix);
    if leaf.is_empty() {
        return "Home".to_owned();
    }
    human_thing_name(leaf)
}

/// Returns the parent directory prefix of a path (`/home/living/ceiling` -> `/home/living`).
pub fn parent_prefix(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => path[..idx].to_owned(),
    }
}

/// Formats a 24-hour clock time as clean 12-hour human copy (`22, 0` -> `"10:00 PM"`).
pub fn format_time_12h(hour: u8, minute: u8) -> String {
    let suffix = if hour < 12 { "AM" } else { "PM" };
    let h12 = match hour % 12 {
        0 => 12,
        n => n,
    };
    format!("{h12}:{minute:02} {suffix}")
}

fn lowercase_first(input: &str) -> String {
    let mut chars = input.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_lowercase(), chars.as_str()),
        None => String::new(),
    }
}

/// Checks if `path` is equal to `prefix` or nested beneath it.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix
        || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{GrantsResponse, HealthResponse, PathsResponse, SchemasResponse};

    fn connected_state() -> State {
        State {
            connection: ConnectionStatus::Connected {
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            preview_mode: false,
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
                visited_buses: vec!["totem-local".to_owned()],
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
            connection: ConnectionStatus::Connected {
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            preview_mode: false,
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

    #[test]
    fn critical_lock_does_not_optimistically_unlock_when_connected() {
        let mut s = State {
            connection: ConnectionStatus::Connected {
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            preview_mode: false,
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
        let mut s = State::default();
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
        assert!(!s.preview_mode);
        assert!(s.values.is_empty());
        assert!(s.events.is_empty());
        assert!(s.approvals.is_empty());
        assert!(s.flows.is_empty());
        assert!(s.scenes.is_empty());
        assert!(!s.routines_live);
        assert_eq!(effects.len(), 3);
        assert_eq!(effects[0], Effect::StartSse);
        for effect in &effects[1..] {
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
        assert_eq!(first.name, "Garage Motion");
        assert!(first.active);
        assert!(first.raw_spec.is_some());
        assert_eq!(first.trigger_summary, "Motion detected in Garage");
        assert_eq!(first.action_summary, "Turn on Lamp");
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
        assert_eq!(s.routines_status.as_deref(), Some("target not permitted"));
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
        assert_eq!(s.routines_status.as_deref(), Some("unknown flow"));
        assert!(s.last_error.is_none());
    }

    #[test]
    fn simulate_response_parses_actions_traces_and_suppressions() {
        let mut s = connected_state();
        install_live_flow(
            &mut s,
            "ev-list-sim",
            sample_flow_spec("flow-garage-motion", true),
        );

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
        assert!(s.dry_run.running);
        assert_eq!(
            s.dry_run.selected_flow_id.as_deref(),
            Some("flow-garage-motion")
        );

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

        assert!(!s.dry_run.running);
        assert!(s.dry_run.error.is_none());
        let report = s.dry_run.report.as_ref().expect("dry-run report");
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
        assert_eq!(report.actions[0].provenance, "adapter");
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
        let effects = update(&mut s, Msg::RunDryRun);
        assert!(effects.is_empty());
        assert!(!s.dry_run.running);
        assert_eq!(
            s.dry_run.error.as_deref(),
            Some("Connect to a hub to dry-run a routine")
        );
        assert!(s.last_error.is_none());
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
        s.dry_run.running = true;
        let _ = update(
            &mut s,
            Msg::ManagementRequestFailed {
                message: "HTTP 503".to_owned(),
            },
        );
        assert!(s.last_error.is_none());
        assert_eq!(s.routines_status.as_deref(), Some("HTTP 503"));
        assert!(!s.dry_run.running);
    }

    #[test]
    fn saving_a_routine_without_a_live_target_stays_local_only() {
        let mut s = connected_state();
        s.things.clear();
        let before = s.flows.len();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        let effects = update(&mut s, Msg::SaveRoutine);
        assert!(effects.is_empty());
        assert_eq!(s.routines_status.as_deref(), Some(LOCAL_ONLY_STATUS));
        assert!(s.last_error.is_none());
        assert_eq!(s.flows.len(), before + 1);
        let created = s.flows.last().expect("created routine");
        assert!(created.id.starts_with("flow-exterior-lights"));
        assert!(created.raw_spec.is_none());
    }

    #[test]
    fn saving_a_routine_with_a_live_target_sends_an_upsert_with_resolved_paths() {
        let mut s = connected_state();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        s.routine_builder.spec.target = "Living Ceiling".to_owned();
        s.routine_builder.spec.turn_on = true;
        s.routine_builder.spec.brightness_pct = 80;

        let effects = update(&mut s, Msg::SaveRoutine);
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            Effect::SendManagementRequest { body } => {
                assert_eq!(body.schema, FLOW_UPSERT_REQUEST_SCHEMA);
                let spec = &body.payload["spec"];
                assert_eq!(
                    spec["trigger_route"]["filter"]["schema"]["value"],
                    json!("sun@1")
                );
                assert_eq!(
                    spec["trigger_route"]["filter"]["target"]["kind"],
                    json!("path_glob")
                );
                assert_eq!(
                    spec["trigger_route"]["filter"]["target"]["value"],
                    json!("/astronomy/**")
                );
                assert_eq!(
                    spec["filter_predicates"][0]["pointer"],
                    json!("above_horizon")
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
        assert_eq!(s.routines_status.as_deref(), Some("Captured 3 states"));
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
            Some("Scene activated: 1 confirmed, 1 rejected, 0 unresolved")
        );
        assert!(s.last_error.is_none());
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
