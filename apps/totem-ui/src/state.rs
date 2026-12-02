//! Pure functional state machine for `totem-ui`.
//!
//! `update(&mut State, Msg) -> Vec<Effect>` contains zero I/O or rendering calls so the exact
//! same transitions run natively, on `wasm32`, and in headless unit tests.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use rune::{AppHandle, ColorScheme, TextEdit, Tx};
use serde_json::{Value, json};

use crate::client::{ConnectionConfig, ServerSnapshot, run_effects};
use crate::fixtures::build_preview_bundle;
use crate::floorplan::FloorplanLayout;
use crate::protocol::{
    ApprovalDecisionRequest, Causality, Event, EventKind, Grant, GrantApprovalPayload,
    GrantAskPayload, Origin, Provenance, SafetyClass, SchemaDescriptor, StreamControl,
    SubmitRequestBody, ThingId, ThingRecord,
};

/// Default request deadline for `POST /v1/requests`.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;
/// Maximum retained events kept in the in-memory live stream ring buffer.
pub const MAX_EVENTS: usize = 500;
/// Thermostat setpoint bounds and step increment in degrees Celsius.
pub const THERMOSTAT_MIN_C: f64 = 10.0;
pub const THERMOSTAT_MAX_C: f64 = 30.0;
pub const THERMOSTAT_STEP_C: f64 = 0.5;

/// Spatial layout mode for the Home view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HomeLayout {
    Floorplan,
    #[default]
    Grid,
    List,
}

impl HomeLayout {
    pub const ALL: [HomeLayout; 3] = [HomeLayout::Floorplan, HomeLayout::Grid, HomeLayout::List];

    pub fn label(self) -> &'static str {
        match self {
            Self::Floorplan => "Floorplan",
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
    // Floorplan interactions & layout editor
    SelectFloorplanPin(Option<String>),
    ToggleFloorplanEditMode,
    SelectFloorplanEditRoom(Option<String>),
    BeginFloorplanPinDrag {
        path: String,
    },
    DragFloorplanPin {
        path: String,
        dx_norm: f32,
        dy_norm: f32,
    },
    EndFloorplanPinDrag {
        cancelled: bool,
    },
    MoveFloorplanPin {
        path: String,
        x: f32,
        y: f32,
    },
    RemoveFloorplanPin(String),
    AddFloorplanRoom,
    ResizeFloorplanRoom {
        room_id: String,
        dw: f32,
        dh: f32,
    },
    MoveFloorplanRoom {
        room_id: String,
        dx: f32,
        dy: f32,
    },
    RemoveFloorplanRoom(String),
    ResetFloorplanLayout,
    ToggleFloorplanJson,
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
    pub floorplan: FloorplanLayout,
    pub floorplan_selected_pin: Option<String>,
    pub pin_drag_origin: Option<(String, f32, f32)>,
    pub floorplan_edit_mode: bool,
    pub floorplan_selected_room: Option<String>,
    pub floorplan_new_room_name: TextEdit,
    pub floorplan_json_open: bool,
    pub routine_builder: RoutineBuilderState,
    pub next_flow_seq: u64,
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
            floorplan: FloorplanLayout::default_home(),
            floorplan_selected_pin: None,
            pin_drag_origin: None,
            floorplan_edit_mode: false,
            floorplan_selected_room: None,
            floorplan_new_room_name: TextEdit::new(""),
            floorplan_json_open: false,
            routine_builder: RoutineBuilderState::default(),
            next_flow_seq: 1,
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
    pub fn filtered_events(&self) -> Vec<&Event> {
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
            .iter()
            .rev()
            .filter(|ev| {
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
            state.selected_event_id = id;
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
            let payload = json!({ "on": on });
            let key = (path.clone(), "switch@1".to_owned());
            let previous = state.values.insert(key, payload.clone());
            if state.connection.is_connected() {
                vec![Effect::SendRequest {
                    body: SubmitRequestBody {
                        path: path.clone(),
                        schema: "switch@1".to_owned(),
                        payload,
                        deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                        caused_by: None,
                    },
                    rollback: Some(OptimisticRollback {
                        path,
                        schema: "switch@1".to_owned(),
                        previous,
                    }),
                }]
            } else {
                push_local_preview_event(state, &path, "switch@1", payload);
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
            let req_payload = json!({ "position": clamped });
            let label = if clamped <= 0.01 { "closed" } else { "open" };
            if !state.connection.is_connected() {
                state.values.insert(
                    (path.clone(), "cover@1".to_owned()),
                    json!({ "position": clamped, "state": label }),
                );
                if commit {
                    push_local_preview_event(state, &path, "cover@1", req_payload);
                }
                return Vec::new();
            }
            if commit {
                vec![Effect::SendRequest {
                    body: SubmitRequestBody {
                        path,
                        schema: "cover@1".to_owned(),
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
            if let Some(flow) = state.flows.iter_mut().find(|f| f.id == flow_id) {
                flow.active = !flow.active;
            }
            Vec::new()
        }
        Msg::SelectFloorplanPin(path) => {
            if state.floorplan_selected_pin == path {
                state.floorplan_selected_pin = None;
            } else {
                state.floorplan_selected_pin = path;
            }
            Vec::new()
        }
        Msg::ToggleFloorplanEditMode => {
            state.floorplan_edit_mode = !state.floorplan_edit_mode;
            state.pin_drag_origin = None;
            if state.floorplan_edit_mode {
                state.floorplan_selected_pin = None;
                if state.floorplan_selected_room.is_none() {
                    state.floorplan_selected_room =
                        state.floorplan.rooms.first().map(|r| r.id.clone());
                }
            } else {
                state.floorplan_selected_room = None;
                state.floorplan_json_open = false;
            }
            Vec::new()
        }
        Msg::SelectFloorplanEditRoom(room_id) => {
            state.floorplan_selected_room = room_id;
            Vec::new()
        }
        Msg::BeginFloorplanPinDrag { path } => {
            if let Some(pin) = state.floorplan.pins.iter().find(|p| p.path == path) {
                state.pin_drag_origin = Some((path.clone(), pin.x, pin.y));
                state.floorplan_selected_pin = Some(path);
            }
            Vec::new()
        }
        Msg::DragFloorplanPin {
            path,
            dx_norm,
            dy_norm,
        } => {
            if let Some((orig_path, ox, oy)) = &state.pin_drag_origin
                && orig_path == &path
            {
                let (nx, ny) = (ox + dx_norm, oy + dy_norm);
                state.floorplan.set_pin_position(&path, nx, ny);
            }
            Vec::new()
        }
        Msg::EndFloorplanPinDrag { cancelled } => {
            if cancelled
                && let Some((path, ox, oy)) = state.pin_drag_origin.take()
            {
                state.floorplan.set_pin_position(&path, ox, oy);
            } else {
                state.pin_drag_origin = None;
            }
            Vec::new()
        }
        Msg::MoveFloorplanPin { path, x, y } => {
            state.floorplan.set_pin_position(&path, x, y);
            Vec::new()
        }
        Msg::RemoveFloorplanPin(path) => {
            state.floorplan.remove_pin(&path);
            if state.floorplan_selected_pin.as_deref() == Some(path.as_str()) {
                state.floorplan_selected_pin = None;
            }
            Vec::new()
        }
        Msg::AddFloorplanRoom => {
            let name = state.floorplan_new_room_name.text.trim().to_owned();
            let id = state.floorplan.add_room(&name);
            state.floorplan_selected_room = Some(id);
            state.floorplan_new_room_name.clear();
            Vec::new()
        }
        Msg::ResizeFloorplanRoom { room_id, dw, dh } => {
            state.floorplan.resize_room(&room_id, dw, dh);
            Vec::new()
        }
        Msg::MoveFloorplanRoom { room_id, dx, dy } => {
            state.floorplan.move_room(&room_id, dx, dy);
            Vec::new()
        }
        Msg::RemoveFloorplanRoom(room_id) => {
            state.floorplan.remove_room(&room_id);
            if state.floorplan_selected_room.as_deref() == Some(room_id.as_str()) {
                state.floorplan_selected_room =
                    state.floorplan.rooms.first().map(|r| r.id.clone());
            }
            Vec::new()
        }
        Msg::ResetFloorplanLayout => {
            state.floorplan = FloorplanLayout::default_home();
            state.floorplan_selected_room = state.floorplan.rooms.first().map(|r| r.id.clone());
            Vec::new()
        }
        Msg::ToggleFloorplanJson => {
            state.floorplan_json_open = !state.floorplan_json_open;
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

            if let Some(edit_id) = state.routine_builder.editing_id.clone()
                && let Some(existing) = state.flows.iter_mut().find(|f| f.id == edit_id)
            {
                existing.name = name;
                existing.trigger_summary = trigger_summary;
                existing.action_summary = action_summary;
                existing.spec = Some(spec);
            } else {
                let seq = state.next_flow_seq;
                state.next_flow_seq = seq + 1;
                let id = format!("flow-custom-{seq}");
                state.flows.push(FlowSummary {
                    id,
                    name,
                    trigger_summary,
                    action_summary,
                    active: true,
                    spec: Some(spec),
                });
            }
            state.routine_builder.open = false;
            state.routine_builder.editing_id = None;
            Vec::new()
        }
        Msg::DeleteRoutine(flow_id) => {
            state.flows.retain(|f| f.id != flow_id);
            if state.routine_builder.editing_id.as_deref() == Some(flow_id.as_str()) {
                state.routine_builder.open = false;
                state.routine_builder.editing_id = None;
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
                    state.floorplan_selected_pin = None;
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
            state.floorplan_selected_pin = None;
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
            state.discovered.clear();
            state.setup_modal.bridge_id = None;
            state.setup_modal.token_input.clear();
            state.setup_modal.pairing_code.clear();
            state.floorplan = FloorplanLayout::from_things(&state.things);
            state.floorplan_selected_pin = None;
            state.pin_drag_origin = None;
            state.floorplan_edit_mode = false;
            state.selected_event_id = None;
            state.adapters = derive_adapters_from_snapshot(&state.things, &state.grants);
            vec![Effect::StartSse]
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
        Msg::EventReceived(event) => {
            apply_incoming_event(state, *event);
            Vec::new()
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

fn apply_incoming_event(state: &mut State, event: Event) {
    if state.events.iter().any(|e| e.id == event.id) {
        return;
    }

    if let EventKind::Rejection { ref reason, .. } = event.kind {
        state.last_error = Some(format!(
            "{} could not be updated: {reason}",
            human_thing_name(&event.path)
        ));
    } else if matches!(event.kind, EventKind::Fact)
        && !event.schema.starts_with("grant.")
        && event.schema != "request.rejected@1"
    {
        state.values.insert(
            (event.path.clone(), event.schema.clone()),
            event.payload.clone(),
        );
    }

    if event.schema == "grant.ask@1"
        && let Ok(ask) = serde_json::from_value::<GrantAskPayload>(event.payload.clone())
    {
        let req_payload = state
            .find_event(&ask.request_event_id)
            .map(|e| e.payload.clone());
        let headline =
            describe_approval_headline(&ask.principal, &ask.path, &ask.schema, req_payload.as_ref());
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
        && let Ok(decision) = serde_json::from_value::<GrantApprovalPayload>(event.payload.clone())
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

    if state.events.len() >= MAX_EVENTS {
        state.events.pop_front();
    }
    state.events.push_back(event);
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
                let pct = (level.clamp(0.0, 1.0) * 100.0).round() as u32;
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

/// Returns `true` when `thing` represents a consumer household device/sensor for the Home view.
///
/// Filters out internal adapters, bus/system internals, and Home Assistant diagnostic/utility
/// entities (`automation.*`, `update.*`, `tts.*`, `backup.*`, `hassio.*`, etc.) which belong in
/// System or Routines rather than Home rooms.
pub fn is_home_thing(thing: &ThingRecord) -> bool {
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
        "backup.",
        "backup_",
        "hassio.",
        "hassio_",
        "script.",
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
    !UTILITY_SEGMENTS.iter().any(|seg| lower.contains(seg))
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
        assert_eq!(effects, vec![Effect::StartSse]);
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
