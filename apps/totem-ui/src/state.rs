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

/// Routine (Flow) row displayed in the Routines view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSummary {
    pub id: String,
    pub name: String,
    pub trigger_summary: String,
    pub action_summary: String,
    pub active: bool,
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
            last_error: None,
            preview_mode: true,
        }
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

    /// Builds the clean human ROOMS list for the left rail (e.g. Entry, Garage, Kitchen, Living, Studio).
    pub fn rooms(&self) -> Vec<RoomNode> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for thing in &self.things {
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

    /// Returns Things filtered by active room and search query, grouped by room prefix.
    pub fn grouped_things(&self) -> Vec<(String, Vec<&ThingRecord>)> {
        let query = self.thing_search.text.trim().to_ascii_lowercase();
        let mut groups: BTreeMap<String, Vec<&ThingRecord>> = BTreeMap::new();
        for thing in &self.things {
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
    pub fn filtered_events(&self) -> Vec<&Event> {
        let query = self.event_search.text.trim().to_ascii_lowercase();
        self.events
            .iter()
            .rev()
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
                    let mut effects = Vec::new();
                    if is_on {
                        effects.push(Effect::SendRequest {
                            body: SubmitRequestBody {
                                path: path.clone(),
                                schema: "brightness@1".to_owned(),
                                payload: bright_payload,
                                deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
                                caused_by: None,
                            },
                            rollback: Some(OptimisticRollback {
                                path: path.clone(),
                                schema: "brightness@1".to_owned(),
                                previous: prev_bright,
                            }),
                        });
                    }
                    effects.push(Effect::SendRequest {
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
                    });
                    return effects;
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
            if state.preview_mode
                && let Some(flow) = state.flows.iter_mut().find(|f| f.id == flow_id)
            {
                flow.active = !flow.active;
            }
            Vec::new()
        }
        Msg::SnapshotLoaded(snap) => {
            state.preview_mode = false;
            state.last_error = None;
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
                    state.last_error = Some(format!("Timeline skipped {dropped} older events"));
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
    } else if !event.schema.starts_with("grant.") && event.schema != "request.rejected@1" {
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
            let pct = ev
                .payload
                .get("level")
                .and_then(Value::as_f64)
                .map(|l| (l.clamp(0.0, 1.0) * 100.0).round() as u32)
                .unwrap_or(0);
            format!("Dimmed to {pct}%")
        }
        "switch@1" => {
            let on = ev.payload.get("on").and_then(Value::as_bool).unwrap_or(false);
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
        _ => crate::protocol::summarize_payload(&ev.schema, &ev.payload),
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

/// Converts `/home/entry/front-lock` -> `"Front Lock"`.
pub fn human_thing_name(path: &str) -> String {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    leaf.split(['-', '_'])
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
