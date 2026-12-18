//! Adding, changing and removing integrations from Settings.
//!
//! Pure state machine: [`update`] takes one [`ManageMsg`] and returns the hub calls to make as
//! [`Effect::Admin`]. Every answer comes back as [`ManageMsg::Answer`], so a test (or a
//! snapshot scene) plays the hub by feeding the documented JSON straight in.

pub mod form;
pub mod qr;
pub mod samples;
pub mod scenes;
pub mod wire;

use rune::TextEdit;
use serde_json::{Map, Value, json};

use crate::integrations::{INTEGRATION_PATH_PREFIX, INTEGRATION_STATUS_SCHEMA};
use crate::protocol::is_safe_path_segment;
use crate::state::{Effect, Section, State, SystemTab};
use form::Form;
use wire::{
    AddKind, AdminFailure, CatalogEntry, EntryState, FoundItem, HomekitPairing,
    IntegrationSettings, PairingStatus, StepSpec,
};

/// How often a running pairing is asked for news.
pub const POLL_MS: u64 = 1_000;
/// The Apple Home integration's id: adding it shows its pairing code.
pub const APPLE_HOME_ID: &str = "homekit";

/// What the demo home says instead of pretending to change anything.
pub const DEMO_NOTICE: &str = "The demo home can't change integrations. Connect to your hub to add one.";
/// A hub without these routes.
pub const NOT_AVAILABLE: &str =
    "This hub can't add integrations from the app. Update the hub to add them here.";
/// A member's access token.
pub const ROOT_ONLY: &str =
    "This access token can't change integrations. Sign in with the one wrathd token prints.";
/// Settings from the hub's own config file.
pub const READ_ONLY: &str =
    "Managed by the hub's wrath.toml config file, so the app can't edit it. Change it there, then restart the hub.";
/// A part of the hub that reports a status, such as device discovery.
pub const HUB_PART: &str = "Part of the hub. It has no settings to change here.";
/// A cloud sign-in the app cannot do, when the hub gave no reason of its own.
pub const NEST_NOT_YET: &str = "Google Nest needs a sign-in with your Google account, which the app can't do. Add it to the hub's wrath.toml config file and restart the hub; the Google Nest guide shows how.";
/// Any other integration only the config file can add, when the hub gave no reason.
pub const CONFIG_FILE_ONLY: &str =
    "This app can't set this one up yet. Add it to the hub's wrath.toml config file, then restart the hub. Its guide shows how.";

/// HTTP method of one hub call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl AdminMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// What a hub call was for, so its answer lands in the right place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOp {
    Catalog,
    Found,
    Settings(String),
    Add(String),
    StartPairing(String),
    PollPairing(String),
    ContinuePairing(String),
    CancelPairing(String),
    Change(String),
    SetEnabled(String, bool),
    Remove(String),
    Homekit,
    /// The catalog again, for the selects on one form whose choices the hub lists as it sees
    /// them now (the serial ports plugged into it).
    Options(FormTarget),
    /// A room call; its answer goes to [`crate::rooms`].
    Rooms(crate::rooms::RoomOp, u64),
}

/// One call to `/v1/integrations/...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCall {
    pub op: AdminOp,
    pub method: AdminMethod,
    /// Starts with `/v1/`.
    pub path: String,
    pub body: Option<Value>,
    /// Wait this long before sending (pairing polls).
    pub delay_ms: u64,
}

fn call(op: AdminOp, method: AdminMethod, path: String, body: Option<Value>) -> Effect {
    Effect::Admin(AdminCall {
        op,
        method,
        path,
        body,
        delay_ms: 0,
    })
}

/// Something the hub is asked for, and where it stands.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Load<T> {
    #[default]
    Idle,
    Loading,
    Ready(T),
    Failed(String),
}

impl<T> Load<T> {
    pub fn ready(&self) -> Option<&T> {
        match self {
            Self::Ready(v) => Some(v),
            _ => None,
        }
    }
}

/// Only these two destinations offer the pairing code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleBack {
    List,
    Details,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ManagePage {
    List { notice: Option<String> },
    Picker,
    Add(Box<Adding>),
    Details(DetailsScreen),
    AppleHome { back: AppleBack },
}

impl Default for ManagePage {
    fn default() -> Self {
        Self::List { notice: None }
    }
}

/// Which form an input belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormTarget {
    /// The add form.
    Add,
    /// Inputs a pairing step asks for.
    Step,
    /// Change settings.
    Change,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PairingStep {
    pub spec: StepSpec,
    pub form: Form,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PendingPairingOp {
    Continue(PairingStep),
    Cancel,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PairingPhase {
    Waiting(PairingStep),
    Pending(PendingPairingOp),
    Polling(Option<PairingStep>),
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PairingView {
    pub pairing_id: String,
    pub phase: PairingPhase,
    pub message: Option<String>,
}

impl PairingView {
    fn take_step(&mut self) -> Option<PairingStep> {
        match std::mem::replace(&mut self.phase, PairingPhase::Failed) {
            PairingPhase::Waiting(step) | PairingPhase::Pending(PendingPairingOp::Continue(step)) => Some(step),
            PairingPhase::Polling(step) => step,
            _ => None,
        }
    }

    pub fn step(&self) -> Option<&PairingStep> {
        match &self.phase {
            PairingPhase::Waiting(step) | PairingPhase::Pending(PendingPairingOp::Continue(step))
            | PairingPhase::Polling(Some(step)) => Some(step),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AddingScreen {
    Form { error: Option<String> },
    Sending,
    Pairing(Box<PairingView>),
    Added(Option<Value>),
}

/// Keep the original inputs for validation errors and pairing retries.
#[derive(Debug, Clone, PartialEq)]
pub struct Adding {
    pub entry: CatalogEntry,
    pub form: Form,
    pub found_id: Option<String>,
    pub screen: AddingScreen,
}

impl Adding {
    pub fn error(&self) -> Option<&str> {
        match &self.screen {
            AddingScreen::Form { error } => error.as_deref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum DetailsOp {
    #[default]
    Idle,
    Editing(Form),
    Submitting(Form),
    ConfirmingRemove,
    Removing,
    Toggling { target: bool },
}

impl DetailsOp {
    pub fn busy(&self) -> bool {
        matches!(self, Self::Submitting(_) | Self::Removing | Self::Toggling { .. })
    }

    pub fn form(&self) -> Option<&Form> {
        match self {
            Self::Editing(form) | Self::Submitting(form) => Some(form),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Details {
    pub id: String,
    pub settings: IntegrationSettings,
    pub op: DetailsOp,
    pub error: Option<String>,
    pub notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DetailsScreen {
    Loading { id: String },
    Ready(Box<Details>),
    Unavailable { id: String, message: String },
}

impl DetailsScreen {
    pub fn id(&self) -> &str {
        match self {
            Self::Loading { id } | Self::Unavailable { id, .. } => id,
            Self::Ready(details) => &details.id,
        }
    }

    fn loaded(id: String, settings: Result<IntegrationSettings, String>) -> Self {
        match settings {
            Ok(settings) => Self::Ready(Box::new(Details { id, settings, op: DetailsOp::Idle, error: None, notice: None })),
            Err(message) => Self::Unavailable { id, message },
        }
    }
}

impl ManagePage {
    fn adding_mut(&mut self) -> Option<&mut Adding> {
        match self {
            Self::Add(adding) => Some(adding),
            _ => None,
        }
    }

    fn details_mut(&mut self) -> Option<&mut Details> {
        match self {
            Self::Details(DetailsScreen::Ready(details)) => Some(details),
            _ => None,
        }
    }

    fn form_mut(&mut self, target: FormTarget) -> Option<&mut Form> {
        match target {
            FormTarget::Add => {
                let adding = self.adding_mut()?;
                matches!(adding.screen, AddingScreen::Form { .. }).then_some(&mut adding.form)
            }
            FormTarget::Step => {
                let AddingScreen::Pairing(view) = &mut self.adding_mut()?.screen else { return None };
                let PairingPhase::Waiting(step) = &mut view.phase else { return None };
                Some(&mut step.form)
            }
            FormTarget::Change => match &mut self.details_mut()?.op {
                DetailsOp::Editing(form) => Some(form),
                _ => None,
            },
        }
    }
}

/// Settings > Integrations, beside the rest of [`State`].
#[derive(Debug, Clone, Default)]
pub struct ManageUi {
    pub page: ManagePage,
    pub catalog: Load<Vec<CatalogEntry>>,
    /// Why this hub or token cannot add integrations, when that is known.
    pub unavailable: Option<String>,
    pub found: Vec<FoundItem>,
    found_loading: bool,
    pub search: TextEdit,
    pub homekit: Load<(HomekitPairing, Option<rune::Pixels>)>,
    /// Stands in for an input that no longer exists, so a late edit has somewhere to go.
    scratch: TextEdit,
}

impl ManageUi {
    /// Forgets everything that belongs to the hub the app was connected to.
    pub fn clear_hub_state(&mut self) {
        *self = Self {
            search: std::mem::take(&mut self.search),
            ..Self::default()
        };
    }

    pub fn entry(&self, id: &str) -> Option<&CatalogEntry> {
        self.catalog.ready()?.iter().find(|e| e.id == id)
    }

    /// Found items worth offering: not added, for an integration the catalog lists, and each
    /// device once (the hub can see one device more than once, under several found ids and
    /// with different ports: one address is one device to an integration).
    pub fn offers(&self) -> Vec<&FoundItem> {
        let mut out: Vec<&FoundItem> = Vec::new();
        for item in self
            .found
            .iter()
            .filter(|f| !f.already_added)
            .filter(|f| match self.entry(&f.integration) {
                Some(entry) => !entry.is_added(),
                None => self.catalog.ready().is_none(),
            })
        {
            let same = |o: &&FoundItem| {
                o.integration == item.integration
                    && if item.address.is_empty() { o.values == item.values } else { o.address == item.address }
            };
            match out.iter().position(same) {
                // Keep the one seen most recently: its found id is the freshest.
                Some(i) if item.last_seen_ms > out[i].last_seen_ms => out[i] = item,
                Some(_) => {}
                None => out.push(item),
            }
        }
        out
    }

    /// `true` for a running part of the hub itself (device discovery, say): it reports a
    /// status but is not in the catalog, so it has nothing to change or remove.
    pub fn is_hub_part(&self, id: &str) -> bool {
        self.catalog.ready().is_some_and(|list| !list.iter().any(|e| e.id == id))
    }

    pub fn adding(&self) -> Option<&Adding> {
        match &self.page {
            ManagePage::Add(adding) => Some(adding),
            _ => None,
        }
    }

    pub fn details(&self) -> Option<&Details> {
        match &self.page {
            ManagePage::Details(DetailsScreen::Ready(details)) => Some(details),
            _ => None,
        }
    }

    pub fn form(&self, target: FormTarget) -> Option<&Form> {
        match target {
            FormTarget::Add => self.adding().map(|a| &a.form),
            FormTarget::Step => {
                let AddingScreen::Pairing(view) = &self.adding()?.screen else { return None };
                Some(&view.step()?.form)
            }
            FormTarget::Change => self.details()?.op.form(),
        }
    }

    /// Late edits for a closed input only reach scratch.
    pub fn edit_for(&mut self, target: FormTarget, key: &str) -> &mut TextEdit {
        let form = self.page.form_mut(target);
        match form.and_then(|f| f.field_mut(key)) {
            Some(field) => &mut field.text,
            None => &mut self.scratch,
        }
    }
}

/// Every press and every hub answer on Settings > Integrations.
#[derive(Debug, Clone)]
pub enum ManageMsg {
    /// Back to the list.
    ShowList,
    /// "Add an integration": the searchable catalog.
    OpenPicker,
    /// Asks the hub for the catalog again after it failed.
    ReloadCatalog,
    ClearSearch,
    /// Opens the form for one catalog entry.
    Choose(String),
    /// Opens the form for one device found on the network, prefilled.
    AddFound(String),
    SetToggle {
        target: FormTarget,
        key: String,
        on: bool,
    },
    SetChoice {
        target: FormTarget,
        key: String,
        value: String,
    },
    /// An input changed: its old error no longer applies.
    Edited {
        target: FormTarget,
        key: String,
    },
    /// A group's "Add another": one more empty copy of its fields.
    AddItem {
        target: FormTarget,
        key: String,
    },
    /// Removes one copy of a group's fields.
    RemoveItem {
        target: FormTarget,
        key: String,
        index: usize,
    },
    /// Asks the hub again for what a select offers ("Look again" after plugging something in).
    ReloadOptions(FormTarget),
    /// A saved password or key: show the input for a new one.
    ReplaceSecret {
        target: FormTarget,
        key: String,
    },
    /// A saved password or key: ask the hub to forget it when the change is saved.
    ForgetSecret {
        target: FormTarget,
        key: String,
    },
    /// A saved password or key: keep it after all.
    KeepSecret {
        target: FormTarget,
        key: String,
    },
    /// Sends the add form (or starts pairing).
    Submit,
    /// The person did the physical step.
    ContinuePairing,
    /// Starts the same pairing again after it failed.
    RetryPairing,
    /// Leaves the add flow, cancelling a pairing that is still open.
    CancelAdd,
    /// Leaves the result.
    Done,
    OpenDetails(String),
    StartChange,
    CancelChange,
    SubmitChange,
    SetEnabled(bool),
    ArmRemove,
    CancelRemove,
    ConfirmRemove,
    /// The Apple Home code and QR.
    OpenAppleHome,
    /// The hub answered one call.
    Answer {
        op: AdminOp,
        result: Result<Value, AdminFailure>,
    },
}

/// Called whenever Settings > Integrations comes into view.
pub fn on_shown(state: &mut State) -> Vec<Effect> {
    if state.connection.is_demo() {
        if state.manage.catalog == Load::Idle {
            state.manage.catalog = Load::Ready(samples::catalog());
            state.manage.found = samples::found();
        }
        return Vec::new();
    }
    if !state.connection.is_connected() || state.manage.unavailable.is_some() {
        return Vec::new();
    }
    let mut effects = Vec::new();
    if matches!(state.manage.catalog, Load::Idle | Load::Failed(_)) {
        state.manage.catalog = Load::Loading;
        effects.push(call(
            AdminOp::Catalog,
            AdminMethod::Get,
            "/v1/integrations/catalog".to_owned(),
            None,
        ));
    }
    if !state.manage.found_loading {
        state.manage.found_loading = true;
        effects.push(call(
            AdminOp::Found,
            AdminMethod::Get,
            "/v1/integrations/found".to_owned(),
            None,
        ));
    }
    effects
}

/// `true` when Settings > Integrations is what the person is looking at.
pub fn is_shown(state: &State) -> bool {
    state.section == Section::System && state.system_tab == SystemTab::Integrations
}

fn show_settings(state: &mut State) {
    state.section = Section::System;
    state.system_tab = SystemTab::Integrations;
}

/// The single transition function for [`ManageMsg`].
pub fn update(state: &mut State, msg: ManageMsg) -> Vec<Effect> {
    match msg {
        ManageMsg::ShowList | ManageMsg::OpenPicker => {
            let mut effects = leave_add(state);
            state.manage.page = if matches!(msg, ManageMsg::OpenPicker) {
                ManagePage::Picker
            } else {
                ManagePage::default()
            };
            show_settings(state);
            effects.extend(on_shown(state));
            effects
        }
        ManageMsg::ReloadCatalog => {
            if matches!(state.manage.catalog, Load::Failed(_)) {
                state.manage.catalog = Load::Idle;
            }
            on_shown(state)
        }
        ManageMsg::ClearSearch => {
            state.manage.search = TextEdit::new("");
            Vec::new()
        }
        ManageMsg::Choose(id) => match state.manage.entry(&id).cloned() {
            Some(entry) => begin_add(state, entry, &Map::new(), None),
            None => Vec::new(),
        },
        ManageMsg::AddFound(found_id) => {
            let Some(found) = state.manage.found.iter().find(|f| f.found_id == found_id).cloned()
            else {
                return Vec::new();
            };
            match state.manage.entry(&found.integration).cloned() {
                Some(entry) => begin_add(state, entry, &found.values, Some(found.found_id)),
                None => Vec::new(),
            }
        }
        ManageMsg::SetToggle { target, key, on } => {
            if let Some(field) = state.manage.page.form_mut(target).and_then(|f| f.field_mut(&key)) {
                field.on = on;
                field.error = None;
            }
            Vec::new()
        }
        ManageMsg::SetChoice { target, key, value } => {
            if let Some(field) = state.manage.page.form_mut(target).and_then(|f| f.field_mut(&key)) {
                field.choice = Some(value);
                field.error = None;
            }
            Vec::new()
        }
        ManageMsg::Edited { target, key } => {
            if let Some(form) = state.manage.page.form_mut(target) {
                if let Some(field) = form.field_mut(&key) {
                    field.error = None;
                }
                // A renamed device no longer has the password the hub saved for it.
                form.refresh_all_saved_secrets();
            }
            Vec::new()
        }
        ManageMsg::AddItem { target, key } => {
            if let Some(form) = state.manage.page.form_mut(target) {
                form.add_item(&key);
            }
            Vec::new()
        }
        ManageMsg::RemoveItem { target, key, index } => {
            if let Some(form) = state.manage.page.form_mut(target) {
                form.remove_item(&key, index);
            }
            Vec::new()
        }
        ManageMsg::ReloadOptions(target) => reload_options(state, target),
        ManageMsg::ReplaceSecret { target, key } => {
            if let Some(form) = state.manage.page.form_mut(target) {
                form.replace_secret(&key);
            }
            Vec::new()
        }
        ManageMsg::ForgetSecret { target, key } => {
            if let Some(form) = state.manage.page.form_mut(target) {
                form.forget_secret(&key);
            }
            Vec::new()
        }
        ManageMsg::KeepSecret { target, key } => {
            if let Some(form) = state.manage.page.form_mut(target) {
                form.keep_secret(&key);
            }
            Vec::new()
        }
        ManageMsg::Submit => submit(state),
        ManageMsg::ContinuePairing => continue_pairing(state),
        ManageMsg::RetryPairing => {
            let Some(adding) = state.manage.page.adding_mut() else { return Vec::new() };
            if !matches!(&adding.screen, AddingScreen::Pairing(view) if view.phase == PairingPhase::Failed) {
                return Vec::new();
            }
            adding.screen = AddingScreen::Form { error: None };
            submit(state)
        }
        ManageMsg::CancelAdd => {
            let Some(adding) = state.manage.adding() else { return Vec::new() };
            let back = if adding.found_id.is_some() { ManagePage::default() } else { ManagePage::Picker };
            let effects = leave_add(state);
            state.manage.page = back;
            effects
        }
        ManageMsg::Done => {
            if state.manage.adding().is_some_and(|a| matches!(a.screen, AddingScreen::Added(_))) {
                state.manage.page = ManagePage::default();
            }
            Vec::new()
        }
        ManageMsg::OpenDetails(id) => open_details(state, id),
        ManageMsg::StartChange => {
            let Some(details) = state.manage.details() else { return Vec::new() };
            let entry = state.manage.entry(&details.id).cloned();
            let Some(details) = state.manage.page.details_mut() else { return Vec::new() };
            if details.op != DetailsOp::Idle { return Vec::new() }
            if let Some(entry) = entry && !details.settings.read_only() {
                details.op = DetailsOp::Editing(Form::for_change(&entry, &details.settings));
                details.error = None;
                details.notice = None;
            } else {
                details.error = Some("This integration's settings can't be changed from the app.".to_owned());
            }
            Vec::new()
        }
        ManageMsg::CancelChange => {
            if let Some(details) = state.manage.page.details_mut() && matches!(details.op, DetailsOp::Editing(_)) {
                details.op = DetailsOp::Idle;
                details.error = None;
            }
            Vec::new()
        }
        ManageMsg::SubmitChange => submit_change(state),
        ManageMsg::SetEnabled(enabled) => {
            let Some(id) = begin_details_action(state, DetailsOp::Toggling { target: enabled }) else {
                return Vec::new();
            };
            vec![call(
                AdminOp::SetEnabled(id.clone(), enabled),
                AdminMethod::Patch,
                format!("/v1/integrations/{id}"),
                Some(json!({ "enabled": enabled })),
            )]
        }
        ManageMsg::ArmRemove => {
            if let Some(details) = state.manage.page.details_mut()
                && details.op == DetailsOp::Idle && !details.settings.read_only()
            {
                details.op = DetailsOp::ConfirmingRemove;
                details.error = None;
                details.notice = None;
            }
            Vec::new()
        }
        ManageMsg::CancelRemove => {
            if let Some(details) = state.manage.page.details_mut() && details.op == DetailsOp::ConfirmingRemove {
                details.op = DetailsOp::Idle;
            }
            Vec::new()
        }
        ManageMsg::ConfirmRemove => {
            let Some(id) = begin_details_action(state, DetailsOp::Removing) else { return Vec::new() };
            vec![call(
                AdminOp::Remove(id.clone()),
                AdminMethod::Delete,
                format!("/v1/integrations/{id}"),
                None,
            )]
        }
        ManageMsg::OpenAppleHome => {
            let back = match state.manage.page {
                ManagePage::AppleHome { back } => back,
                ManagePage::Details(_) => AppleBack::Details,
                _ => AppleBack::List,
            };
            let mut effects = leave_add(state);
            state.manage.page = ManagePage::AppleHome { back };
            effects.extend(load_homekit(state));
            effects
        }
        ManageMsg::Answer { op, result } => answer(state, op, result),
    }
}

fn begin_add(
    state: &mut State,
    entry: CatalogEntry,
    prefill: &Map<String, Value>,
    found_id: Option<String>,
) -> Vec<Effect> {
    let effects = leave_add(state);
    state.manage.page = ManagePage::Add(Box::new(Adding {
        form: Form::for_add(&entry.fields, prefill),
        entry,
        found_id,
        screen: AddingScreen::Form { error: None },
    }));
    show_settings(state);
    effects
}

/// Asks the hub for its catalog again, which lists what a select offers as the hub sees it now
/// (the serial ports plugged into it, say), for the open form's empty selects.
fn reload_options(state: &mut State, target: FormTarget) -> Vec<Effect> {
    if !state.connection.is_connected() {
        return Vec::new();
    }
    let Some(form) = state.manage.page.form_mut(target) else {
        return Vec::new();
    };
    form.empty_selects_loading();
    vec![call(
        AdminOp::Options(target),
        AdminMethod::Get,
        "/v1/integrations/catalog".to_owned(),
        None,
    )]
}

/// Closes the add flow; cancels a pairing that is still open on the hub.
fn leave_add(state: &mut State) -> Vec<Effect> {
    let Some(adding) = state.manage.page.adding_mut() else { return Vec::new() };
    adding.form.forget_secrets();
    match &mut adding.screen {
        AddingScreen::Pairing(p)
            if !matches!(p.phase, PairingPhase::Failed | PairingPhase::Pending(PendingPairingOp::Cancel))
                && is_safe_path_segment(&p.pairing_id) =>
        {
            p.phase = PairingPhase::Pending(PendingPairingOp::Cancel);
            vec![call(
                AdminOp::CancelPairing(p.pairing_id.clone()),
                AdminMethod::Delete,
                format!("/v1/integrations/pairing/{}", p.pairing_id),
                None,
            )]
        }
        _ => Vec::new(),
    }
}

/// Why an entry cannot be added from the app, in words; `None` when it can.
pub fn not_addable_reason(entry: &CatalogEntry) -> Option<String> {
    if !entry.allowed {
        return Some(
            entry
                .blocked_reason
                .clone()
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| "This hub doesn't allow adding this integration.".to_owned()),
        );
    }
    match entry.add {
        AddKind::Form | AddKind::Pairing => None,
        AddKind::ConfigFile | AddKind::Unknown => Some(
            entry
                .blocked_reason
                .clone()
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| {
                    if entry.id == "nest" {
                        NEST_NOT_YET.to_owned()
                    } else {
                        CONFIG_FILE_ONLY.to_owned()
                    }
                }),
        ),
    }
}

fn submit(state: &mut State) -> Vec<Effect> {
    let preview = state.connection.is_demo();
    let Some(adding) = state.manage.page.adding_mut() else {
        return Vec::new();
    };
    if !matches!(adding.screen, AddingScreen::Form { .. }) || not_addable_reason(&adding.entry).is_some() {
        return Vec::new();
    }
    let Some(values) = adding.form.values() else {
        return Vec::new();
    };
    if preview {
        adding.screen = AddingScreen::Form { error: Some(DEMO_NOTICE.to_owned()) };
        return Vec::new();
    }
    let id = adding.entry.id.clone();
    if !is_safe_path_segment(&id) {
        return Vec::new();
    }
    let body = json!({ "values": values, "found_id": adding.found_id });
    adding.screen = AddingScreen::Sending;
    let (op, path) = if adding.entry.add == AddKind::Pairing {
        (AdminOp::StartPairing(id.clone()), format!("/v1/integrations/{id}/pairing"))
    } else {
        (AdminOp::Add(id.clone()), format!("/v1/integrations/{id}"))
    };
    vec![call(op, AdminMethod::Post, path, Some(body))]
}

fn continue_pairing(state: &mut State) -> Vec<Effect> {
    let Some(adding) = state.manage.page.adding_mut() else {
        return Vec::new();
    };
    let AddingScreen::Pairing(view) = &mut adding.screen else {
        return Vec::new();
    };
    let PairingPhase::Waiting(step) = &mut view.phase else { return Vec::new() };
    if !is_safe_path_segment(&view.pairing_id) { return Vec::new() }
    let Some(values) = step.form.values() else { return Vec::new() };
    let Some(step) = view.take_step() else { return Vec::new() };
    view.phase = PairingPhase::Pending(PendingPairingOp::Continue(step));
    view.message = None;
    vec![call(
        AdminOp::ContinuePairing(view.pairing_id.clone()),
        AdminMethod::Post,
        format!("/v1/integrations/pairing/{}", view.pairing_id),
        Some(json!({ "values": values })),
    )]
}

fn poll(pairing_id: &str) -> Effect {
    Effect::Admin(AdminCall {
        op: AdminOp::PollPairing(pairing_id.to_owned()),
        method: AdminMethod::Get,
        path: format!("/v1/integrations/pairing/{pairing_id}"),
        body: None,
        delay_ms: POLL_MS,
    })
}

fn open_details(state: &mut State, id: String) -> Vec<Effect> {
    show_settings(state);
    let mut effects = leave_add(state);
    effects.extend(on_shown(state));
    let screen = if state.manage.is_hub_part(&id) {
        DetailsScreen::Unavailable { id, message: HUB_PART.to_owned() }
    } else if state.connection.is_demo() {
        let settings = samples::settings(&id).ok_or_else(|| "No saved settings for this integration.".to_owned());
        DetailsScreen::loaded(id, settings)
    } else if is_safe_path_segment(&id) {
        effects.push(call(
            AdminOp::Settings(id.clone()),
            AdminMethod::Get,
            format!("/v1/integrations/{id}/settings"),
            None,
        ));
        DetailsScreen::Loading { id }
    } else {
        DetailsScreen::Unavailable { id, message: "This integration can't be changed from the app.".to_owned() }
    };
    state.manage.page = ManagePage::Details(screen);
    effects
}

fn begin_details_action(state: &mut State, next: DetailsOp) -> Option<String> {
    let details = state.manage.page.details_mut()?;
    if !matches!((&details.op, &next),
        (DetailsOp::Idle, DetailsOp::Toggling { .. }) | (DetailsOp::ConfirmingRemove, DetailsOp::Removing))
        || !is_safe_path_segment(&details.id) || details.settings.read_only() {
        return None;
    }
    if state.connection.is_demo() {
        details.error = Some(DEMO_NOTICE.to_owned());
        details.op = DetailsOp::Idle;
        return None;
    }
    details.op = next;
    details.error = None;
    details.notice = None;
    Some(details.id.clone())
}

fn submit_change(state: &mut State) -> Vec<Effect> {
    let Some(details) = state.manage.page.details_mut() else { return Vec::new() };
    let DetailsOp::Editing(form) = &mut details.op else { return Vec::new() };
    let Some(values) = form.values() else { return Vec::new() };
    let clear = form.clear_secrets();
    if state.connection.is_demo() {
        details.error = Some(DEMO_NOTICE.to_owned());
        return Vec::new();
    }
    if !is_safe_path_segment(&details.id) {
        return Vec::new();
    }
    details.op = DetailsOp::Submitting(std::mem::take(form));
    details.error = None;
    let id = details.id.clone();
    vec![call(
        AdminOp::Change(id.clone()),
        AdminMethod::Patch,
        format!("/v1/integrations/{id}"),
        Some(if clear.is_empty() {
            json!({ "values": values })
        } else {
            json!({ "values": values, "clear_secrets": clear })
        }),
    )]
}

fn load_homekit(state: &mut State) -> Vec<Effect> {
    if state.connection.is_demo() {
        return answer(state, AdminOp::Homekit, Ok(samples::homekit_json()));
    }
    state.manage.homekit = Load::Loading;
    vec![call(
        AdminOp::Homekit,
        AdminMethod::Get,
        "/v1/integrations/homekit/pairing".to_owned(),
        None,
    )]
}

/// Records an integration status the hub returned with an answer, unless the live stream
/// already brought a newer one.
fn apply_status(state: &mut State, payload: &Value) {
    let Some(id) = payload.get("id").and_then(Value::as_str) else {
        return;
    };
    if !is_safe_path_segment(id) {
        return;
    }
    let key = (format!("{INTEGRATION_PATH_PREFIX}{id}"), INTEGRATION_STATUS_SCHEMA.to_owned());
    let since = |v: &Value| v.get("since_ms").and_then(Value::as_u64);
    let newer = match state.values.get(&key) {
        Some(current) => match (since(payload), since(current)) {
            (Some(new), Some(old)) => new >= old,
            (_, None) => true,
            (None, Some(_)) => false,
        },
        None => true,
    };
    if newer {
        state.values.insert(key, payload.clone());
    }
}

fn set_entry_state(state: &mut State, id: &str, entry_state: EntryState) {
    if let Load::Ready(list) = &mut state.manage.catalog
        && let Some(entry) = list.iter_mut().find(|e| e.id == id)
    {
        entry.state = entry_state;
    }
}

fn display_name(state: &State, id: &str) -> String {
    let status = crate::integrations::collect(&state.values)
        .into_iter()
        .find(|s| s.id == id)
        .map(|s| s.name);
    status
        .or_else(|| state.manage.entry(id).map(|e| e.name.clone()))
        .unwrap_or_else(|| id.to_owned())
}

/// The add finished: show the result, put the integration in the list as it starts.
fn added(state: &mut State, status: Option<Value>) -> Vec<Effect> {
    let Some(adding) = state.manage.page.adding_mut() else {
        return Vec::new();
    };
    adding.form.forget_secrets();
    adding.screen = AddingScreen::Added(status.clone());
    let id = adding.entry.id.clone();
    let found_id = adding.found_id.clone();
    if let Some(status) = &status {
        apply_status(state, status);
    }
    set_entry_state(state, &id, EntryState::Added);
    state.manage.found.retain(|f| f.integration != id && Some(&f.found_id) != found_id.as_ref());
    if id == APPLE_HOME_ID {
        // Adding Apple Home turns the bridge on; what the person needs next is its code.
        state.manage.page = ManagePage::AppleHome { back: AppleBack::List };
        return load_homekit(state);
    }
    Vec::new()
}

fn answer(state: &mut State, op: AdminOp, result: Result<Value, AdminFailure>) -> Vec<Effect> {
    if let Err(failure) = &result
        && failure.code == "root_only"
    {
        state.manage.unavailable = Some(ROOT_ONLY.to_owned());
    }
    match op {
        AdminOp::Catalog => {
            state.manage.catalog = match result {
                Ok(body) => Load::Ready(wire::catalog_from(&body)),
                Err(f) if f.not_available() => {
                    state.manage.unavailable = Some(NOT_AVAILABLE.to_owned());
                    Load::Idle
                }
                Err(f) if f.code == "root_only" => Load::Idle,
                Err(f) => Load::Failed(f.message),
            };
            Vec::new()
        }
        AdminOp::Found => {
            state.manage.found_loading = false;
            // The found list is a hint; without it the picker still works.
            state.manage.found = result.map(|b| wire::found_from(&b)).unwrap_or_default();
            Vec::new()
        }
        AdminOp::Settings(id) => {
            let ManagePage::Details(screen) = &mut state.manage.page else { return Vec::new() };
            if screen.id() != id { return Vec::new() }
            let settings = match result {
                Ok(body) => wire::settings_from(&body).ok_or_else(|| "The hub sent settings the app can't read.".to_owned()),
                Err(f) if f.not_available() => Err(NOT_AVAILABLE.to_owned()),
                Err(f) if f.code == "root_only" => Err(ROOT_ONLY.to_owned()),
                Err(f) if f.code == "unknown_integration" => Err(HUB_PART.to_owned()),
                Err(f) => Err(f.message),
            };
            match screen {
                DetailsScreen::Loading { .. } => *screen = DetailsScreen::loaded(id, settings),
                DetailsScreen::Ready(details) if details.op == DetailsOp::Idle => match settings {
                    Ok(settings) => details.settings = settings,
                    Err(message) => details.error = Some(message),
                },
                _ => {}
            }
            Vec::new()
        }
        AdminOp::Add(ref id) | AdminOp::StartPairing(ref id) => {
            let Some(adding) = state.manage.page.adding_mut().filter(|a| a.entry.id == *id) else {
                return Vec::new();
            };
            if adding.screen != AddingScreen::Sending
                || matches!(op, AdminOp::StartPairing(_)) != (adding.entry.add == AddKind::Pairing)
            {
                return Vec::new();
            }
            match result {
                Ok(body) => match wire::pairing_from(&body) {
                    Some(pairing) => pairing_update(state, pairing),
                    None => added(state, wire::added_status(&body)),
                },
                Err(failure) => {
                    refuse(adding, &failure);
                    Vec::new()
                }
            }
        }
        AdminOp::ContinuePairing(ref pid) | AdminOp::PollPairing(ref pid) => {
            let Some(view) = current_pairing(state, pid) else { return Vec::new() };
            if !matches!((&op, &view.phase),
                (AdminOp::ContinuePairing(_), PairingPhase::Pending(PendingPairingOp::Continue(_)))
                | (AdminOp::PollPairing(_), PairingPhase::Polling(_)))
            {
                return Vec::new();
            }
            match result {
                Ok(body) => {
                    if let Some(pairing) = wire::pairing_from(&body).filter(|p| p.pairing_id == *pid) {
                        return pairing_update(state, pairing);
                    }
                    view.phase = PairingPhase::Failed;
                    view.message = Some("The hub sent a pairing step the app can't read.".to_owned());
                }
                Err(failure) if failure.code == "pairing_not_found" || failure.status == 404 => {
                    view.phase = PairingPhase::Failed;
                    view.message = Some("This pairing ran out of time. Start it again.".to_owned());
                }
                Err(failure) => {
                    if let Some(mut step) = view.take_step() {
                        let field = failure.field.as_deref().is_some_and(|f| step.form.set_error(f, &failure.message));
                        if failure.code == "button_not_pressed" || field || failure.status == 422 {
                            view.phase = PairingPhase::Waiting(step);
                            view.message = (!field).then_some(failure.message);
                            return Vec::new();
                        }
                    }
                    view.phase = PairingPhase::Failed;
                    view.message = Some(failure.message);
                }
            }
            Vec::new()
        }
        AdminOp::CancelPairing(_) => Vec::new(),
        AdminOp::Change(id) => {
            let Some(details) = state.manage.page.details_mut().filter(|d| d.id == id) else {
                return Vec::new();
            };
            let DetailsOp::Submitting(form) = &mut details.op else { return Vec::new() };
            match result {
                Ok(body) => {
                    form.forget_secrets();
                    details.op = DetailsOp::Idle;
                    let name = display_name(state, &id);
                    let status = wire::added_status(&body);
                    if let Some(details) = state.manage.page.details_mut() {
                        details.notice = Some(format!("Saved. {name} restarts with the new settings."));
                    }
                    if let Some(status) = status {
                        apply_status(state, &status);
                    }
                    // Read back what the hub kept.
                    vec![call(
                        AdminOp::Settings(id.clone()),
                        AdminMethod::Get,
                        format!("/v1/integrations/{id}/settings"),
                        None,
                    )]
                }
                Err(failure) => {
                    let to_field = failure.field.as_deref().is_some_and(|key| form.set_error(key, &failure.message));
                    details.op = DetailsOp::Editing(std::mem::take(form));
                    if !to_field {
                        details.error = Some(failure.message);
                    }
                    Vec::new()
                }
            }
        }
        AdminOp::SetEnabled(id, enabled) => {
            let Some(details) = state.manage.page.details_mut().filter(|d| d.id == id) else {
                return Vec::new();
            };
            if details.op != (DetailsOp::Toggling { target: enabled }) { return Vec::new() }
            details.op = DetailsOp::Idle;
            match result {
                Ok(body) => {
                    details.settings.enabled = enabled;
                    if let Some(status) = wire::added_status(&body) {
                        apply_status(state, &status);
                    }
                }
                Err(failure) => details.error = Some(failure.message),
            }
            Vec::new()
        }
        AdminOp::Remove(id) => {
            if !state.manage.details().is_some_and(|d| d.id == id && d.op == DetailsOp::Removing) {
                return Vec::new();
            }
            let name = display_name(state, &id);
            match result {
                Ok(_) => {
                    state.values.remove(&(
                        format!("{INTEGRATION_PATH_PREFIX}{id}"),
                        INTEGRATION_STATUS_SCHEMA.to_owned(),
                    ));
                    set_entry_state(state, &id, EntryState::NotAdded);
                    state.manage.page = ManagePage::List { notice: Some(format!("{name} was removed.")) };
                    on_shown(state)
                }
                Err(failure) => {
                    if let Some(details) = state.manage.page.details_mut().filter(|d| d.id == id) {
                        details.op = DetailsOp::Idle;
                        details.error = Some(failure.message);
                    }
                    Vec::new()
                }
            }
        }
        AdminOp::Options(target) => {
            let id = match target {
                FormTarget::Add | FormTarget::Step => state.manage.adding().map(|a| a.entry.id.clone()),
                FormTarget::Change => state.manage.details().map(|d| d.id.clone()),
            };
            let fresh = result.ok().map(|body| wire::catalog_from(&body));
            let specs = fresh
                .as_ref()
                .and_then(|list| list.iter().find(|e| Some(&e.id) == id.as_ref()))
                .map(|e| e.fields.clone());
            if let Some(form) = state.manage.page.form_mut(target) {
                // Without an answer the form keeps what it had; Look again stays.
                let keep = form.fields.iter().map(|f| f.spec.clone()).collect::<Vec<_>>();
                form.refresh_options(specs.as_deref().unwrap_or(&keep));
            }
            if let Some(list) = fresh.filter(|l| !l.is_empty()) {
                state.manage.catalog = Load::Ready(list);
            }
            Vec::new()
        }
        // Room answers are delivered to the rooms state machine, never here.
        AdminOp::Rooms(op, serial) => crate::rooms::update(
            state,
            crate::rooms::RoomsMsg::Answer { op, serial, result },
        ),
        AdminOp::Homekit => {
            state.manage.homekit = match result {
                Ok(body) => wire::homekit_from(&body).map_or_else(
                    || Load::Failed("The hub sent no pairing code.".to_owned()),
                    |pairing| {
                        let pixels = qr::QrCode::encode(pairing.setup_uri.as_bytes()).map(|qr| qr.pixels());
                        Load::Ready((pairing, pixels))
                    },
                ),
                Err(f) if f.not_available() => Load::Failed(
                    "This hub can't show the Apple Home code in the app. Run wrathd homekit on the hub's computer to see it.".to_owned(),
                ),
                Err(f) => Load::Failed(f.message),
            };
            Vec::new()
        }
    }
}

/// A form error from the hub: on its field when it names one, else under the form.
fn refuse(adding: &mut Adding, failure: &AdminFailure) {
    let on_field = failure
        .field
        .as_deref()
        .is_some_and(|f| adding.form.set_error(f, &failure.message));
    adding.screen = AddingScreen::Form { error: (!on_field).then(|| failure.message.clone()) };
}

fn current_pairing<'a>(state: &'a mut State, pairing_id: &str) -> Option<&'a mut PairingView> {
    match &mut state.manage.page.adding_mut()?.screen {
        AddingScreen::Pairing(view) if view.pairing_id == pairing_id => Some(view),
        _ => None,
    }
}

/// Applies one pairing answer: the step to show, a poll to schedule, or the result.
fn pairing_update(state: &mut State, pairing: wire::Pairing) -> Vec<Effect> {
    if pairing.status == PairingStatus::Done {
        return added(state, pairing.added);
    }
    let Some(adding) = state.manage.page.adding_mut() else {
        return Vec::new();
    };
    if pairing.status == PairingStatus::Cancelled {
        adding.screen = AddingScreen::Form {
            error: Some("The pairing was cancelled. Start it again when you're ready.".to_owned()),
        };
        return Vec::new();
    }
    let prior = match &mut adding.screen {
        AddingScreen::Pairing(view) if view.pairing_id == pairing.pairing_id => view.take_step(),
        _ => None,
    };
    // During polling the hub can omit an unchanged step. Keep typed values
    // only while the hub is still asking the same question.
    let step = match pairing.step {
        Some(spec) => {
            let form = prior.filter(|p| p.spec.id == spec.id).map(|p| p.form)
                .unwrap_or_else(|| Form::for_add(&spec.fields, &Map::new()));
            Some(PairingStep { spec, form })
        }
        None => prior,
    };
    let mut message = pairing.error.map(|e| e.message).filter(|m| !m.is_empty());
    let mut effects = Vec::new();
    let phase = match (pairing.status, step) {
        (PairingStatus::Waiting, Some(step)) => PairingPhase::Waiting(step),
        (PairingStatus::Pairing, step) if is_safe_path_segment(&pairing.pairing_id) => {
            effects.push(poll(&pairing.pairing_id));
            message = None;
            PairingPhase::Polling(step)
        }
        _ => {
            message.get_or_insert_with(|| "Pairing didn't finish. Check the device, then try again.".to_owned());
            PairingPhase::Failed
        }
    };
    adding.screen = AddingScreen::Pairing(Box::new(PairingView { pairing_id: pairing.pairing_id, phase, message }));
    effects
}

/// Steps of an add, for the progress line: the form first (named after its first field),
/// then each pairing step.
pub fn step_titles(entry: &CatalogEntry) -> Vec<String> {
    let mut titles = Vec::new();
    if let Some(first) = entry.fields.first() {
        titles.push(first.label.clone());
    }
    titles.extend(entry.steps.iter().map(|s| s.title.clone()));
    titles
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::form::SecretView;
    use crate::state::{SessionState, Msg, update as app_update};
    use serde_json::json;

    fn connected() -> State {
        let mut s = State::new(None, None);
        s.connection = SessionState::Connected {
            hub_info: None,
            bus_id: "home".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        };
        s
    }

    fn m(s: &mut State, msg: ManageMsg) -> Vec<Effect> {
        app_update(s, Msg::Manage(msg))
    }

    fn hub(s: &mut State, op: AdminOp, body: Value) -> Vec<Effect> {
        m(s, ManageMsg::Answer { op, result: Ok(body) })
    }

    fn refuse(s: &mut State, op: AdminOp, status: u16, body: &str) -> Vec<Effect> {
        let failure = wire::failure_from(status, body, || "The hub turned down that request.".to_owned());
        m(s, ManageMsg::Answer { op, result: Err(failure) })
    }

    fn calls(effects: &[Effect]) -> Vec<(AdminOp, &'static str, String, Option<Value>, u64)> {
        effects
            .iter()
            .filter_map(|e| match e {
                Effect::Admin(c) => Some((c.op.clone(), c.method.as_str(), c.path.clone(), c.body.clone(), c.delay_ms)),
                _ => None,
            })
            .collect()
    }

    fn loaded() -> State {
        let mut s = connected();
        let fx = m(&mut s, ManageMsg::OpenPicker);
        let ops: Vec<AdminOp> = calls(&fx).into_iter().map(|c| c.0).collect();
        assert_eq!(ops, [AdminOp::Catalog, AdminOp::Found]);
        hub(&mut s, AdminOp::Catalog, samples::catalog_json());
        hub(&mut s, AdminOp::Found, samples::found_json());
        s
    }

    #[test]
    fn opening_the_picker_loads_the_catalog_once_and_the_found_list_each_time() {
        let mut s = loaded();
        assert_eq!(s.section, Section::System);
        assert_eq!(s.manage.page, ManagePage::Picker);
        assert!(s.manage.catalog.ready().is_some_and(|c| !c.is_empty()));
        let offered: Vec<&str> = s.manage.offers().iter().map(|f| f.integration.as_str()).collect();
        assert_eq!(offered, ["hue", "shelly"], "a sensor that is already added is not offered");
        let fx = m(&mut s, ManageMsg::ShowList);
        let ops: Vec<AdminOp> = calls(&fx).into_iter().map(|c| c.0).collect();
        assert_eq!(ops, [AdminOp::Found]);
    }

    #[test]
    fn a_group_of_devices_is_sent_as_a_list_and_the_hubs_item_error_lands_on_its_field() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose("shelly".to_owned()));
        let add = || FormTarget::Add;
        *s.manage.edit_for(add(), "devices.0.name") = TextEdit::new("Kitchen");
        *s.manage.edit_for(add(), "devices.0.host") = TextEdit::new("192.0.2.40");
        m(&mut s, ManageMsg::AddItem { target: add(), key: "devices".to_owned() });
        *s.manage.edit_for(add(), "devices.1.name") = TextEdit::new("Porch light");
        *s.manage.edit_for(add(), "devices.1.host") = TextEdit::new("203.0.113.9");
        *s.manage.edit_for(add(), "devices.1.password") = TextEdit::new("hunter2");
        m(&mut s, ManageMsg::SetChoice { target: add(), key: "devices.1.family".to_owned(), value: "light".to_owned() });
        m(&mut s, ManageMsg::AddItem { target: add(), key: "devices".to_owned() });
        m(&mut s, ManageMsg::RemoveItem { target: add(), key: "devices".to_owned(), index: 2 });
        let fx = m(&mut s, ManageMsg::Submit);
        assert_eq!(
            calls(&fx)[0].3,
            Some(json!({ "values": { "devices": [
                { "name": "Kitchen", "host": "192.0.2.40", "family": "switch" },
                { "name": "Porch light", "host": "203.0.113.9", "family": "light", "password": "hunter2" }
            ] }, "found_id": null }))
        );
        // The hub names a field inside the second item: <group>.<index>.<field>.
        refuse(&mut s, AdminOp::Add("shelly".to_owned()), 422,
            r#"{"error":{"code":"host_not_local","message":"Enter an address on your home network, like 192.168.1.20.","field":"devices.1.host"}}"#);
        let adding = s.manage.adding().unwrap();
        assert_eq!(adding.form.fields[0].items[1].fields[1].error.as_deref(),
            Some("Enter an address on your home network, like 192.168.1.20."), "the error lands in the item it names");
        assert!(adding.error().is_none());
        assert_eq!(adding.form.fields[0].items[1].fields[3].text.text, "hunter2", "kept to send again once fixed");
        m(&mut s, ManageMsg::Edited { target: add(), key: "devices.1.host".to_owned() });
        assert!(s.manage.adding().unwrap().form.fields[0].items[1].fields[1].error.is_none());
    }

    #[test]
    fn a_change_to_a_group_keeps_saved_passwords_by_device_name() {
        let mut s = loaded();
        m(&mut s, ManageMsg::OpenDetails("shelly".to_owned()));
        hub(&mut s, AdminOp::Settings("shelly".to_owned()), samples::settings_json("shelly").unwrap());
        m(&mut s, ManageMsg::StartChange);
        *s.manage.edit_for(FormTarget::Change, "devices.0.host") = TextEdit::new("192.0.2.42");
        let fx = m(&mut s, ManageMsg::SubmitChange);
        assert_eq!(calls(&fx)[0].3, Some(json!({ "values": { "devices": [
            { "name": "Kitchen", "host": "192.0.2.42", "family": "switch" },
            { "name": "Porch light", "host": "192.0.2.41", "family": "light" }
        ] } })), "the porch light's saved password stays on the hub");
    }

    #[test]
    fn the_serial_port_select_says_nothing_is_plugged_in_and_can_look_again() {
        let mut s = loaded();
        let fx = m(&mut s, ManageMsg::Choose("insteon".to_owned()));
        assert!(calls(&fx).is_empty(), "the catalog already lists the ports the hub sees");
        let field = &s.manage.adding().unwrap().form.fields[0];
        assert_eq!(field.spec.key, "serial_port");
        assert!(field.spec.options.is_empty(), "a fresh hub with nothing plugged in");
        assert!(m(&mut s, ManageMsg::Submit).is_empty(), "a port must be chosen");

        let fx = m(&mut s, ManageMsg::ReloadOptions(FormTarget::Add));
        let sent = calls(&fx);
        assert_eq!(sent, vec![(AdminOp::Options(FormTarget::Add), "GET", "/v1/integrations/catalog".to_owned(), None, 0)]);
        assert!(s.manage.adding().unwrap().form.fields[0].options_loading);
        hub(&mut s, AdminOp::Options(FormTarget::Add), samples::catalog_with_serial_port_json());
        let field = &s.manage.adding().unwrap().form.fields[0];
        assert!(!field.options_loading);
        assert_eq!(field.choice.as_deref(), Some("/dev/ttyUSB0"), "a required select takes the first port");
        m(&mut s, ManageMsg::SetChoice { target: FormTarget::Add, key: "serial_port".to_owned(), value: "/dev/ttyACM0".to_owned() });
        let fx = m(&mut s, ManageMsg::Submit);
        assert_eq!(calls(&fx)[0].3, Some(json!({ "values": { "serial_port": "/dev/ttyACM0" }, "found_id": null })));

        // No answer: the form keeps what it had, and Look again stays.
        let mut quiet = loaded();
        m(&mut quiet, ManageMsg::Choose("insteon".to_owned()));
        m(&mut quiet, ManageMsg::ReloadOptions(FormTarget::Add));
        refuse(&mut quiet, AdminOp::Options(FormTarget::Add), 500, "");
        let field = &quiet.manage.adding().unwrap().form.fields[0];
        assert!(!field.options_loading && field.spec.options.is_empty());
    }

    #[test]
    fn a_lutron_pairing_reaches_its_button_step() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose("lutron".to_owned()));
        *s.manage.edit_for(FormTarget::Add, "host") = TextEdit::new("192.0.2.12");
        let fx = m(&mut s, ManageMsg::Submit);
        assert_eq!(calls(&fx)[0].2, "/v1/integrations/lutron/pairing");
        hub(&mut s, AdminOp::StartPairing("lutron".to_owned()), samples::lutron_waiting());
        let AddingScreen::Pairing(view) = &s.manage.adding().unwrap().screen else { panic!() };
        assert_eq!(view.step().unwrap().spec.id, "press_pairing_button");
    }

    #[test]
    fn one_device_seen_twice_is_offered_once() {
        let mut s = loaded();
        let twice = json!({ "found": [
            { "found_id": "f-1", "integration": "matter", "name": "Matter server", "address": "192.0.2.30",
              "values": { "host": "192.0.2.30", "port": 5580 }, "last_seen_ms": 10 },
            { "found_id": "f-2", "integration": "matter", "name": "Matter server", "address": "192.0.2.30",
              "values": { "host": "192.0.2.30", "port": 5580 }, "last_seen_ms": 20 },
            { "found_id": "f-3", "integration": "matter", "name": "Matter server", "address": "192.0.2.31",
              "values": { "host": "192.0.2.31", "port": 5580 }, "last_seen_ms": 5 }
        ]});
        hub(&mut s, AdminOp::Found, twice);
        let ids: Vec<&str> = s.manage.offers().iter().map(|f| f.found_id.as_str()).collect();
        assert_eq!(ids, ["f-2", "f-3"], "the freshest of the two, and the other address");
    }

    #[test]
    fn a_part_of_the_hub_opens_without_asking_for_settings() {
        let mut s = loaded();
        let fx = m(&mut s, ManageMsg::OpenDetails("discovery".to_owned()));
        assert!(!calls(&fx).iter().any(|c| c.2.ends_with("/settings")), "not in the catalog: nothing to read");
        assert!(matches!(&s.manage.page, ManagePage::Details(DetailsScreen::Unavailable { message, .. }) if message == HUB_PART));

        // Before the catalog arrives, the hub's 404 says the same thing in the app's words.
        let mut early = connected();
        m(&mut early, ManageMsg::OpenDetails("discovery".to_owned()));
        refuse(&mut early, AdminOp::Settings("discovery".to_owned()), 404,
            r#"{"error":{"code":"unknown_integration","message":"The hub does not know that integration. Update the app and try again."}}"#);
        assert!(matches!(&early.manage.page, ManagePage::Details(DetailsScreen::Unavailable { message, .. }) if message == HUB_PART));
    }

    #[test]
    fn a_hub_without_the_routes_says_so_and_stops_asking() {
        let mut s = connected();
        m(&mut s, ManageMsg::OpenPicker);
        refuse(&mut s, AdminOp::Catalog, 501, r#"{"error":{"code":"not_available","message":"Not available."}}"#);
        assert_eq!(s.manage.unavailable.as_deref(), Some(NOT_AVAILABLE));
        assert!(m(&mut s, ManageMsg::ShowList).is_empty());

        let mut member = connected();
        m(&mut member, ManageMsg::OpenPicker);
        refuse(&mut member, AdminOp::Catalog, 403, r#"{"error":{"code":"root_only","message":"Only the owner can do that."}}"#);
        assert_eq!(member.manage.unavailable.as_deref(), Some(ROOT_ONLY));
    }

    #[test]
    fn a_form_add_sends_typed_values_and_shows_the_result_in_the_list() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose("weather".to_owned()));
        assert!(matches!(s.manage.page, ManagePage::Add(_)));
        *s.manage.edit_for(FormTarget::Add, "latitude") = TextEdit::new("52.37");
        *s.manage.edit_for(FormTarget::Add, "longitude") = TextEdit::new("4.9");
        let fx = m(&mut s, ManageMsg::Submit);
        let sent = calls(&fx);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, "POST");
        assert_eq!(sent[0].2, "/v1/integrations/weather");
        assert_eq!(sent[0].3, Some(json!({ "values": { "latitude": 52.37, "longitude": 4.9 }, "found_id": null })));
        assert!(m(&mut s, ManageMsg::Submit).is_empty(), "one add at a time");

        hub(&mut s, AdminOp::Add("weather".to_owned()), json!({
            "integration": { "id": "weather", "name": "Weather", "state": "running", "since_ms": 1_796_300_001_000_u64 },
            "source": "app"
        }));
        let adding = s.manage.adding().unwrap();
        assert!(matches!(adding.screen, AddingScreen::Added(Some(_))));
        let list = crate::integrations::collect(&s.values);
        assert!(list.iter().any(|i| i.id == "weather"), "the new integration is listed as it starts");
        assert!(s.manage.entry("weather").unwrap().is_added());
        m(&mut s, ManageMsg::Done);
        assert!(matches!(s.manage.page, ManagePage::List { .. }));
        assert!(s.manage.adding().is_none());
    }

    #[test]
    fn the_hubs_field_error_lands_on_the_field() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose("mqtt".to_owned()));
        *s.manage.edit_for(FormTarget::Add, "host") = TextEdit::new("example.org");
        *s.manage.edit_for(FormTarget::Add, "password") = TextEdit::new("hunter2");
        assert_eq!(calls(&m(&mut s, ManageMsg::Submit)).len(), 1);
        refuse(
            &mut s,
            AdminOp::Add("mqtt".to_owned()),
            422,
            r#"{"error":{"code":"host_not_local","message":"Enter an address on your home network, like 192.168.1.20.","field":"host"}}"#,
        );
        let adding = s.manage.adding().unwrap();
        assert!(matches!(adding.screen, AddingScreen::Form { .. }));
        assert_eq!(
            adding.form.fields.iter().find(|f| f.spec.key == "host").unwrap().error.as_deref(),
            Some("Enter an address on your home network, like 192.168.1.20.")
        );
        assert!(adding.error().is_none());
        m(&mut s, ManageMsg::Edited { target: FormTarget::Add, key: "host".to_owned() });
        assert!(s.manage.adding().unwrap().form.fields[0].error.is_none());

        // An error for no field shows under the form.
        m(&mut s, ManageMsg::Submit);
        refuse(&mut s, AdminOp::Add("mqtt".to_owned()), 409, r#"{"error":{"code":"vault_off","message":"Turn on the vault to save passwords."}}"#);
        assert_eq!(s.manage.adding().unwrap().error(), Some("Turn on the vault to save passwords."));
    }

    #[test]
    fn pairing_waits_for_the_button_polls_and_finishes() {
        let mut s = loaded();
        m(&mut s, ManageMsg::AddFound("f-3c1a9e20".to_owned()));
        let adding = s.manage.adding().unwrap();
        assert_eq!(adding.form.fields[0].text.text, "192.0.2.10", "prefilled from the network");
        let fx = m(&mut s, ManageMsg::Submit);
        let sent = calls(&fx);
        assert_eq!(sent[0].2, "/v1/integrations/hue/pairing");
        assert_eq!(sent[0].3, Some(json!({ "values": { "host": "192.0.2.10" }, "found_id": "f-3c1a9e20" })));

        let fx = hub(&mut s, AdminOp::StartPairing("hue".to_owned()), samples::pairing_waiting());
        assert!(fx.is_empty(), "nothing to poll while the hub waits for the person");
        let AddingScreen::Pairing(view) = &s.manage.adding().unwrap().screen else { panic!() };
        assert!(view.step().unwrap().spec.physical);

        let fx = m(&mut s, ManageMsg::ContinuePairing);
        assert_eq!(calls(&fx)[0].2, "/v1/integrations/pairing/p_7Hc2");
        assert!(m(&mut s, ManageMsg::ContinuePairing).is_empty(), "no double Continue");
        let fx = hub(&mut s, AdminOp::ContinuePairing("p_7Hc2".to_owned()), json!({ "pairing_id": "p_7Hc2", "status": "pairing" }));
        assert_eq!(calls(&fx), vec![(AdminOp::PollPairing("p_7Hc2".to_owned()), "GET", "/v1/integrations/pairing/p_7Hc2".to_owned(), None, POLL_MS)]);
        let AddingScreen::Pairing(view) = &s.manage.adding().unwrap().screen else { panic!() };
        assert_eq!(
            view.step().map(|st| st.spec.id.as_str()),
            Some("press_link_button"),
            "an answer without a step keeps the step on screen"
        );

        // The bridge saw no press: back to the step, with the hub's sentence.
        let fx = hub(&mut s, AdminOp::PollPairing("p_7Hc2".to_owned()), json!({
            "pairing_id": "p_7Hc2", "status": "waiting",
            "error": { "code": "button_not_pressed", "message": "The bridge did not see the button press. Press it, then select Continue within 30 seconds." }
        }));
        assert!(fx.is_empty());
        let AddingScreen::Pairing(view) = &s.manage.adding().unwrap().screen else { panic!() };
        assert!(matches!(view.phase, PairingPhase::Waiting(_)));
        assert!(view.message.as_deref().unwrap().starts_with("The bridge did not see"));

        // A late answer for another pairing is ignored.
        assert!(hub(&mut s, AdminOp::PollPairing("p_old".to_owned()), json!({ "pairing_id": "p_old", "status": "done" })).is_empty());

        m(&mut s, ManageMsg::ContinuePairing);
        hub(&mut s, AdminOp::ContinuePairing("p_7Hc2".to_owned()), json!({ "pairing_id": "p_7Hc2", "status": "pairing" }));
        hub(&mut s, AdminOp::PollPairing("p_7Hc2".to_owned()), json!({
            "pairing_id": "p_7Hc2", "status": "done",
            "integration": { "id": "hue", "name": "Philips Hue", "state": "starting" }
        }));
        assert!(matches!(s.manage.adding().unwrap().screen, AddingScreen::Added(_)));
        assert!(!s.manage.offers().iter().any(|f| f.integration == "hue"), "the bridge is no longer offered");
    }

    #[test]
    fn leaving_an_open_pairing_cancels_it_on_the_hub() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose("hue".to_owned()));
        *s.manage.edit_for(FormTarget::Add, "host") = TextEdit::new("192.0.2.10");
        m(&mut s, ManageMsg::Submit);
        hub(&mut s, AdminOp::StartPairing("hue".to_owned()), samples::pairing_waiting());
        let fx = m(&mut s, ManageMsg::CancelAdd);
        assert_eq!(calls(&fx)[0].1, "DELETE");
        assert_eq!(s.manage.page, ManagePage::Picker);
        assert!(s.manage.adding().is_none());
    }

    #[test]
    fn stale_poll_cannot_complete_an_inflight_continue() {
        let mut s = loaded();
        m(&mut s, ManageMsg::AddFound("f-3c1a9e20".into()));
        m(&mut s, ManageMsg::Submit);
        hub(&mut s, AdminOp::StartPairing("hue".into()), samples::pairing_waiting());
        m(&mut s, ManageMsg::ContinuePairing);
        hub(&mut s, AdminOp::PollPairing("p_7Hc2".into()), json!({"pairing_id":"p_7Hc2","status":"done"}));
        let view = current_pairing(&mut s, "p_7Hc2").unwrap();
        assert!(matches!(view.phase, PairingPhase::Pending(PendingPairingOp::Continue(_))));
        assert!(m(&mut s, ManageMsg::ContinuePairing).is_empty());
        assert!(m(&mut s, ManageMsg::RetryPairing).is_empty());
        assert_eq!(calls(&m(&mut s, ManageMsg::CancelAdd))[0].1, "DELETE");
        assert_eq!(s.manage.page, ManagePage::default());
    }

    #[test]
    fn waiting_without_a_step_cannot_send_continue() {
        let mut s = loaded();
        m(&mut s, ManageMsg::AddFound("f-3c1a9e20".into()));
        m(&mut s, ManageMsg::Submit);
        hub(&mut s, AdminOp::StartPairing("hue".into()), json!({"pairing_id":"example","status":"waiting"}));
        assert!(m(&mut s, ManageMsg::ContinuePairing).is_empty());
        assert_eq!(current_pairing(&mut s, "example").unwrap().phase, PairingPhase::Failed);
    }

    #[test]
    fn only_the_requested_details_operation_can_finish() {
        let mut s = loaded();
        let id = "mqtt".to_owned();
        m(&mut s, ManageMsg::OpenDetails(id.clone()));
        assert!(m(&mut s, ManageMsg::SetEnabled(false)).is_empty());
        hub(&mut s, AdminOp::Settings(id.clone()), samples::settings_json("mqtt").unwrap());
        m(&mut s, ManageMsg::SetEnabled(false));
        m(&mut s, ManageMsg::ArmRemove);
        m(&mut s, ManageMsg::StartChange);
        for op in [AdminOp::Remove(id.clone()), AdminOp::Change(id.clone()), AdminOp::SetEnabled(id.clone(), true)] {
            assert!(hub(&mut s, op, json!({})).is_empty());
            assert_eq!(s.manage.details().unwrap().op, DetailsOp::Toggling { target: false });
        }
        hub(&mut s, AdminOp::SetEnabled(id, false), json!({}));
        assert_eq!(s.manage.details().unwrap().op, DetailsOp::Idle);
    }

    #[test]
    fn reopening_the_pairing_code_keeps_its_original_destination() {
        let mut s = loaded();
        m(&mut s, ManageMsg::OpenDetails(APPLE_HOME_ID.into()));
        m(&mut s, ManageMsg::OpenAppleHome);
        m(&mut s, ManageMsg::OpenAppleHome);
        assert_eq!(s.manage.page, ManagePage::AppleHome { back: AppleBack::Details });
    }

    #[test]
    fn a_failed_pairing_can_be_tried_again() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose("hue".to_owned()));
        *s.manage.edit_for(FormTarget::Add, "host") = TextEdit::new("192.0.2.10");
        m(&mut s, ManageMsg::Submit);
        hub(&mut s, AdminOp::StartPairing("hue".to_owned()), samples::pairing_waiting());
        m(&mut s, ManageMsg::ContinuePairing);
        hub(&mut s, AdminOp::ContinuePairing("p_7Hc2".to_owned()), json!({ "pairing_id": "p_7Hc2", "status": "pairing" }));
        hub(&mut s, AdminOp::PollPairing("p_7Hc2".to_owned()), samples::pairing_failed());
        let AddingScreen::Pairing(view) = &s.manage.adding().unwrap().screen else { panic!() };
        assert_eq!(view.phase, PairingPhase::Failed);
        assert!(view.message.is_some());
        let fx = m(&mut s, ManageMsg::RetryPairing);
        assert_eq!(calls(&fx)[0].2, "/v1/integrations/hue/pairing");
    }

    #[test]
    fn file_only_entries_never_send_a_form_while_cloud_forms_do() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose("nest".to_owned()));
        let adding = s.manage.adding().unwrap();
        assert!(not_addable_reason(&adding.entry).unwrap().starts_with("Google Nest needs a sign-in"), "the hub's own reason");
        assert!(m(&mut s, ManageMsg::Submit).is_empty());
        m(&mut s, ManageMsg::Choose("http".to_owned()));
        assert!(
            not_addable_reason(&s.manage.adding().unwrap().entry).unwrap().starts_with("Webhooks and web polling are built from your own rules"),
            "the hub's own reason"
        );
        assert!(m(&mut s, ManageMsg::Submit).is_empty());

        m(&mut s, ManageMsg::Choose("ring".to_owned()));
        assert!(not_addable_reason(&s.manage.adding().unwrap().entry).is_none());
        *s.manage.edit_for(FormTarget::Add, "refresh_token") = TextEdit::new("rt-example");
        *s.manage.edit_for(FormTarget::Add, "hardware_id") = TextEdit::new("hid-example");
        let fx = m(&mut s, ManageMsg::Submit);
        assert_eq!(calls(&fx)[0].1, "POST");
        assert_eq!(calls(&fx)[0].2, "/v1/integrations/ring");
    }

    #[test]
    fn details_change_turn_off_and_a_two_step_remove() {
        let mut s = loaded();
        let fx = m(&mut s, ManageMsg::OpenDetails("mqtt".to_owned()));
        assert!(calls(&fx).iter().any(|c| c.2 == "/v1/integrations/mqtt/settings"));
        hub(&mut s, AdminOp::Settings("mqtt".to_owned()), samples::settings_json("mqtt").unwrap());
        m(&mut s, ManageMsg::StartChange);
        let form = s.manage.form(FormTarget::Change).unwrap();
        assert_eq!(form.fields[0].text.text, "192.0.2.20");
        *s.manage.edit_for(FormTarget::Change, "port") = TextEdit::new("8883");
        let fx = m(&mut s, ManageMsg::SubmitChange);
        assert_eq!(calls(&fx)[0].1, "PATCH");
        assert_eq!(calls(&fx)[0].3, Some(json!({ "values": { "host": "192.0.2.20", "port": 8883, "username": "wrath" } })), "a kept secret is not sent");
        let fx = hub(&mut s, AdminOp::Change("mqtt".to_owned()), json!({}));
        assert!(calls(&fx).iter().any(|c| c.0 == AdminOp::Settings("mqtt".to_owned())), "reads back what was kept");
        assert!(s.manage.details().unwrap().notice.is_some());

        let fx = m(&mut s, ManageMsg::SetEnabled(false));
        assert_eq!(calls(&fx)[0].3, Some(json!({ "enabled": false })));
        hub(&mut s, AdminOp::SetEnabled("mqtt".to_owned(), false), json!({}));
        assert!(!s.manage.details().unwrap().settings.enabled);

        assert!(m(&mut s, ManageMsg::ConfirmRemove).is_empty(), "remove needs the first press");
        m(&mut s, ManageMsg::ArmRemove);
        let fx = m(&mut s, ManageMsg::ConfirmRemove);
        assert_eq!(calls(&fx)[0].1, "DELETE");
        hub(&mut s, AdminOp::Remove("mqtt".to_owned()), Value::Null);
        assert!(matches!(s.manage.page, ManagePage::List { .. }));
        assert_eq!(s.manage.page, ManagePage::List { notice: Some("MQTT was removed.".to_owned()) });
        assert!(!s.manage.entry("mqtt").unwrap().is_added());
    }

    #[test]
    fn a_saved_secret_can_be_forgotten_or_replaced() {
        let mut s = loaded();
        m(&mut s, ManageMsg::OpenDetails("mqtt".to_owned()));
        hub(&mut s, AdminOp::Settings("mqtt".to_owned()), samples::settings_json("mqtt").unwrap());
        m(&mut s, ManageMsg::StartChange);
        let password = &s.manage.form(FormTarget::Change).unwrap().fields[3];
        assert_eq!(password.secret(), SecretView::Saved, "shown as saved, with Replace and Forget");
        m(&mut s, ManageMsg::ForgetSecret { target: FormTarget::Change, key: "password".to_owned() });
        assert_eq!(s.manage.form(FormTarget::Change).unwrap().fields[3].secret(), SecretView::Forgotten);
        let fx = m(&mut s, ManageMsg::SubmitChange);
        assert_eq!(
            calls(&fx)[0].3,
            Some(json!({ "values": { "host": "192.0.2.20", "port": 1883, "username": "wrath" }, "clear_secrets": ["password"] })),
            "the hub is asked to forget it"
        );

        // Keep it after all: nothing is forgotten.
        hub(&mut s, AdminOp::Settings("mqtt".to_owned()), samples::settings_json("mqtt").unwrap());
        hub(&mut s, AdminOp::Change("mqtt".to_owned()), json!({}));
        m(&mut s, ManageMsg::StartChange);
        m(&mut s, ManageMsg::ForgetSecret { target: FormTarget::Change, key: "password".to_owned() });
        m(&mut s, ManageMsg::KeepSecret { target: FormTarget::Change, key: "password".to_owned() });
        let fx = m(&mut s, ManageMsg::SubmitChange);
        assert_eq!(calls(&fx)[0].3, Some(json!({ "values": { "host": "192.0.2.20", "port": 1883, "username": "wrath" } })));

        // Replace: a new one is typed and sent; nothing is forgotten.
        hub(&mut s, AdminOp::Change("mqtt".to_owned()), json!({}));
        m(&mut s, ManageMsg::StartChange);
        m(&mut s, ManageMsg::ReplaceSecret { target: FormTarget::Change, key: "password".to_owned() });
        assert_eq!(s.manage.form(FormTarget::Change).unwrap().fields[3].secret(), SecretView::Replacing);
        *s.manage.edit_for(FormTarget::Change, "password") = TextEdit::new("n3w");
        let fx = m(&mut s, ManageMsg::SubmitChange);
        assert_eq!(calls(&fx)[0].3, Some(json!({ "values": { "host": "192.0.2.20", "port": 1883, "username": "wrath", "password": "n3w" } })));
    }

    #[test]
    fn a_devices_saved_password_is_forgotten_by_the_name_the_hub_lists_it_under() {
        let mut s = loaded();
        m(&mut s, ManageMsg::OpenDetails("shelly".to_owned()));
        hub(&mut s, AdminOp::Settings("shelly".to_owned()), samples::settings_json("shelly").unwrap());
        m(&mut s, ManageMsg::StartChange);
        let form = s.manage.form(FormTarget::Change).unwrap();
        let devices = &form.fields[0].items;
        let secret = |item: &Form| item.fields.iter().find(|f| f.spec.key == "password").unwrap().secret();
        assert_eq!(secret(&devices[0]), SecretView::Empty, "the kitchen has none saved");
        assert_eq!(secret(&devices[1]), SecretView::Saved);
        m(&mut s, ManageMsg::ForgetSecret { target: FormTarget::Change, key: "devices.1.password".to_owned() });
        let fx = m(&mut s, ManageMsg::SubmitChange);
        assert_eq!(calls(&fx)[0].3.as_ref().unwrap()["clear_secrets"], json!(["devices.porch-light.password"]));
    }

    #[test]
    fn a_required_secret_is_replaced_never_just_forgotten() {
        let mut form = Form::for_change(
            &crate::manage::wire::catalog_from(&json!({ "integrations": [{
                "id": "x", "name": "X", "category": "other", "summary": "", "connection": "local",
                "add": "form", "state": "added", "allowed": true, "steps": [],
                "fields": [{ "key": "api_key", "label": "Key", "kind": "secret", "required": true }]
            }] }))[0],
            &crate::manage::wire::settings_from(&json!({
                "id": "x", "source": "app", "enabled": true, "values": {},
                "secrets": { "api_key": { "saved": true } }
            }))
            .unwrap(),
        );
        assert!(!form.fields[0].can_forget());
        assert!(!form.forget_secret("api_key"), "the hub would ask for it again");
        assert!(form.clear_secrets().is_empty());
    }

    #[test]
    fn settings_from_the_config_file_are_read_only() {
        let mut s = loaded();
        m(&mut s, ManageMsg::OpenDetails("hue".to_owned()));
        hub(&mut s, AdminOp::Settings("hue".to_owned()), json!({ "id": "hue", "source": "config_file", "enabled": true }));
        assert!(m(&mut s, ManageMsg::SetEnabled(false)).is_empty());
        m(&mut s, ManageMsg::ArmRemove);
        assert!(m(&mut s, ManageMsg::ConfirmRemove).is_empty());
        m(&mut s, ManageMsg::StartChange);
        assert!(s.manage.form(FormTarget::Change).is_none());
    }

    #[test]
    fn adding_apple_home_shows_its_code() {
        let mut s = loaded();
        m(&mut s, ManageMsg::Choose(APPLE_HOME_ID.to_owned()));
        m(&mut s, ManageMsg::Submit);
        let fx = hub(&mut s, AdminOp::Add(APPLE_HOME_ID.to_owned()), json!({
            "integration": { "id": "homekit", "name": "Apple Home", "state": "starting" }
        }));
        assert_eq!(s.manage.page, ManagePage::AppleHome { back: AppleBack::List });
        assert_eq!(calls(&fx)[0].2, "/v1/integrations/homekit/pairing");
        hub(&mut s, AdminOp::Homekit, samples::homekit_json());
        let (pairing, pixels) = s.manage.homekit.ready().unwrap();
        assert_eq!(pairing.setup_code, "482-91-375");
        assert!(pixels.is_some());
        let mut oversized = samples::homekit_json();
        oversized["setup_uri"] = json!("x".repeat(181));
        hub(&mut s, AdminOp::Homekit, oversized);
        let (pairing, pixels) = s.manage.homekit.ready().unwrap();
        assert_eq!(pairing.setup_code, "482-91-375");
        assert!(pixels.is_none(), "no stale QR code beside a manual code");
    }

    #[test]
    fn the_demo_home_never_pretends_to_add() {
        let mut s = State::default();
        let fx = m(&mut s, ManageMsg::OpenPicker);
        assert!(fx.is_empty());
        assert!(s.manage.catalog.ready().is_some());
        m(&mut s, ManageMsg::Choose("weather".to_owned()));
        *s.manage.edit_for(FormTarget::Add, "latitude") = TextEdit::new("52.37");
        *s.manage.edit_for(FormTarget::Add, "longitude") = TextEdit::new("4.9");
        assert!(m(&mut s, ManageMsg::Submit).is_empty());
        assert_eq!(s.manage.adding().unwrap().error(), Some(DEMO_NOTICE));
    }

    #[test]
    fn a_new_hub_forgets_the_old_catalog() {
        let mut s = loaded();
        s.manage.clear_hub_state();
        assert_eq!(s.manage.catalog, Load::Idle);
        assert!(s.manage.found.is_empty() && s.manage.adding().is_none());
    }
}
