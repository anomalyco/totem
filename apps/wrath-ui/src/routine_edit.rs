//! Routine editing beyond the basic builder messages: Run now (a request the hub answers), the
//! two-step Delete, answering the sentence reader's questions, the device a trigger listens to,
//! days of the week, waits, setting a scene by reference, renaming a scene, and the scene's
//! explicit "update from your home now".
//!
//! [`update`] is the only entry point; `state.rs` forwards [`RoutineMsg`]s here.

use std::collections::{BTreeMap, BTreeSet};

use rune::TextEdit;
use serde_json::{Value, json};
use wrath_routines::Home;

use crate::nl_parser::{ParsedFix, ParsedQuestion};
use crate::routine_model::{TriggerSubject, step_wait};
use crate::state::{
    ActionKind, Effect, RoutineAction, RoutineProposal, RoutineSpec, State, TriggerKind,
    diff_routine, overlay_parsed_routine,
};

/// Asks the hub to run a routine's actions now.
pub const FLOW_RUN_REQUEST_SCHEMA: &str = "flow.run.request@1";
/// The hub's answer to [`FLOW_RUN_REQUEST_SCHEMA`].
pub const FLOW_RUN_RESPONSE_SCHEMA: &str = "flow.run.response@1";
/// Asks the hub to give a scene a new name, keeping its settings.
pub const SCENE_RENAME_REQUEST_SCHEMA: &str = "scene.rename.request@1";
/// The hub's answer to [`SCENE_RENAME_REQUEST_SCHEMA`].
pub const SCENE_RENAME_RESPONSE_SCHEMA: &str = "scene.rename.response@1";

/// Routine screen state that is not the draft itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutineUi {
    /// New routines sent to the hub and not yet confirmed. A refusal removes the row, so the
    /// list never shows a routine the hub does not have.
    pub unconfirmed: BTreeSet<String>,
    /// `true` once Delete in the editor has been pressed and waits for the confirming press.
    pub delete_armed: bool,
    /// The last Run now: which routine, and what happened.
    pub last_run: Option<(String, String)>,
    /// Option lists showing every entry instead of the first few.
    pub expanded: BTreeSet<String>,
    /// `true` while the saved settings are being edited.
    pub recapture_armed: bool,
    /// Routines asked to run and not answered yet: id, and whether conditions were checked.
    pub running: Vec<(String, bool)>,
    /// Renamed routines sent to the hub under their new id: new id to old id.
    pub renames: BTreeMap<String, String>,
    /// Old ids of renamed routines the hub has under their new id, being removed: old id to
    /// new id.
    pub retiring: BTreeMap<String, String>,
}

/// One open question on a sentence proposal, with the answers a person can tap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalQuestion {
    pub text: String,
    pub choices: Vec<(String, ParsedFix)>,
}

impl From<ParsedQuestion> for ProposalQuestion {
    fn from(question: ParsedQuestion) -> Self {
        Self {
            text: question.text,
            choices: question
                .choices
                .into_iter()
                .map(|choice| (choice.label, choice.fix))
                .collect(),
        }
    }
}

/// Messages handled by [`update`].
#[derive(Debug, Clone)]
pub enum RoutineMsg {
    /// Arms the editor's Delete; a second press of the confirming control removes the routine.
    ArmDelete,
    CancelDelete,
    /// Asks the hub to run the routine's actions now, whatever its conditions say.
    RunNow(String),
    /// Asks the hub to run the routine now only if its conditions hold right now.
    RunNowIfConditions(String),
    /// Turns one day of the week on or off for a time or sun trigger (0 is Monday).
    ToggleDay(u8),
    /// Sets the days to a preset: every day, weekdays or weekends.
    SetDays(u8),
    /// Points a scene action at one saved scene.
    SetScene { index: usize, id: String },
    /// Saves the scene panel's name as the scene's new name, nothing else.
    RenameScene,
    /// Points a device or people trigger at one Thing and one change.
    SetSubject(TriggerSubject),
    /// Moves a temperature trigger's threshold by whole degrees.
    StepSubjectThreshold(i16),
    /// Walks a wait up or down its ladder.
    StepWait { index: usize, up: bool },
    /// Answers one open question: `Some(choice)` takes that answer, `None` leaves the phrase out.
    AnswerQuestion { question: usize, choice: Option<usize> },
    /// Shows every entry of an option list, or the first few again.
    ToggleList(String),
    /// Adds an action that sets the scene, as it is when the routine runs.
    AddScene(String),
    ArmRecapture,
    CancelRecapture,
}

/// Applies one [`RoutineMsg`].
pub fn update(state: &mut State, msg: RoutineMsg) -> Vec<Effect> {
    match msg {
        RoutineMsg::ArmDelete => {
            if state.routine_builder.editing_id.is_some() {
                state.routine_ui.delete_armed = true;
            }
            Vec::new()
        }
        RoutineMsg::CancelDelete => {
            state.routine_ui.delete_armed = false;
            Vec::new()
        }
        RoutineMsg::RunNow(_) | RoutineMsg::RunNowIfConditions(_) if !state.may_manage_routines() => {
            state.routines_status = Some(crate::state::OWNER_ONLY_ROUTINES.to_owned());
            Vec::new()
        }
        RoutineMsg::RunNow(flow_id) => run_now(state, &flow_id, false),
        RoutineMsg::RunNowIfConditions(flow_id) => run_now(state, &flow_id, true),
        RoutineMsg::ToggleDay(day) => {
            if day < 7 {
                let spec = &mut state.routine_builder.spec;
                let mut days = spec.days & crate::routine_model::EVERY_DAY;
                if days == 0 {
                    days = crate::routine_model::EVERY_DAY;
                }
                let next = days ^ (1 << day);
                // At least one day stays chosen.
                if next != 0 {
                    spec.days = next;
                    stale(state);
                }
            }
            Vec::new()
        }
        RoutineMsg::SetDays(days) => {
            let days = days & crate::routine_model::EVERY_DAY;
            if days != 0 {
                state.routine_builder.spec.days = days;
                stale(state);
            }
            Vec::new()
        }
        RoutineMsg::SetScene { index, id } => {
            let Some(name) = state.scenes.iter().find(|scene| scene.id == id).map(|scene| scene.name.clone()) else {
                return Vec::new();
            };
            let mut actions = state.routine_builder.spec.actions();
            if let Some(action) = actions.get_mut(index) {
                *action = RoutineAction::scene(id, name);
                state.routine_builder.spec.set_actions(actions);
                state.routine_builder.sync_notify_texts();
                stale(state);
            }
            Vec::new()
        }
        RoutineMsg::RenameScene => rename_scene(state),
        RoutineMsg::SetSubject(subject) => {
            // A choice closes the list it was made in.
            state.routine_ui.expanded.clear();
            let spec = &mut state.routine_builder.spec;
            spec.trigger_kind = if subject.change.is_presence() {
                TriggerKind::Presence
            } else {
                TriggerKind::Device
            };
            spec.subject = Some(subject);
            stale(state);
            Vec::new()
        }
        RoutineMsg::StepSubjectThreshold(delta) => {
            if let Some(subject) = &mut state.routine_builder.spec.subject {
                subject.change = subject.change.with_threshold_step(delta);
                stale(state);
            }
            Vec::new()
        }
        RoutineMsg::StepWait { index, up } => {
            let mut actions = state.routine_builder.spec.actions();
            if let Some(action) = actions.get_mut(index)
                && action.kind == ActionKind::Wait
            {
                action.wait_seconds = step_wait(action.wait_seconds, up);
                state.routine_builder.spec.set_actions(actions);
                stale(state);
            }
            Vec::new()
        }
        RoutineMsg::AnswerQuestion { question, choice } => {
            answer_question(state, question, choice);
            Vec::new()
        }
        RoutineMsg::ToggleList(key) => {
            if !state.routine_ui.expanded.remove(&key) {
                state.routine_ui.expanded.insert(key);
            }
            Vec::new()
        }
        RoutineMsg::AddScene(scene_id) => {
            add_scene(state, &scene_id);
            Vec::new()
        }
        RoutineMsg::ArmRecapture => {
            if state.scene_inspector.is_open() {
                state.routine_ui.recapture_armed = true;
            }
            Vec::new()
        }
        RoutineMsg::CancelRecapture => {
            state.routine_ui.recapture_armed = false;
            if let Some(scene) = state
                .scenes
                .iter()
                .find(|scene| scene.id == state.scene_inspector.id)
            {
                state.scene_inspector.entries = crate::state::scene_entry_views(&scene.raw);
                state.scene_inspector.excluded.clear();
                state.scene_name = TextEdit::new(&scene.name);
            }
            Vec::new()
        }
    }
}

fn stale(state: &mut State) {
    if let Some(proposal) = &mut state.routine_proposal {
        proposal.stale = true;
    }
}

/// The sentence shown under a routine once the hub has answered Run now.
///
/// `unmet` is the condition that stopped a checked run, in words (`It's dark`).
pub fn run_message(ran: bool, waits: bool, unmet: Option<&str>, busy: bool) -> String {
    if ran {
        return if waits {
            "Running now. Actions after a wait follow when the wait is over.".to_owned()
        } else {
            "Ran just now.".to_owned()
        };
    }
    if busy {
        return "It's already running. Try again when it has finished.".to_owned();
    }
    match unmet {
        Some(condition) => format!(
            "Didn't run: it only runs when {condition}, and right now that isn't so."
        ),
        None => "Didn't run: one of its conditions isn't met right now.".to_owned(),
    }
}

fn run_now(state: &mut State, flow_id: &str, check_conditions: bool) -> Vec<Effect> {
    let Some(flow) = state.flows.iter().find(|flow| flow.id == flow_id) else {
        return Vec::new();
    };
    let waits = flow
        .spec
        .as_ref()
        .is_some_and(|spec| spec.actions().iter().any(|action| action.kind == ActionKind::Wait));
    if state.preview_mode {
        let message = if check_conditions && flow.spec.as_ref().is_some_and(|spec| !spec.conditions.is_empty()) {
            "Demo home: nothing was run. On your hub it would check its conditions, then run."
        } else if waits {
            "Demo home: nothing was run. On your hub it would run now, waits included."
        } else {
            "Demo home: nothing was run. On your hub it would run now."
        };
        state.routine_ui.last_run = Some((flow_id.to_owned(), message.to_owned()));
        return Vec::new();
    }
    if !state.connection.is_connected() {
        state.routine_ui.last_run = Some((
            flow_id.to_owned(),
            "Connect to your hub to run this routine.".to_owned(),
        ));
        return Vec::new();
    }
    state.routine_ui.running.retain(|(id, _)| id != flow_id);
    state.routine_ui.running.push((flow_id.to_owned(), check_conditions));
    state.routine_ui.last_run = Some((
        flow_id.to_owned(),
        if check_conditions {
            "Checking its conditions…".to_owned()
        } else {
            "Starting…".to_owned()
        },
    ));
    vec![crate::state::management_effect(
        FLOW_RUN_REQUEST_SCHEMA,
        json!({ "id": flow_id, "check_conditions": check_conditions }),
    )]
}

/// Applies the hub's answer to Run now.
pub fn apply_run_response(state: &mut State, payload: &Value) {
    let id = payload.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    state.routine_ui.running.retain(|(running, _)| running != &id);
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if !ok {
        let message = if payload
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|error| error.contains("unknown flow"))
        {
            "Your hub doesn't have this routine any more. Refresh the list."
        } else {
            "Your hub didn't run this routine. Nothing was sent."
        };
        state.routine_ui.last_run = Some((id, message.to_owned()));
        return;
    }
    let spec = state.flows.iter().find(|flow| flow.id == id).and_then(|flow| flow.spec.clone());
    let ran = payload.get("ran").and_then(Value::as_bool).unwrap_or(false);
    let not_run = payload.get("not_run").cloned().unwrap_or(Value::Null);
    let busy = not_run.get("reason").and_then(Value::as_str) == Some("already_running");
    let missing = not_run.get("reason").and_then(Value::as_str) == Some("reading_missing");
    let unmet = not_run
        .get("condition")
        .and_then(Value::as_u64)
        .and_then(|index| spec.as_ref()?.conditions.get(usize::try_from(index).ok()?).cloned())
        .map(|condition| condition.clause(state.devices.unit));
    let waits = spec
        .as_ref()
        .is_some_and(|spec| spec.actions().iter().any(|action| action.kind == ActionKind::Wait));
    if ran && !waits && let Some(flow) = state.flows.iter_mut().find(|flow| flow.id == id) {
        flow.last_run = Some(crate::state::LastRun::RanAt(state.clock_ms));
        state.routine_ui.last_run = None;
        return;
    }
    let alternatives = spec.as_ref().is_some_and(|spec| {
        spec.condition_mode == crate::state::ConditionMode::Any && spec.conditions.len() > 1
    });
    let message = match unmet.as_deref() {
        Some(condition) if alternatives && missing && !ran => format!(
            "Didn't run: the hub couldn't confirm any condition. It has no reading to tell whether {condition}."
        ),
        Some(_) if alternatives && !ran => "Didn't run: the hub couldn't confirm any condition.".to_owned(),
        // The hub has no reading to tell: never say the condition is false.
        Some(condition) if missing && !ran => format!(
            "Didn't run: it only runs when {condition}, and the hub has no reading to tell whether it is."
        ),
        _ => run_message(ran, waits, unmet.as_deref(), busy),
    };
    state.routine_ui.last_run = Some((id, message));
}

/// Sends the scene panel's name as the open scene's new name. Its settings are untouched.
fn rename_scene(state: &mut State) -> Vec<Effect> {
    let id = state.scene_inspector.id.clone();
    let Some(scene) = state.scenes.iter().find(|scene| scene.id == id) else {
        return Vec::new();
    };
    let name = state.scene_name.text.trim().to_owned();
    if name.is_empty() {
        state.routines_status = Some("Give the scene a name first.".to_owned());
        return Vec::new();
    }
    if name == scene.name {
        state.routines_status = Some("That's already its name.".to_owned());
        return Vec::new();
    }
    if let Some(other) = state
        .scenes
        .iter()
        .find(|other| other.id != id && wrath_routines::same_name::same(&other.name, &name))
    {
        // The scene that has the name, as it is shown, as rooms and the command line say it.
        state.routines_status = Some(format!("There is already a scene called {}. Choose another name.", other.name));
        return Vec::new();
    }
    if state.preview_mode || !state.connection.is_connected() {
        if let Some(scene) = state.scenes.iter_mut().find(|scene| scene.id == id) {
            scene.name = name.clone();
        }
        state.routines_status = Some(if state.preview_mode {
            format!("Renamed to {name} in the demo home.")
        } else {
            "Connect to your hub to rename this scene.".to_owned()
        });
        return Vec::new();
    }
    state.routines_status = Some(format!("Renaming to {name}…"));
    vec![crate::state::management_effect(
        SCENE_RENAME_REQUEST_SCHEMA,
        json!({ "id": id, "name": name }),
    )]
}

/// Applies the hub's answer to a rename: the list is read again so every view shows the name.
pub fn apply_rename_response(state: &mut State, payload: &Value) -> Vec<Effect> {
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false)
        && payload.get("renamed").and_then(Value::as_bool).unwrap_or(false);
    if !ok {
        state.routines_status = Some("The hub didn't rename that scene. Its name is as it was.".to_owned());
        return Vec::new();
    }
    let name = payload.get("name").and_then(Value::as_str).unwrap_or_default();
    let id = payload.get("id").and_then(Value::as_str).unwrap_or_default();
    if let Some(scene) = state.scenes.iter_mut().find(|scene| scene.id == id) {
        scene.name = name.to_owned();
    }
    crate::state::refresh_scene_labels(state);
    state.routines_status = Some(format!("Renamed to {name}. Its settings are unchanged."));
    vec![crate::state::management_effect(
        crate::protocol::SCENE_LIST_REQUEST_SCHEMA,
        json!({}),
    )]
}

/// Builds a proposal from the parser's outcome against the current draft.
pub fn proposal_from(
    state: &State,
    sentence: String,
    outcome: crate::nl_parser::ParseOutcome,
) -> RoutineProposal {
    let draft = &state.routine_builder.spec;
    let mut candidate = overlay_parsed_routine(draft, &outcome.routine);
    crate::state::resolve_parsed_colours(state, &mut candidate);
    let parsed_actions = outcome.routine.actions.len();
    let understood = outcome.routine.trigger.is_some()
        || !outcome.routine.conditions.is_empty()
        || !outcome.routine.actions.is_empty();
    RoutineProposal {
        items: diff_routine(draft, &candidate, state.devices.unit),
        candidate,
        unresolved: outcome.unresolved,
        questions: outcome.questions.into_iter().map(ProposalQuestion::from).collect(),
        parsed_actions,
        understood,
        stale: false,
        sentence,
    }
}

/// Settles one open question: takes the chosen answer into the candidate, or leaves the unclear
/// phrase out. Either way the question is gone and Apply can be reached once none are left.
fn answer_question(state: &mut State, question: usize, choice: Option<usize>) {
    let Some(mut proposal) = state.routine_proposal.take() else {
        return;
    };
    answer_into(state, &mut proposal, question, choice);
    state.routine_proposal = Some(proposal);
}

fn answer_into(state: &State, proposal: &mut RoutineProposal, question: usize, choice: Option<usize>) {
    let draft = state.routine_builder.spec.clone();
    if proposal.stale || question >= proposal.questions.len() {
        return;
    }
    let asked = proposal.questions.remove(question);
    proposal.unresolved.retain(|text| text != &asked.text);
    if let Some((_, fix)) = choice.and_then(|index| asked.choices.get(index)).cloned() {
        let parsed = match fix {
            ParsedFix::Trigger(trigger) => crate::nl_parser::ParsedRoutine {
                trigger: Some(trigger),
                ..Default::default()
            },
            ParsedFix::Condition(condition) => crate::nl_parser::ParsedRoutine {
                conditions: vec![condition],
                ..Default::default()
            },
            ParsedFix::Action(action) => {
                // The first action a sentence settles replaces the draft's cascade, exactly as
                // if the sentence had named it; later ones are added after it.
                let mut actions = if proposal.parsed_actions == 0 {
                    Vec::new()
                } else {
                    proposal.candidate.actions()
                };
                let mut next = proposal.candidate.clone();
                let one = overlay_parsed_routine(
                    &RoutineSpec::default(),
                    &crate::nl_parser::ParsedRoutine {
                        actions: vec![action],
                        ..Default::default()
                    },
                );
                actions.push(one.primary_action());
                next.set_actions(actions);
                crate::state::resolve_parsed_colours(state, &mut next);
                proposal.candidate = next;
                proposal.parsed_actions += 1;
                proposal.understood = true;
                proposal.items = diff_routine(&draft, &proposal.candidate, state.devices.unit);
                return;
            }
        };
        proposal.candidate = overlay_parsed_routine(&proposal.candidate, &parsed);
        proposal.understood = true;
    }
    proposal.items = diff_routine(&draft, &proposal.candidate, state.devices.unit);
}

/// Why the proposal can't be applied yet, in words; `None` when Apply is available.
pub fn apply_blocker(proposal: &RoutineProposal, draft: &RoutineSpec) -> Option<&'static str> {
    if proposal.stale {
        Some("Out of date: you changed the routine after this was suggested. Describe it again.")
    } else if !proposal.understood {
        Some(
            "I couldn't turn that into a routine. Try a sentence like \"When the front door \
             opens, turn on the porch light\".",
        )
    } else if !proposal.questions.is_empty() {
        Some("Answer the questions above to apply this.")
    } else if &proposal.candidate == draft {
        Some("That's already what this routine does, so there's nothing to apply.")
    } else {
        None
    }
}

/// What the hub lacks to run the proposed routine (an integration, or a device that reports a
/// condition), as the one sentence Save and `wrath routines add` refuse it with. `None` when the
/// hub has all it needs, or the home doesn't list every device (the demo home).
pub fn hub_lacks(state: &State, proposal: &RoutineProposal) -> Option<String> {
    if !state.lists_every_device() || !proposal.understood || !proposal.questions.is_empty() {
        return None;
    }
    let reason = crate::routine_wire::save_blocker(state, &proposal.candidate)?;
    // A reason a made-up home gives too (an action still to choose) is not about the hub.
    let made_up = MadeUp(state);
    crate::routine_wire::save_blocker(&made_up, &proposal.candidate).is_none().then_some(reason)
}

/// The same home, without the promise that its devices are all the hub has.
struct MadeUp<'a>(&'a State);

impl Home for MadeUp<'_> {
    fn things(&self) -> &[crate::protocol::ThingRecord] {
        self.0.things()
    }
    fn knows_scenes(&self) -> bool {
        self.0.knows_scenes()
    }
    fn has_scene(&self, id: &str) -> bool {
        self.0.has_scene(id)
    }
    fn layout(&self) -> &wrath_routines::rooms::HomeLayout {
        self.0.layout()
    }
}

/// Adds an action that sets a saved scene. The routine refers to the scene, so changing the
/// scene later changes what the routine does.
fn add_scene(state: &mut State, scene_id: &str) {
    let Some(scene) = state.scenes.iter().find(|scene| scene.id == scene_id) else {
        return;
    };
    let action = RoutineAction::scene(scene.id.clone(), scene.name.clone());
    let name = scene.name.clone();
    let mut actions = state.routine_builder.spec.actions();
    // A fresh draft's placeholder action (no device chosen yet) gives way to the scene.
    if actions.len() == 1 && actions[0].kind.is_device() && actions[0].target_path.is_none() {
        actions.clear();
    }
    if actions.len() >= crate::state::MAX_ROUTINE_ACTIONS {
        state.routines_status = Some("This routine already has as many actions as it can.".to_owned());
        return;
    }
    actions.push(action);
    state.routine_builder.spec.set_actions(actions);
    state.routine_builder.sync_notify_texts();
    stale(state);
    state.routines_status = Some(format!(
        "Added {name}. The routine sets the scene as it is when it runs."
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_messages_say_what_the_hub_did() {
        assert_eq!(run_message(true, false, None, false), "Ran just now.");
        assert!(run_message(true, true, None, false).contains("after a wait"));
        assert_eq!(
            run_message(false, false, Some("it's dark"), false),
            "Didn't run: it only runs when it's dark, and right now that isn't so."
        );
        assert!(run_message(false, false, None, true).contains("already running"));
    }
}
