//! Routine editing beyond the basic builder messages: Run now, the two-step Delete, answering
//! the sentence reader's questions, the device a trigger listens to, waits, adding a scene's
//! devices, and the scene's explicit "update from your home now".
//!
//! [`update`] is the only entry point; `state.rs` forwards [`RoutineMsg`]s here.

use std::collections::BTreeSet;

use rune::TextEdit;
use serde_json::json;

use crate::nl_parser::{ParsedFix, ParsedQuestion};
use crate::routine_model::{ActionRequest, DeviceChange, TriggerSubject, step_wait};
use crate::state::{
    ActionKind, Effect, RoutineAction, RoutineProposal, RoutineSpec, State, TriggerKind,
    diff_routine, overlay_parsed_routine,
};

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
    /// `true` once "Update from your home now" has been pressed in the scene panel.
    pub recapture_armed: bool,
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
    /// Sends the routine's actions now, up to its first wait.
    RunNow(String),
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
    /// Adds every device a scene sets, as actions with the scene's saved settings.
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
        RoutineMsg::RunNow(flow_id) => run_now(state, &flow_id),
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

/// The sentence shown under a routine after Run now.
pub fn run_message(sent: usize, later: usize) -> String {
    let actions = |n: usize| if n == 1 { "1 action".to_owned() } else { format!("{n} actions") };
    match (sent, later) {
        (_, 0) => format!("Sent {} just now.", actions(sent)),
        (0, _) => "This routine starts with a wait, so nothing was sent. It runs in full when it's triggered.".to_owned(),
        (_, 1) => format!(
            "Sent {} just now. The one after the wait runs only when the routine is triggered.",
            actions(sent)
        ),
        (_, later) => format!(
            "Sent {} just now. The {later} after the wait run only when the routine is triggered.",
            actions(sent)
        ),
    }
}

fn run_now(state: &mut State, flow_id: &str) -> Vec<Effect> {
    let Some(flow) = state.flows.iter().find(|flow| flow.id == flow_id) else {
        return Vec::new();
    };
    let Some(spec) = flow.spec.clone() else {
        state.routine_ui.last_run = Some((
            flow_id.to_owned(),
            "This routine was made outside the app, so it can't be run from here.".to_owned(),
        ));
        return Vec::new();
    };
    let outcome = crate::routine_wire::run_now(state, &spec);
    if state.preview_mode {
        let message = match outcome {
            Ok((bodies, later)) => format!(
                "Demo home: nothing was sent. On your hub this would send {}{}.",
                if bodies.len() == 1 { "1 action".to_owned() } else { format!("{} actions", bodies.len()) },
                if later > 0 { " now and the rest after the wait" } else { "" }
            ),
            Err(reason) => reason,
        };
        state.routine_ui.last_run = Some((flow_id.to_owned(), message));
        return Vec::new();
    }
    if !state.connection.is_connected() {
        state.routine_ui.last_run = Some((
            flow_id.to_owned(),
            "Connect to your hub to run this routine.".to_owned(),
        ));
        return Vec::new();
    }
    match outcome {
        Ok((bodies, later)) => {
            state.routine_ui.last_run = Some((flow_id.to_owned(), run_message(bodies.len(), later)));
            bodies
                .into_iter()
                .map(|body| Effect::SendRequest {
                    body,
                    rollback: None,
                })
                .collect()
        }
        Err(reason) => {
            state.routine_ui.last_run = Some((flow_id.to_owned(), reason));
            Vec::new()
        }
    }
}

/// Builds a proposal from the parser's outcome against the current draft.
pub fn proposal_from(
    draft: &RoutineSpec,
    sentence: String,
    outcome: crate::nl_parser::ParseOutcome,
) -> RoutineProposal {
    let candidate = overlay_parsed_routine(draft, &outcome.routine);
    let parsed_actions = outcome.routine.actions.len();
    let understood = outcome.routine.trigger.is_some()
        || !outcome.routine.conditions.is_empty()
        || !outcome.routine.actions.is_empty();
    RoutineProposal {
        items: diff_routine(draft, &candidate, &Default::default()),
        candidate,
        name_hint: outcome.routine.name_hint.clone(),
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
    let draft = state.routine_builder.spec.clone();
    let Some(proposal) = &mut state.routine_proposal else {
        return;
    };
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
                proposal.candidate = next;
                proposal.parsed_actions += 1;
                proposal.understood = true;
                proposal.items = diff_routine(&draft, &proposal.candidate, &Default::default());
                return;
            }
        };
        proposal.candidate = overlay_parsed_routine(&proposal.candidate, &parsed);
        proposal.understood = true;
    }
    proposal.items = diff_routine(&draft, &proposal.candidate, &Default::default());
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

/// Appends every device a scene sets to the draft, with the scene's saved settings.
fn add_scene(state: &mut State, scene_id: &str) {
    let Some(scene) = state.scenes.iter().find(|scene| scene.id == scene_id) else {
        return;
    };
    let name = scene.name.clone();
    let entries = crate::state::scene_entries(&scene.raw);
    if entries.is_empty() {
        state.routines_status = Some(format!("{name} has no devices to add."));
        return;
    }
    let mut actions = state.routine_builder.spec.actions();
    // A fresh draft's placeholder action (no device chosen yet) gives way to the scene.
    if actions.len() == 1 && actions[0].kind.is_device() && actions[0].target_path.is_none() {
        actions.clear();
    }
    let room = crate::state::MAX_ROUTINE_ACTIONS.saturating_sub(actions.len());
    let added = entries.len().min(room);
    for entry in entries.into_iter().take(room) {
        actions.push(RoutineAction::device_request(
            entry.label(),
            entry.target_path.clone(),
            ActionRequest {
                schema: entry.schema.clone(),
                payload: entry.payload.clone(),
            },
        ));
    }
    state.routine_builder.spec.set_actions(actions);
    state.routine_builder.sync_notify_texts();
    stale(state);
    state.routines_status = Some(format!(
        "Added {added} {} from {name}. Changing the scene later won't change this routine.",
        if added == 1 { "device" } else { "devices" }
    ));
}

/// A default change for a freshly chosen trigger subject: the first change it can report.
pub fn default_subject(path: &str, label: &str, changes: &[DeviceChange]) -> Option<TriggerSubject> {
    changes.first().map(|change| TriggerSubject {
        path: path.to_owned(),
        label: label.to_owned(),
        change: *change,
    })
}

/// The payload a scene re-capture sends for the open inspector, scoped to the scene's devices.
pub fn recapture_payload(state: &State) -> Result<serde_json::Value, String> {
    let plan = state.scene_edit_plan()?;
    Ok(json!({
        "id": plan.id,
        "name": plan.name,
        "target": plan.target,
        "schemas": plan.schemas,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_messages_count_what_was_sent_and_what_waits() {
        assert_eq!(run_message(1, 0), "Sent 1 action just now.");
        assert_eq!(
            run_message(2, 1),
            "Sent 2 actions just now. The one after the wait runs only when the routine is triggered."
        );
        assert!(run_message(0, 2).contains("starts with a wait"));
    }
}
