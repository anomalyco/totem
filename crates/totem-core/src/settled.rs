//! Whether the state the hub holds for a Thing is the Thing's own word (decision 0013).
//!
//! The retained state of a Thing is what it last reported. While a change to it is on its way,
//! and after the change was answered but before the Thing has reported the state it asked for,
//! that state is stale: a Thing that takes time to move still reads as it was until it has
//! moved. A change is never skipped on stale state, so the bus keeps, per Thing, the changes
//! sent to it that the Thing has not yet confirmed by a report.
//!
//! A Thing is *settled* when every change delivered to it has been seen in a report it made
//! since. A change is delivered when it is handed to the Thing's handler; one still waiting for
//! approval has not reached the Thing, so it leaves the Thing's state its own word. A change whose fields its reports never carry (an
//! `{"action": "close"}`) is never seen, so a Thing it was sent to stays unsettled: the safe
//! answer is always to send or ask again, never to skip. Pure: no I/O, no clock.

use std::collections::HashMap;

use serde_json::Value;

use crate::path::ThingId;

/// Most unconfirmed changes kept per Thing. Older ones are dropped, but a Thing with any left
/// is still unsettled, so dropping one never makes a Thing look settled sooner.
pub const MAX_UNCONFIRMED_PER_THING: usize = 16;

#[derive(Debug, Default, Clone, PartialEq)]
struct Mark {
    /// Changes to the Thing that have not finished yet (held for approval or awaiting an answer).
    in_flight: usize,
    /// Changes delivered to the Thing that no report of it has shown since.
    unconfirmed: Vec<Value>,
}

/// The changes in flight to each Thing, and those it has not yet confirmed.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ChangeLedger {
    pub(crate) safety: crate::safety::SafetyState,
    marks: HashMap<ThingId, Mark>,
}

impl ChangeLedger {
    /// Compare against the last confirmed report and reserve the command
    /// together, before a handler could report or another command could start.
    pub(crate) fn dispatch(
        &mut self,
        event: &crate::Event,
        retained: &crate::kernel::RetainedMap,
        plan: &crate::safety::ActuationPlan,
        charged_to: &crate::PrincipalId,
        epoch: crate::GrantEpoch,
        mint: impl FnOnce() -> uuid::Uuid,
    ) -> Result<(), crate::CoreError> {
        // Only an authenticated deputy is charged separately from the requester.
        // A caller-supplied causal parent by itself must never join two changes.
        let action = if *charged_to == event.emitter { event.id }
            else { event.causality.caused_by.unwrap_or(event.id) };
        let previous = retained.get(&event.thing_id)
            .and_then(|states| states.get(&event.schema))
            .filter(|_| self.settled(event.thing_id) || self.safety.continues(event, action))
            .map(std::sync::Arc::as_ref);
        self.safety.dispatched(event, previous, plan, action, epoch, mint)?;
        self.delivered(event.thing_id, event.payload.clone());
        Ok(())
    }

    pub(crate) fn report(
        &mut self,
        event: &crate::Event,
        hazard: crate::safety::HazardClass,
        now_ms: u64,
    ) -> Result<(), crate::CoreError> {
        self.safety.reported(event, hazard, now_ms)?;
        self.reported(event.thing_id, &event.payload);
        Ok(())
    }

    /// A change to `thing` started (it may still wait for approval).
    pub fn started(&mut self, thing: ThingId) {
        self.marks.entry(thing).or_default().in_flight += 1;
    }

    /// A change to `thing` finished. `delivered` is its payload when it reached the Thing's
    /// handler: the Thing may be moving now, until a report shows it.
    pub fn finished(&mut self, thing: ThingId, delivered: Option<Value>) {
        let Some(mark) = self.marks.get_mut(&thing) else {
            return;
        };
        mark.in_flight = mark.in_flight.saturating_sub(1);
        if let Some(change) = delivered {
            if mark.unconfirmed.len() >= MAX_UNCONFIRMED_PER_THING {
                mark.unconfirmed.remove(0);
            }
            mark.unconfirmed.push(change);
        }
        if mark.in_flight == 0 && mark.unconfirmed.is_empty() {
            self.marks.remove(&thing);
        }
    }

    /// The change `change` reached `thing`'s handler: from now on a report of `thing` that shows
    /// it confirms it, also one made while the handler is still answering (an adapter that
    /// reads the Thing again before it answers).
    pub fn delivered(&mut self, thing: ThingId, change: Value) {
        let mark = self.marks.entry(thing).or_default();
        if mark.unconfirmed.len() >= MAX_UNCONFIRMED_PER_THING {
            mark.unconfirmed.remove(0);
        }
        mark.unconfirmed.push(change);
    }

    /// The change `change` entered with [`Self::delivered`] never reached a handler after all.
    pub fn not_delivered(&mut self, thing: ThingId, change: &Value) {
        let Some(mark) = self.marks.get_mut(&thing) else {
            return;
        };
        if let Some(at) = mark.unconfirmed.iter().rposition(|kept| kept == change) {
            mark.unconfirmed.remove(at);
        }
        if mark.in_flight == 0 && mark.unconfirmed.is_empty() {
            self.marks.remove(&thing);
        }
    }

    /// `thing` reported `state`: every delivered change it shows is confirmed.
    pub fn reported(&mut self, thing: ThingId, state: &Value) {
        let Some(mark) = self.marks.get_mut(&thing) else {
            return;
        };
        // The latest change the report shows also settles every earlier one that set only
        // fields it set again: the Thing was told those last, and shows them.
        let latest_shown = mark.unconfirmed.iter().rposition(|change| holds(change, state));
        let set_again: Vec<String> = latest_shown
            .and_then(|at| mark.unconfirmed[at].as_object())
            .map(|fields| fields.keys().cloned().collect())
            .unwrap_or_default();
        let mut at = 0usize;
        mark.unconfirmed.retain(|change| {
            let earlier = latest_shown.is_some_and(|latest| at < latest);
            at += 1;
            let set_over = earlier
                && change
                    .as_object()
                    .is_some_and(|fields| fields.keys().all(|field| set_again.contains(field)));
            !holds(change, state) && !set_over
        });
        if mark.in_flight == 0 && mark.unconfirmed.is_empty() {
            self.marks.remove(&thing);
        }
    }

    /// Whether the reports of `thing` confirm every change handed to it. A change still waiting
    /// for approval, or not yet handed over, has not reached the Thing, so it leaves its state
    /// its own word.
    pub fn settled(&self, thing: ThingId) -> bool {
        self.marks.get(&thing).is_none_or(|mark| mark.unconfirmed.is_empty())
    }

    /// Whether nothing is in flight or unconfirmed anywhere.
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }
}

/// Whether `state` shows the change `change` asked for: every field the change sets is in the
/// state with the same value (numbers by value). An empty change, or one whose fields the state
/// does not carry, is never shown.
pub fn holds(change: &Value, state: &Value) -> bool {
    let Some(wanted) = change.as_object().filter(|wanted| !wanted.is_empty()) else {
        return false;
    };
    wanted
        .iter()
        .all(|(field, value)| state.get(field).is_some_and(|now| same_value(now, value)))
}

fn same_value(left: &Value, right: &Value) -> bool {
    match (left.as_f64(), right.as_f64()) {
        (Some(a), Some(b)) => (a - b).abs() < 1e-9,
        _ => left == right,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn thing() -> ThingId {
        ThingId::mint()
    }

    #[test]
    fn a_thing_nothing_was_sent_to_is_settled() {
        let ledger = ChangeLedger::default();
        assert!(ledger.settled(thing()));
    }

    #[test]
    fn an_answered_change_is_unsettled_until_the_thing_reports_it_moved() {
        let gate = thing();
        let mut ledger = ChangeLedger::default();
        ledger.started(gate);
        assert!(ledger.settled(gate), "waiting for approval, it has not reached the Thing");
        ledger.delivered(gate, json!({ "locked": false }));
        assert!(!ledger.settled(gate), "handed to the Thing");
        ledger.finished(gate, None);
        assert!(!ledger.settled(gate), "answered, but the Thing has not moved yet");
        ledger.reported(gate, &json!({ "locked": true, "state": 1 }));
        assert!(!ledger.settled(gate), "a report from before it moved confirms nothing");
        ledger.reported(gate, &json!({ "locked": false, "state": 0 }));
        assert!(ledger.settled(gate));
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_change_never_delivered_leaves_nothing_to_confirm() {
        let gate = thing();
        let mut ledger = ChangeLedger::default();
        ledger.started(gate);
        ledger.finished(gate, None);
        assert!(ledger.settled(gate));
    }

    #[test]
    fn a_report_while_another_change_is_in_flight_does_not_settle() {
        let gate = thing();
        let mut ledger = ChangeLedger::default();
        ledger.started(gate);
        ledger.finished(gate, Some(json!({ "locked": false })));
        ledger.started(gate);
        // Waiting for approval, it has not reached the Thing: the report is its own word.
        ledger.reported(gate, &json!({ "locked": false }));
        assert!(ledger.settled(gate), "a change not yet handed over makes nothing stale");
        ledger.delivered(gate, json!({ "locked": true }));
        assert!(!ledger.settled(gate), "the second change is on its way");
        ledger.finished(gate, Some(json!({ "locked": true })));
        ledger.reported(gate, &json!({ "locked": true }));
        assert!(ledger.settled(gate));
    }

    #[test]
    fn a_later_change_the_thing_shows_settles_an_earlier_one_it_set_over() {
        // Told one thing and then the other at once: the Thing never reported the first, but
        // it reports the one it was told last.
        let hatch = thing();
        let mut ledger = ChangeLedger::default();
        for locked in [false, true] {
            ledger.started(hatch);
            ledger.delivered(hatch, json!({ "locked": locked }));
            ledger.finished(hatch, None);
        }
        ledger.reported(hatch, &json!({ "locked": true, "state": 1 }));
        assert!(ledger.settled(hatch), "the last change it was told is the one it shows");

        // An earlier change to another field is not set over by it.
        let fader = thing();
        ledger.started(fader);
        ledger.delivered(fader, json!({ "on": true, "level": 0.4 }));
        ledger.finished(fader, None);
        ledger.started(fader);
        ledger.delivered(fader, json!({ "on": false }));
        ledger.finished(fader, None);
        ledger.reported(fader, &json!({ "on": false, "level": 0.2 }));
        assert!(!ledger.settled(fader), "its level was never shown");

        // A report of what it was told first, after it was told otherwise, settles nothing.
        let gate = thing();
        for locked in [false, true] {
            ledger.started(gate);
            ledger.delivered(gate, json!({ "locked": locked }));
            ledger.finished(gate, None);
        }
        ledger.reported(gate, &json!({ "locked": false }));
        assert!(!ledger.settled(gate), "what it was told last is not shown yet");
    }

    #[test]
    fn a_change_its_reports_never_carry_keeps_the_thing_unsettled() {
        let shutter = thing();
        let mut ledger = ChangeLedger::default();
        ledger.started(shutter);
        ledger.finished(shutter, Some(json!({ "action": "close" })));
        ledger.reported(shutter, &json!({ "position": 0.0, "state": "closed" }));
        assert!(!ledger.settled(shutter));
    }

    #[test]
    fn numbers_compare_by_value_and_an_empty_change_is_never_shown() {
        assert!(holds(&json!({ "position": 0 }), &json!({ "position": 0.0 })));
        assert!(!holds(&json!({}), &json!({ "on": true })));
        assert!(!holds(&json!({ "on": true }), &json!({})));
    }

    #[test]
    fn dropping_old_unconfirmed_changes_never_settles_a_thing_early() {
        let dimmer = thing();
        let mut ledger = ChangeLedger::default();
        for level in 0..(MAX_UNCONFIRMED_PER_THING + 4) {
            ledger.started(dimmer);
            ledger.finished(dimmer, Some(json!({ "level": level })));
        }
        ledger.reported(dimmer, &json!({ "level": 0 }));
        assert!(!ledger.settled(dimmer));
    }
}
