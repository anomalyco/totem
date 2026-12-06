//! The access every hub built on this core gives its owner, its routines engine and the part
//! that answers approvals, defined once.
//!
//! The hub (`totemd`) and the demo hub (`simulated-home`) both call these functions, so a
//! routine that unlocks a door waits for a person on both, and neither can drift from the
//! other by keeping its own copy. [`household_access`] reads back what was given, so a test
//! can compare two running hubs.

use crate::error::CoreError;
use crate::grant::{BusAction, CriticalRule, Grant, GrantEffect, GrantTable, GrantTarget, PrincipalId, PrincipalKind};
use crate::path::PathGlob;
use crate::schema::{SchemaPattern, SubscriberClass};

/// Every action the owner may take, everywhere.
const OWNER_ACTIONS: [BusAction; 7] = [
    BusAction::Emit,
    BusAction::Receive,
    BusAction::Request,
    BusAction::Spawn,
    BusAction::Mount,
    BusAction::Approve,
    BusAction::RegisterSchema,
];

/// Gives the hub's owner (the root principal) every action on every device, and the owner's
/// rule for locks, garage doors, covers, valves and the alarm: the owner is the person an
/// approval goes to, so their own changes go straight to the device (the app and `totem` ask
/// them to confirm first).
pub fn grant_owner_access(grants: &GrantTable) -> Result<(), CoreError> {
    let root = PrincipalId::root();
    grants.register_principal(root.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in OWNER_ACTIONS {
        grants.add_grant(Grant::new(
            root.clone(),
            action,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))?;
    }
    grants.set_critical_rule(root, CriticalRule::Owner);
    Ok(())
}

/// Gives the routines engine (`engine`) what it needs and nothing a person must decide:
///
/// - it reads the state of every lock, garage door, cover, valve and alarm, also one added
///   after it started ("when the front door unlocks", "only if the garage is closed");
/// - each change it makes to one of them on its own (a routine's trigger, a scene it activates
///   for itself) waits for a person's approval, and it can never answer an approval;
/// - what it does because someone asked (a routine run by hand, a scene, a toggle) it does as
///   that person, with their access and their approvals (decision 0008).
pub fn grant_routines_engine_access(grants: &GrantTable, engine: &PrincipalId) {
    grants.allow_reading_new_critical(engine.clone());
    grants.set_critical_rule(engine.clone(), CriticalRule::AskFirst);
    grants.allow_acting_for_callers(engine.clone());
}

/// Lets the part that serves the app and `totem approvals` (`server`) hold a request that
/// needs a person until one answers, instead of refusing it. It gains no power over grants.
pub fn answer_approvals_through(grants: &GrantTable, server: &PrincipalId) {
    grants.register_policy_principal(server.clone());
}

/// What a hub gave its owner, its routines engine and its approvals, as one comparable value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HouseholdAccess {
    /// The owner's rule for protected devices.
    pub owner_rule: Option<CriticalRule>,
    /// The routines engine's rule for protected devices.
    pub engine_rule: Option<CriticalRule>,
    /// Whether the routines engine reads protected devices added after it started.
    pub engine_reads_new_critical: bool,
    /// Whether the routines engine acts for the person who asked it.
    pub engine_acts_for_callers: bool,
    /// Whether a request that needs a person is held for one (rather than refused).
    pub approvals_answered: bool,
}

/// Reads back the access a hub gave its owner and its routines engine (`engine`).
pub fn household_access(grants: &GrantTable, engine: &PrincipalId) -> HouseholdAccess {
    HouseholdAccess {
        owner_rule: grants.critical_rule(&PrincipalId::root()),
        engine_rule: grants.critical_rule(engine),
        engine_reads_new_critical: grants.reads_new_critical(engine),
        engine_acts_for_callers: grants.acts_for_callers(engine),
        approvals_answered: grants.is_policy_active(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_engine_asks_first_and_the_owner_does_not() {
        let grants = GrantTable::new();
        let engine = PrincipalId::new("/adapters/flow").unwrap();
        grant_owner_access(&grants).unwrap();
        grant_routines_engine_access(&grants, &engine);
        answer_approvals_through(&grants, &PrincipalId::new("/adapters/http").unwrap());
        assert_eq!(
            household_access(&grants, &engine),
            HouseholdAccess {
                owner_rule: Some(CriticalRule::Owner),
                engine_rule: Some(CriticalRule::AskFirst),
                engine_reads_new_critical: true,
                engine_acts_for_callers: true,
                approvals_answered: true,
            }
        );
    }
}
