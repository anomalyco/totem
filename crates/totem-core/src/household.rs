//! The access every hub built on this core gives its owner, its routines engine and the part
//! that answers approvals, defined once.
//!
//! The hub (`totemd`) and the demo hub (`simulated-home`) both call these functions, so a
//! routine's request on a Critical Thing waits for a person on both, and neither can drift
//! from the other by keeping its own copy. [`household_access`] reads back what was given, so a test
//! can compare two running hubs.

use crate::error::CoreError;
use crate::grant::{BusAction, CriticalRule, Grant, GrantEffect, GrantTable, GrantTarget, PrincipalId, PrincipalKind};
use crate::path::PathGlob;
use crate::schema::{SchemaPattern, SubscriberClass};

/// Household role of a minted principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalRole {
    /// Full household administrator.
    Admin,
    /// Household member: asks the owner before acting on Critical Things and never answers approvals.
    Family,
    /// Visitor with read-only and constrained comfort access.
    Guest,
    /// Autonomous language-model agent.
    Agent,
}

impl PrincipalRole {
    /// Parses a role name (`admin`, `family`, `guest`, `agent`).
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(Self::Admin),
            "family" => Ok(Self::Family),
            "guest" => Ok(Self::Guest),
            "agent" => Ok(Self::Agent),
            other => Err(CoreError::Adapter(format!(
                "unknown principal role '{other}'"
            ))),
        }
    }

    /// Canonical lowercase name persisted in the state store.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Family => "family",
            Self::Guest => "guest",
            Self::Agent => "agent",
        }
    }

    /// Authoritative bus-stamped [`PrincipalKind`] for this role.
    pub fn principal_kind(self) -> PrincipalKind {
        match self {
            Self::Admin | Self::Family | Self::Guest => PrincipalKind::Human,
            Self::Agent => PrincipalKind::LlmAgent,
        }
    }

    /// Fixed [`SubscriberClass`] for this role.
    pub fn subscriber_class(self) -> SubscriberClass {
        match self {
            Self::Admin | Self::Family | Self::Guest => SubscriberClass::Standard,
            Self::Agent => SubscriberClass::Agent,
        }
    }


    pub fn critical_rule(self) -> CriticalRule {
        match self {
            Self::Admin => CriticalRule::Owner,
            Self::Family => CriticalRule::AskFirst,
            Self::Guest | Self::Agent => CriticalRule::Never,
        }
    }
}

/// The delegation kernel accepts only fully covered scopes. Where a role
/// grant is broader than all of the parent's remaining grants, request the
/// covered pieces instead. The kernel still applies Deny, Ask, constraints
/// and live ancestry to every piece.
pub(crate) fn scoped_ceiling(
    ceiling: &[Grant],
    parent: &[Grant],
    paths: &crate::PathTree,
) -> Vec<Grant> {
    let mut requested = Vec::new();
    for rule in ceiling {
        let covering = parent.iter().filter(|g| g.action == rule.action && g.effect != GrantEffect::Deny);
        if rule.effect == GrantEffect::Deny || covering.clone().any(|g| {
            rule.target.is_subset_of(&g.target, paths) && rule.schema.is_subset_of(&g.schema)
        }) {
            requested.push(rule.clone());
            continue;
        }
        for grant in covering {
            let mut piece = rule.clone();
            if !piece.target.is_subset_of(&grant.target, paths) {
                if !grant.target.is_subset_of(&piece.target, paths) {
                    continue;
                }
                piece.target = grant.target.clone();
            }
            if !piece.schema.is_subset_of(&grant.schema) {
                if !grant.schema.is_subset_of(&piece.schema) {
                    continue;
                }
                piece.schema = grant.schema.clone();
            }
            requested.push(piece);
        }
    }
    requested
}

/// Install the shared device rules before accepting any reports or requests.
pub fn install_home_safety(bus: &crate::EventBus) {
    use crate::safety::{COMMAND_RANGES, EXTERNAL_TEXT, PROTECTED_DEVICE_KINDS, REVERSIBLE};
    bus.grants().set_protected_kinds(PROTECTED_DEVICE_KINDS);
    bus.install_safety(COMMAND_RANGES, EXTERNAL_TEXT, REVERSIBLE);
}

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

/// Gives the hub's owner (the root principal) every action on every Thing, and the owner's
/// rule for Critical Things: the owner is the person an approval goes to, so their own
/// requests are not held (the clients ask them to confirm first).
pub fn grant_owner_access(grants: &GrantTable) -> Result<(), CoreError> {
    let root = PrincipalId::root();
    grants.register_household(root.clone(), PrincipalRole::Admin);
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
    Ok(())
}

/// Gives the routines engine (`engine`) what it needs and nothing a person must decide:
///
/// - it reads every Critical Thing, also one mounted after it started (for triggers and
///   conditions);
/// - each request it sends to one of them on its own (a routine's trigger) waits for a
///   person's approval, and it can never answer an approval;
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
