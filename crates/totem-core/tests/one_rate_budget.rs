//! A principal's rate limit is one budget across everything it does, not one per grant.
//!
//! An assistant's role gives it one grant per kind of change (switches, brightness, scenes and
//! so on), each "at most 30 a minute". Counted per grant, an assistant that had used its 30
//! switch changes could still change brightness 30 times, activate scenes 30 times, and so on:
//! far more than the 30 a minute the household was promised. Grants of one principal that
//! carry the same limit draw on one budget; a different limit is a budget of its own.

use chrono::{TimeZone, Utc};
use totem_core::{
    BusAction, GrantCheck, GrantConstraints, GrantEffect, GrantTarget, KernelGrantState,
    KernelRateLimiter, Path, PathGlob, PrincipalId, PrincipalKind, Provenance, Origin, RateLimit,
    SafetyClass, SchemaName, SchemaPattern, SubscriberClass, ThingId, Grant,
};

const PER_MINUTE: RateLimit = RateLimit { max_events: 30, window_ms: 60_000, cooldown_ms: None };
const NS_PER_MS: u64 = 1_000_000;

fn limited(principal: &PrincipalId, family: &str, limit: RateLimit) -> Grant {
    Grant::new(
        principal.clone(),
        BusAction::Request,
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Family(family.to_string()),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_constraints(GrantConstraints { max_rate: Some(limit), ..GrantConstraints::default() })
}

struct Home {
    grants: KernelGrantState,
    limiter: KernelRateLimiter,
    assistant: PrincipalId,
    thing: ThingId,
    path: Path,
}

impl Home {
    fn new(grants: &[(&str, RateLimit)]) -> Self {
        let assistant = PrincipalId::new("/principals/assistant").unwrap();
        let mut state = KernelGrantState::new();
        state.register_principal(assistant.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap();
        for (family, limit) in grants {
            state.add_grant(limited(&assistant, family, *limit), now).unwrap();
        }
        Self {
            grants: state,
            limiter: KernelRateLimiter::default(),
            assistant,
            thing: ThingId::mint(),
            path: Path::new("/home/lamp").unwrap(),
        }
    }

    /// One change on `schema` at `at_ms`: `Ok` when it fits the budget, else the retry time.
    fn change(&mut self, schema: &str, at_ms: u64) -> Result<(), u64> {
        let schema = SchemaName::parse(schema).unwrap();
        let check = GrantCheck {
            principal: &self.assistant,
            subscriber_class: SubscriberClass::Agent,
            action: BusAction::Request,
            thing_id: self.thing,
            path: &self.path,
            schema: &schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: Some(Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).single().unwrap()),
            provenance: Provenance::from_origin(Origin::LlmDerived),
            hop_count: 4,
            now: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 1).single().unwrap(),
        };
        let (_, limits) = self.grants.evaluate_with_limits(&check);
        assert!(!limits.is_empty(), "{schema} is rate limited");
        self.limiter.check_and_record_all(&limits, at_ms * NS_PER_MS)
    }
}

#[test]
fn one_budget_covers_every_kind_of_change_a_principal_makes() {
    let mut home = Home::new(&[("switch", PER_MINUTE), ("brightness", PER_MINUTE), ("scene", PER_MINUTE)]);
    for n in 0..30 {
        home.change("switch@1", 1_000 + n).expect("inside the budget");
    }
    // The 31st change in the minute is refused whatever kind it is, with when to try again.
    assert_eq!(home.change("switch@1", 2_000), Err(59_000));
    assert_eq!(home.change("brightness@1", 2_000), Err(59_000));
    assert_eq!(home.change("scene@1", 2_000), Err(59_000));
    // A minute after the first change, one change is available again; a minute after the
    // last, all of them.
    assert_eq!(home.change("brightness@1", 60_999), Err(1));
    home.change("brightness@1", 61_000).expect("the first change left the window");
    assert!(home.change("scene@1", 61_000).is_err());
    for n in 1..30 {
        home.change("scene@1", 61_000 + n).expect("the rest left the window");
    }
}

#[test]
fn a_different_limit_is_a_budget_of_its_own_and_both_are_kept() {
    let slow = RateLimit { max_events: 2, window_ms: 60_000, cooldown_ms: None };
    let mut home = Home::new(&[("switch", PER_MINUTE), ("media", slow)]);
    home.change("media@1", 0).unwrap();
    home.change("media@1", 1).unwrap();
    assert!(home.change("media@1", 2).is_err(), "the tighter limit holds");
    for n in 0..30 {
        home.change("switch@1", 10 + n).expect("the switch budget is separate");
    }
}
