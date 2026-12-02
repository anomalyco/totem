//! Regression guards for `GrantTable`'s indexed, single-pass evaluation.
//!
//! The evaluator indexes grants per principal and selects the winning grant in one pass
//! instead of collecting every match. These tests pin the exact ordering and precedence
//! rules that pass must reproduce, so a future optimization cannot silently change which
//! grant wins.

use totem_core::{
    BusAction, Grant, GrantCheck, GrantDecision, GrantEffect, GrantTable, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, PrincipalKind, Provenance, SafetyClass, SchemaName,
    SchemaPattern, SubscriberClass, ThingId,
};

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn path(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn check<'a>(
    who: &'a PrincipalId,
    thing: ThingId,
    at: &'a Path,
    schema: &'a SchemaName,
) -> GrantCheck<'a> {
    GrantCheck {
        principal: who,
        subscriber_class: SubscriberClass::Standard,
        action: BusAction::Receive,
        thing_id: thing,
        path: at,
        schema,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Standard,
        thing_mounted_at: Some(chrono::Utc::now()),
        provenance: Provenance::from_origin(Origin::Adapter),
        hop_count: 1,
        now: chrono::Utc::now(),
    }
}

fn allow(target: GrantTarget, who: &PrincipalId, effect: GrantEffect) -> Grant {
    Grant::new(
        who.clone(),
        BusAction::Receive,
        target,
        SchemaPattern::Any,
        effect,
        PrincipalId::root(),
    )
    .with_follow_new(true)
}

#[test]
fn most_specific_target_wins_over_broader_targets() {
    // A broad glob Allow must never beat a narrower ExactPath or Thing-pinned grant.
    let table = GrantTable::new();
    let who = principal("/adapters/reader");
    table.register_principal(
        who.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );

    let thing = ThingId::mint();
    let at = path("/zone/alpha/one");
    let sch = schema("reading@1");

    let glob_id = table
        .add_grant(allow(
            GrantTarget::PathGlob(PathGlob::new("/zone/**").unwrap()),
            &who,
            GrantEffect::Allow,
        ))
        .unwrap();
    let exact_id = table
        .add_grant(allow(
            GrantTarget::ExactPath(at.clone()),
            &who,
            GrantEffect::Allow,
        ))
        .unwrap();
    let thing_id = table
        .add_grant(allow(GrantTarget::Thing(thing), &who, GrantEffect::Allow))
        .unwrap();

    // Thing > ExactPath > PathGlob, regardless of insertion order.
    match table.evaluate(&check(&who, thing, &at, &sch)) {
        GrantDecision::Allow { grant_id, .. } => assert_eq!(grant_id, thing_id),
        other => panic!("expected Allow, got {other:?}"),
    }

    // Drop the Thing-pinned grant: the ExactPath grant must now win.
    table.revoke_grant(thing_id, &PrincipalId::root()).unwrap();
    match table.evaluate(&check(&who, thing, &at, &sch)) {
        GrantDecision::Allow { grant_id, .. } => assert_eq!(grant_id, exact_id),
        other => panic!("expected Allow, got {other:?}"),
    }

    // Drop the ExactPath grant too: the glob is all that is left.
    table.revoke_grant(exact_id, &PrincipalId::root()).unwrap();
    match table.evaluate(&check(&who, thing, &at, &sch)) {
        GrantDecision::Allow { grant_id, .. } => assert_eq!(grant_id, glob_id),
        other => panic!("expected Allow, got {other:?}"),
    }

    // Nothing matches any more: default deny.
    table.revoke_grant(glob_id, &PrincipalId::root()).unwrap();
    assert!(matches!(
        table.evaluate(&check(&who, thing, &at, &sch)),
        GrantDecision::Deny(_)
    ));
}

#[test]
fn narrower_ask_outranks_broader_allow_in_both_insertion_orders() {
    let thing = ThingId::mint();
    let at = path("/zone/alpha/one");
    let sch = schema("reading@1");

    for broad_first in [true, false] {
        let table = GrantTable::new();
        table.set_policy_active(true);
        let who = principal("/adapters/reader");
        table.register_principal(
            who.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );

        let broad = allow(
            GrantTarget::PathGlob(PathGlob::new("/zone/**").unwrap()),
            &who,
            GrantEffect::Allow,
        );
        let narrow = allow(
            GrantTarget::ExactPath(at.clone()),
            &who,
            GrantEffect::Ask,
        );
        if broad_first {
            table.add_grant(broad).unwrap();
            table.add_grant(narrow).unwrap();
        } else {
            table.add_grant(narrow).unwrap();
            table.add_grant(broad).unwrap();
        }

        match table.evaluate(&check(&who, thing, &at, &sch)) {
            GrantDecision::Ask { .. } => {}
            other => panic!("broad_first={broad_first}: expected Ask, got {other:?}"),
        }
    }
}

#[test]
fn schema_specificity_breaks_target_ties_and_last_equal_grant_wins() {
    let table = GrantTable::new();
    let who = principal("/adapters/reader");
    table.register_principal(
        who.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );

    let thing = ThingId::mint();
    let at = path("/zone/alpha/one");
    let sch = schema("reading@1");
    let target = GrantTarget::PathGlob(PathGlob::new("/zone/**").unwrap());

    let mut any_grant = allow(target.clone(), &who, GrantEffect::Allow);
    any_grant.schema = SchemaPattern::Any;
    let mut family_grant = allow(target.clone(), &who, GrantEffect::Allow);
    family_grant.schema = SchemaPattern::Family("reading".to_string());
    let mut exact_grant = allow(target.clone(), &who, GrantEffect::Allow);
    exact_grant.schema = SchemaPattern::Exact(sch.clone());

    table.add_grant(any_grant).unwrap();
    table.add_grant(family_grant).unwrap();
    let exact_id = table.add_grant(exact_grant).unwrap();

    // Exact > Family > Any on identical targets.
    match table.evaluate(&check(&who, thing, &at, &sch)) {
        GrantDecision::Allow { grant_id, .. } => assert_eq!(grant_id, exact_id),
        other => panic!("expected Allow, got {other:?}"),
    }

    // Two grants identical in target and schema specificity: the LAST one wins, matching
    // `Iterator::max_by`.
    let table = GrantTable::new();
    table.register_principal(
        who.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    let first = table
        .add_grant(allow(target.clone(), &who, GrantEffect::Allow))
        .unwrap();
    let second = table
        .add_grant(allow(target.clone(), &who, GrantEffect::Allow))
        .unwrap();
    match table.evaluate(&check(&who, thing, &at, &sch)) {
        GrantDecision::Allow { grant_id, .. } => {
            assert_ne!(first, second);
            assert_eq!(grant_id, second, "the later equally-specific grant must win");
        }
        other => panic!("expected Allow, got {other:?}"),
    }
}

#[test]
fn deny_still_wins_over_every_allow_and_index_tracks_revocation() {
    let table = GrantTable::new();
    let who = principal("/adapters/reader");
    table.register_principal(
        who.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );

    let thing = ThingId::mint();
    let at = path("/zone/alpha/one");
    let sch = schema("reading@1");

    let narrow_allow = table
        .add_grant(allow(GrantTarget::Thing(thing), &who, GrantEffect::Allow))
        .unwrap();
    let broad_deny = table
        .add_grant(allow(
            GrantTarget::PathGlob(PathGlob::new("/zone/**").unwrap()),
            &who,
            GrantEffect::Deny,
        ))
        .unwrap();

    assert!(matches!(
        table.evaluate(&check(&who, thing, &at, &sch)),
        GrantDecision::Deny(_)
    ));

    // Revoking the Deny must immediately restore the narrow Allow: the per-principal index
    // has to stay in sync with revocation.
    table.revoke_grant(broad_deny, &PrincipalId::root()).unwrap();
    match table.evaluate(&check(&who, thing, &at, &sch)) {
        GrantDecision::Allow { grant_id, .. } => assert_eq!(grant_id, narrow_allow),
        other => panic!("expected Allow after revoking the Deny, got {other:?}"),
    }

    // Revoking everything must fall back to default deny.
    table
        .revoke_all_for_principal(&who, &PrincipalId::root())
        .unwrap();
    assert!(matches!(
        table.evaluate(&check(&who, thing, &at, &sch)),
        GrantDecision::Deny(_)
    ));
}

#[test]
fn grants_of_other_principals_never_leak_into_an_evaluation() {
    let table = GrantTable::new();
    let reader = principal("/adapters/reader");
    let other = principal("/adapters/other");
    for who in [&reader, &other] {
        table.register_principal(
            who.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );
    }

    let thing = ThingId::mint();
    let at = path("/zone/alpha/one");
    let sch = schema("reading@1");

    // Only `other` holds a grant.
    table
        .add_grant(allow(
            GrantTarget::PathGlob(PathGlob::any()),
            &other,
            GrantEffect::Allow,
        ))
        .unwrap();

    assert!(matches!(
        table.evaluate(&check(&reader, thing, &at, &sch)),
        GrantDecision::Deny(_)
    ));
    assert!(matches!(
        table.evaluate(&check(&other, thing, &at, &sch)),
        GrantDecision::Allow { .. }
    ));
}
