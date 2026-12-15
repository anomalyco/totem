//! What each kind of access token is offered, from the access the hub gave it (`GET
//! /v1/grants`): the hub's owner and an admin change routines, scenes and rooms and answer
//! approvals; a family member sees routines, activates scenes and changes rooms; an assistant
//! sees routines and activates scenes; a guest sees neither. What a token may not do is not
//! offered, or the screen says so.

use rune::{Env, Runtime};
use serde_json::json;

use crate::protocol::Grant;
use crate::state::{ConnectionStatus, Msg, RoutinesTab, Section, State, update};

fn grant(action: &str, glob: &str, schema: serde_json::Value, effect: &str) -> Grant {
    serde_json::from_value(json!({
        "id": format!("g-{action}-{glob}"), "principal": "/principals/someone", "action": action,
        "target": { "kind": "path_glob", "value": glob }, "schema": schema, "effect": effect,
    }))
    .expect("a grant")
}

/// A token signed in with the grants the hub gives `role` (the parts the app reads).
fn signed_in_as(role: &str) -> State {
    let any = json!({ "kind": "any" });
    let grants = match role {
        "owner" => vec![grant("emit", "/**", any.clone(), "allow"), grant("request", "/**", any.clone(), "allow")],
        "family" => vec![
            grant("emit", "/**", any.clone(), "allow"),
            grant("request", "/**", any.clone(), "allow"),
            grant("approve", "/**", any.clone(), "deny"),
            grant("request", "/**", json!({ "kind": "family", "value": "lock" }), "ask"),
        ],
        "assistant" => vec![
            grant("request", "/**", json!({ "kind": "family", "value": "switch" }), "allow"),
            grant("approve", "/**", any.clone(), "deny"),
        ],
        _ => vec![
            grant("emit", "/**", any.clone(), "deny"),
            grant("request", "/**", json!({ "kind": "family", "value": "switch" }), "allow"),
            grant("approve", "/**", any, "deny"),
        ],
    };
    let mut s = State {
        connection: ConnectionStatus::Connected {
            bus_id: "home".to_owned(),
            principal: format!("/principals/{role}"),
            grant_epoch: 1,
        },
        preview_mode: false,
        ..State::default()
    };
    s.grants = grants;
    s
}

fn shown(s: State, keys: &[&str]) -> Vec<bool> {
    let mut rt = Runtime::new(s, crate::view::view, (1280.0, 800.0), Env::new(true, 2.0));
    rt.frame(0.0);
    keys.iter().map(|k| rt.find(k).is_some()).collect()
}

#[test]
fn only_the_owner_or_an_admin_is_offered_to_add_change_or_run_routines() {
    let flow = State::default().flows[0].id.clone();
    let keys = [
        "routine-new-btn".to_owned(),
        format!("routine-run-{flow}"),
        format!("routine-switch-{flow}"),
        "routines-owner-only".to_owned(),
        "routines-tab-dryrun".to_owned(),
    ];
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    for role in ["owner", "family", "assistant"] {
        let mut s = signed_in_as(role);
        let _ = update(&mut s, Msg::SelectSection(Section::Routines));
        let owner = role == "owner";
        assert_eq!(s.may_manage_routines(), owner, "{role}");
        assert_eq!(
            shown(s, &keys),
            [owner, owner, owner, !owner, false],
            "{role}: New routine, Run now, the switch, why not, no Test tab"
        );
        let mut s = signed_in_as(role);
        let _ = update(&mut s, Msg::SelectSection(Section::Routines));
        let _ = update(&mut s, Msg::EditRoutine(flow.clone()));
        if !owner {
            s.routine_builder.open = true;
            s.routine_builder.editing_id = Some(flow.clone());
            assert!(update(&mut s, Msg::RunDryRun).is_empty());
            assert!(!s.dry_run.running);
        }
        assert_eq!(shown(s, &["dryrun-run-btn"]), [owner]);
    }
    // Asked anyway (a stale press), nothing is sent.
    let mut s = signed_in_as("family");
    assert!(update(&mut s, Msg::OpenNewRoutine).is_empty());
    assert!(!s.routine_builder.open);
    assert!(update(&mut s, Msg::ToggleFlow { flow_id: flow.clone() }).is_empty());
}

#[test]
fn a_family_member_activates_scenes_but_never_saves_or_changes_one() {
    for role in ["owner", "family"] {
        let mut s = signed_in_as(role);
        let _ = update(&mut s, Msg::SelectSection(Section::Routines));
        s.routines_tab = RoutinesTab::Scenes;
        s.scenes = vec![crate::state::SceneSummary {
            id: "scene-1".to_owned(),
            name: "Away mode".to_owned(),
            entries: 6,
            captured_at: None,
            raw: json!({}),
        }];
        let owner = role == "owner";
        assert_eq!(
            shown(s, &["scene-capture-btn", "scene-pick-btn", "scene-activate-scene-1"]),
            [owner, owner, true], "{role}"
        );
    }
}
