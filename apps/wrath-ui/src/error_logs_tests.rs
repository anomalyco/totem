//! Unit tests for Settings > General > Local error logs:
//! owner visibility vs unauthorized hiding, empty vs populated state, toggling on/off,
//! copy export text, clear action, reconnect/home-switch reload, and stale/concurrent race guards.

use std::collections::BTreeMap;

use rune::{Env, Runtime};
use serde_json::json;

use crate::client::ServerSnapshot;
use crate::error_logs::{ErrorLogEntry, ErrorLogsSnapshot, ErrorLogsState};
use crate::hub_error::HubError;
use crate::protocol::{Grant, GrantsResponse, HealthResponse, PathsResponse, SchemasResponse};
use crate::state::{SessionState, Effect, HomeProfile, Msg, Section, State, SystemTab, update};

fn grant(action: &str, glob: &str, schema: serde_json::Value, effect: &str) -> Grant {
    serde_json::from_value(json!({
        "id": format!("g-{action}-{glob}"),
        "principal": "/principals/someone",
        "action": action,
        "target": { "kind": "path_glob", "value": glob },
        "schema": schema,
        "effect": effect,
    }))
    .expect("grant")
}

fn owner_grants() -> Vec<Grant> {
    let any = json!({ "kind": "any" });
    vec![
        grant("emit", "/**", any.clone(), "allow"),
        grant("request", "/**", any, "allow"),
    ]
}

fn family_grants() -> Vec<Grant> {
    let any = json!({ "kind": "any" });
    let mut grants = owner_grants();
    grants.push(grant("approve", "/**", any, "deny"));
    grants
}

fn connected_owner() -> State {
    let mut s = State {
        connection: SessionState::Connected {
            hub_info: None,
            bus_id: "home".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        },
        ..State::default()
    };
    s.grants = owner_grants();
    s
}

fn connected_family() -> State {
    let mut s = connected_owner();
    s.grants = family_grants();
    s
}

fn snapshot_for(bus_id: &str, grants: Vec<Grant>) -> ServerSnapshot {
    ServerSnapshot {
        health: HealthResponse {
            status: "ok".to_owned(),
            bus_id: bus_id.to_owned(),
            adapters_running: 1,
        },
        paths: PathsResponse { paths: Vec::new() },
        schemas: SchemasResponse {
            schemas: Vec::new(),
        },
        grants: GrantsResponse {
            principal: "/principals/root".to_owned(),
            grant_epoch: 2,
            grants,
        },
    }
}

fn empty_logs(enabled: bool) -> ErrorLogsSnapshot {
    ErrorLogsSnapshot {
        enabled,
        path: "/var/lib/wrath/logs/errors.jsonl".to_owned(),
        bytes: 0,
        total_entries: 0,
        entries: Vec::new(),
        text: "Wrath Local Error Log Export\nLocal log export (never sent automatically)\n\n(no error or warning entries recorded)\n"
            .to_owned(),
    }
}

fn populated_logs(enabled: bool) -> ErrorLogsSnapshot {
    let mut fields = BTreeMap::new();
    fields.insert("token".to_owned(), "[redacted]".to_owned());
    ErrorLogsSnapshot {
        enabled,
        path: "/var/lib/wrath/logs/errors.jsonl".to_owned(),
        bytes: 1536,
        total_entries: 2,
        entries: vec![
            ErrorLogEntry {
                timestamp: "2026-12-11T10:00:00.000Z".to_owned(),
                level: "ERROR".to_owned(),
                target: "wrath_daemon::hue".to_owned(),
                message: "hue bridge failed".to_owned(),
                fields,
            },
            ErrorLogEntry {
                timestamp: "2026-12-11T10:01:00.000Z".to_owned(),
                level: "WARN".to_owned(),
                target: "wrath_daemon::zigbee".to_owned(),
                message: "retrying coordinator".to_owned(),
                fields: BTreeMap::new(),
            },
        ],
        text: "Wrath Local Error Log Export\nLocal log export (never sent automatically)\n\n2026-12-11T10:00:00.000Z ERROR wrath_daemon::hue: hue bridge failed token=[redacted]\n"
            .to_owned(),
    }
}

fn render_general(s: State) -> Runtime<State> {
    let mut rt = Runtime::new(s, crate::view::view, (1280.0, 800.0), Env::new(true, 2.0));
    rt.frame(0.0);
    rt
}

#[test]
fn opening_settings_general_loads_error_logs_only_for_connected_owner_and_hides_when_unauthorized() {
    let mut owner = connected_owner();
    let generation = owner.session_generation;
    let _ = update(&mut owner, Msg::SelectSection(Section::System));
    let fx = update(&mut owner, Msg::SelectSystemTab(SystemTab::General));
    assert!(
        fx.contains(&Effect::LoadErrorLogs { generation }),
        "owner opening Settings > General should load error logs: {fx:?}"
    );

    // If the hub replies unauthorized (401/403) or unavailable (501), hide the section cleanly.
    let _ = update(
        &mut owner,
        Msg::ErrorLogsLoadFailed {
            message: "Only the hub owner may read local error logs.".to_owned(),
            hidden: true,
            generation,
        },
    );
    assert_eq!(owner.error_logs, ErrorLogsState::Unavailable);
    let rt = render_general(owner);
    assert!(
        rt.find("general-error-logs-section").is_none(),
        "section must be hidden when unauthorized"
    );

    // Non-owner (family) never triggers LoadErrorLogs and never sees the section.
    let mut family = connected_family();
    let _ = update(&mut family, Msg::SelectSection(Section::System));
    let family_fx = update(&mut family, Msg::SelectSystemTab(SystemTab::General));
    assert!(!family_fx.iter().any(|e| matches!(e, Effect::LoadErrorLogs { .. })));
    let rt_family = render_general(family);
    assert!(rt_family.find("general-error-logs-section").is_none());

    // Demo mode never triggers LoadErrorLogs and never sees the section.
    let mut demo = State::default();
    let _ = update(&mut demo, Msg::SelectSection(Section::System));
    let demo_fx = update(&mut demo, Msg::SelectSystemTab(SystemTab::General));
    assert!(!demo_fx.iter().any(|e| matches!(e, Effect::LoadErrorLogs { .. })));
    let rt_demo = render_general(demo);
    assert!(rt_demo.find("general-error-logs-section").is_none());
}

#[test]
fn empty_vs_populated_state_renders_expected_status_and_controls() {
    let mut s = connected_owner();
    let generation = s.session_generation;
    s.section = Section::System;
    s.system_tab = SystemTab::General;

    // Empty state
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(empty_logs(true)),
            generation,
        },
    );
    assert_eq!(s.error_logs.status_summary(), Some("No errors recorded yet".to_owned()));
    assert!(!s.error_logs.can_clear());
    let rt_empty = render_general(s);
    assert!(rt_empty.find("general-error-logs-section").is_some());
    assert!(rt_empty.find("error-logs-toggle").is_some());
    assert!(rt_empty.find("error-logs-status").is_some());
    assert!(rt_empty.find("error-logs-copy").is_some());
    assert!(rt_empty.find("error-logs-clear").is_some());

    // Populated state
    let mut s = rt_empty.state;
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation,
        },
    );
    assert_eq!(
        s.error_logs.status_summary(),
        Some("2 entries (1.5 KiB)".to_owned())
    );
    assert!(s.error_logs.can_clear());
    let summary = s.error_logs.status_summary().unwrap();
    assert!(!summary.chars().any(|c| matches!(c as u32, 0x2014 | 0x00B7)));
    let rt_pop = render_general(s);
    assert!(rt_pop.find("general-error-logs-section").is_some());
    assert!(rt_pop.find("error-logs-copy").is_some());
    assert!(rt_pop.find("error-logs-clear").is_some());
}

#[test]
fn toggling_error_logs_on_and_off_emits_effects_and_reverts_on_failure() {
    let mut s = connected_owner();
    let generation = s.session_generation;
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation,
        },
    );

    // Turn off
    let fx_off = update(&mut s, Msg::SetErrorLogsEnabled(false));
    assert_eq!(
        fx_off,
        vec![Effect::SetErrorLogsEnabled {
            enabled: false,
            generation,
        }]
    );
    assert!(s.error_logs.busy());
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    // Confirm saved
    let _ = update(
        &mut s,
        Msg::ErrorLogsSettingSaved {
            enabled: false,
            generation,
        },
    );
    assert!(!s.error_logs.busy());
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    // Turn back on, then simulate failure -> reverts cleanly to false
    let fx_on = update(&mut s, Msg::SetErrorLogsEnabled(true));
    assert_eq!(
        fx_on,
        vec![Effect::SetErrorLogsEnabled {
            enabled: true,
            generation,
        }]
    );
    assert_eq!(s.error_logs.is_enabled(), Some(true));

    let _ = update(
        &mut s,
        Msg::ErrorLogsToggleFailed {
            message: "Could not update local error log setting.".to_owned(),
            generation,
        },
    );
    assert!(!s.error_logs.busy());
    assert_eq!(s.error_logs.is_enabled(), Some(false));
    assert_eq!(
        s.error_logs.notice(),
        Some("Could not update local error log setting.")
    );
}

#[test]
fn copy_export_text_and_clear_action_update_state_cleanly() {
    let mut s = connected_owner();
    let generation = s.session_generation;
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let snap = populated_logs(true);
    let expected_export = snap.text.clone();
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(snap),
            generation,
        },
    );

    assert_eq!(
        s.error_logs.export_text_to_copy(),
        Some(expected_export.as_str())
    );

    // Clicking "Copy logs" in the rendered view dispatches ErrorLogsCopied and shows notice.
    let mut rt = render_general(s);
    let (cx, cy) = rt.find("error-logs-copy").expect("Copy logs button");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .error_logs
            .notice()
            .is_some_and(|n| n.to_ascii_lowercase().contains("copied")),
        "expected copied notice, got {:?}",
        rt.state.error_logs.notice()
    );
    assert!(rt.find("error-logs-notice").is_some());

    // Clear action emits Effect::ClearErrorLogs and resets snapshot once confirmed.
    let mut s2 = rt.state;
    let fx_clear = update(&mut s2, Msg::ClearErrorLogs);
    assert_eq!(fx_clear, vec![Effect::ClearErrorLogs { generation }]);
    assert!(s2.error_logs.busy());

    let _ = update(&mut s2, Msg::ErrorLogsCleared { generation });
    assert!(!s2.error_logs.busy());
    assert_eq!(
        s2.error_logs.status_summary(),
        Some("No errors recorded yet".to_owned())
    );
    assert!(!s2.error_logs.can_clear());
    assert_eq!(s2.error_logs.is_enabled(), Some(true));

    // Sign out clears hub-derived error log state.
    let _ = update(&mut s2, Msg::SignOut);
    assert_eq!(s2.error_logs, ErrorLogsState::Idle);
}

#[test]
fn snapshot_loaded_reloads_or_clears_error_logs_on_home_switch_and_reconnect() {
    // 1. Home switch while on Settings > General must reload instead of vanishing.
    let mut s = connected_owner();
    s.homes = vec![
        HomeProfile {
            id: "home-a".to_owned(),
            name: "Home A".to_owned(),
            url: "http://127.0.0.1:8787".to_owned(),
            token: Some("tok-a".to_owned()),
        },
        HomeProfile {
            id: "home-b".to_owned(),
            name: "Home B".to_owned(),
            url: "http://127.0.0.1:8788".to_owned(),
            token: Some("tok-b".to_owned()),
        },
    ];
    s.active_home_id = "home-a".to_owned();
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let gen_a = s.session_generation;
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation: gen_a,
        },
    );

    let _ = update(&mut s, Msg::SelectHome("home-b".to_owned()));
    assert_eq!(s.error_logs, ErrorLogsState::Idle);

    let fx_switch = update(
        &mut s,
        Msg::SnapshotLoaded(Box::new(snapshot_for("hub-b", owner_grants()))),
    );
    let gen_b = s.session_generation;
    assert!(gen_b > gen_a);
    assert!(
        fx_switch.contains(&Effect::LoadErrorLogs { generation: gen_b }),
        "SnapshotLoaded on Settings > General should load error logs for the new hub: {fx_switch:?}"
    );
    assert_eq!(s.error_logs, ErrorLogsState::Loading);
    assert!(matches!(s.error_logs, ErrorLogsState::Loading));

    // Populate Hub B, then simulate a disconnect + reconnect while still on Settings > General.
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(false)),
            generation: gen_b,
        },
    );
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
    let fx_reconnect = update(
        &mut s,
        Msg::SnapshotLoaded(Box::new(snapshot_for("hub-b", owner_grants()))),
    );
    let gen_reconnect = s.session_generation;
    assert!(gen_reconnect > gen_b);
    assert!(
        fx_reconnect.contains(&Effect::LoadErrorLogs {
            generation: gen_reconnect,
        }),
        "SnapshotLoaded after reconnect should clear stale entries and reload: {fx_reconnect:?}"
    );
    assert_eq!(s.error_logs, ErrorLogsState::Loading);

    // 2. Reconnecting as a non-owner clears stale owner logs and does not emit LoadErrorLogs.
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation: gen_reconnect,
        },
    );
    let fx_family = update(
        &mut s,
        Msg::SnapshotLoaded(Box::new(snapshot_for("hub-b", family_grants()))),
    );
    assert!(!fx_family.iter().any(|e| matches!(e, Effect::LoadErrorLogs { .. })));
    assert_eq!(s.error_logs, ErrorLogsState::Idle);
}

#[test]
fn hidden_action_failure_clears_busy_and_pending_rollback() {
    let mut s = connected_owner();
    let generation = s.session_generation;
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation,
        },
    );

    let fx = update(&mut s, Msg::SetErrorLogsEnabled(false));
    assert_eq!(
        fx,
        vec![Effect::SetErrorLogsEnabled {
            enabled: false,
            generation,
        }]
    );
    assert!(s.error_logs.busy());
    assert!(matches!(s.error_logs, ErrorLogsState::Ready { action: crate::error_logs::ErrorLogsAction::Toggling { rollback_enabled: true }, .. }));

    // When PUT or DELETE answers 401/403/501, client dispatches ErrorLogsLoadFailed { hidden: true }.
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoadFailed {
            message: "Only the hub owner may change local error log settings.".to_owned(),
            hidden: true,
            generation,
        },
    );
    assert!(!s.error_logs.busy());
    assert!(!matches!(s.error_logs, ErrorLogsState::Loading));
    assert_eq!(s.error_logs.notice(), None);
    assert_eq!(s.error_logs, ErrorLogsState::Unavailable);
}

#[test]
fn busy_mutation_blocks_concurrent_load_and_ignores_in_flight_get() {
    let mut s = connected_owner();
    let generation = s.session_generation;
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation,
        },
    );

    // Start a toggle PUT.
    let _ = update(&mut s, Msg::SetErrorLogsEnabled(false));
    assert!(s.error_logs.busy());
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    // Navigating away and back to Settings > General while busy must not fire a GET.
    let _ = update(&mut s, Msg::SelectSection(Section::Home));
    let fx_return = update(&mut s, Msg::SelectSection(Section::System));
    assert!(
        !fx_return
            .iter()
            .any(|e| matches!(e, Effect::LoadErrorLogs { .. })),
        "must not start LoadErrorLogs while busy: {fx_return:?}"
    );
    assert!(s.error_logs.busy());
    assert!(matches!(s.error_logs, ErrorLogsState::Ready { action: crate::error_logs::ErrorLogsAction::Toggling { rollback_enabled: true }, .. }));
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    // Even if a prior GET finishes while busy, it must not clear busy or clobber optimistic state.
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation,
        },
    );
    assert!(!matches!(s.error_logs, ErrorLogsState::Loading));
    assert!(s.error_logs.busy());
    assert!(matches!(s.error_logs, ErrorLogsState::Ready { action: crate::error_logs::ErrorLogsAction::Toggling { rollback_enabled: true }, .. }));
    assert_eq!(s.error_logs.is_enabled(), Some(false));
}

#[test]
fn stale_generation_and_offline_error_log_responses_are_ignored() {
    let mut s = connected_owner();
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let old_gen = s.session_generation;

    // Advance to a new hub snapshot (new generation).
    let _ = update(
        &mut s,
        Msg::SnapshotLoaded(Box::new(snapshot_for("hub-b", owner_grants()))),
    );
    let current_gen = s.session_generation;
    assert_ne!(old_gen, current_gen);
    assert_eq!(s.error_logs, ErrorLogsState::Loading);
    assert!(matches!(s.error_logs, ErrorLogsState::Loading));

    // Late responses from the previous hub generation must not alter Hub B state.
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation: old_gen,
        },
    );
    assert_eq!(s.error_logs, ErrorLogsState::Loading);
    assert!(matches!(s.error_logs, ErrorLogsState::Loading));

    let _ = update(
        &mut s,
        Msg::ErrorLogsLoadFailed {
            message: "old hub unauthorized".to_owned(),
            hidden: true,
            generation: old_gen,
        },
    );
    assert_eq!(s.error_logs, ErrorLogsState::Loading);

    // Load Hub B's snapshot and start a toggle.
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation: current_gen,
        },
    );
    let _ = update(&mut s, Msg::SetErrorLogsEnabled(false));

    // Stale action responses from old_gen must not finish or overwrite the in-flight mutation.
    let _ = update(
        &mut s,
        Msg::ErrorLogsSettingSaved {
            enabled: true,
            generation: old_gen,
        },
    );
    let _ = update(&mut s, Msg::ErrorLogsCleared { generation: old_gen });
    let _ = update(
        &mut s,
        Msg::ErrorLogsToggleFailed {
            message: "stale failure".to_owned(),
            generation: old_gen,
        },
    );
    assert!(s.error_logs.busy());
    assert_eq!(s.error_logs.is_enabled(), Some(false));
    assert_eq!(s.error_logs.notice(), None);

    // Going offline causes late responses even from current_gen to be ignored.
    let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
    let _ = update(
        &mut s,
        Msg::ErrorLogsSettingSaved {
            enabled: true,
            generation: current_gen,
        },
    );
    assert!(s.error_logs.busy());
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    // Switching to demo preview ignores late responses as well.
    let _ = update(&mut s, Msg::ExploreDemo);
    let preview_gen = s.session_generation;
    let _ = update(
        &mut s,
        Msg::ErrorLogsLoaded {
            snapshot: Box::new(populated_logs(true)),
            generation: preview_gen,
        },
    );
    assert_eq!(s.error_logs, ErrorLogsState::Idle);
}
#[test]
fn clear_failure_cannot_undo_a_completed_toggle() {
    let mut s = connected_owner();
    let generation = s.session_generation;
    update(&mut s, Msg::ErrorLogsLoaded { snapshot: Box::new(populated_logs(true)), generation });
    update(&mut s, Msg::SetErrorLogsEnabled(false));
    update(&mut s, Msg::ErrorLogsCleared { generation });
    update(&mut s, Msg::ErrorLogsClearFailed { message: "Late failure".into(), generation });
    assert!(s.error_logs.busy());
    update(&mut s, Msg::ErrorLogsSettingSaved { enabled: false, generation });
    update(&mut s, Msg::ClearErrorLogs);
    update(&mut s, Msg::ErrorLogsSettingSaved { enabled: true, generation });
    assert!(s.error_logs.busy());
    update(&mut s, Msg::ErrorLogsClearFailed { message: "Couldn't clear.".into(), generation });
    assert_eq!(s.error_logs.is_enabled(), Some(false));
    assert!(s.error_logs.can_clear());
}
