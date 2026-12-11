//! Unit tests for Settings > General > Local error logs:
//! owner visibility vs unauthorized hiding, empty vs populated state, toggling on/off,
//! copy export text, and clear action.

use std::collections::BTreeMap;

use rune::{Env, Runtime};
use serde_json::json;

use crate::error_logs::{ErrorLogEntry, ErrorLogsSnapshot, ErrorLogsStatus};
use crate::protocol::Grant;
use crate::state::{ConnectionStatus, Effect, Msg, Section, State, SystemTab, update};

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

fn connected_owner() -> State {
    let any = json!({ "kind": "any" });
    let mut s = State {
        connection: ConnectionStatus::Connected {
            bus_id: "home".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        },
        preview_mode: false,
        ..State::default()
    };
    s.grants = vec![
        grant("emit", "/**", any.clone(), "allow"),
        grant("request", "/**", any, "allow"),
    ];
    s
}

fn connected_family() -> State {
    let any = json!({ "kind": "any" });
    let mut s = connected_owner();
    s.grants.push(grant("approve", "/**", any, "deny"));
    s
}

fn empty_logs(enabled: bool) -> ErrorLogsSnapshot {
    ErrorLogsSnapshot {
        enabled,
        path: "/var/lib/totem/logs/errors.jsonl".to_owned(),
        bytes: 0,
        total_entries: 0,
        entries: Vec::new(),
        text: "Totem Local Error Log Export\nLocal log export (never sent automatically)\n\n(no error or warning entries recorded)\n"
            .to_owned(),
    }
}

fn populated_logs(enabled: bool) -> ErrorLogsSnapshot {
    let mut fields = BTreeMap::new();
    fields.insert("token".to_owned(), "[redacted]".to_owned());
    ErrorLogsSnapshot {
        enabled,
        path: "/var/lib/totem/logs/errors.jsonl".to_owned(),
        bytes: 1536,
        total_entries: 2,
        entries: vec![
            ErrorLogEntry {
                timestamp: "2026-12-11T10:00:00.000Z".to_owned(),
                level: "ERROR".to_owned(),
                target: "totem_daemon::hue".to_owned(),
                message: "hue bridge failed".to_owned(),
                fields,
            },
            ErrorLogEntry {
                timestamp: "2026-12-11T10:01:00.000Z".to_owned(),
                level: "WARN".to_owned(),
                target: "totem_daemon::zigbee".to_owned(),
                message: "retrying coordinator".to_owned(),
                fields: BTreeMap::new(),
            },
        ],
        text: "Totem Local Error Log Export\nLocal log export (never sent automatically)\n\n2026-12-11T10:00:00.000Z ERROR totem_daemon::hue: hue bridge failed token=[redacted]\n"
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
    let _ = update(&mut owner, Msg::SelectSection(Section::System));
    let fx = update(&mut owner, Msg::SelectSystemTab(SystemTab::General));
    assert!(
        fx.contains(&Effect::LoadErrorLogs),
        "owner opening Settings > General should load error logs: {fx:?}"
    );

    // If the hub replies unauthorized (401/403) or unavailable (501), hide the section cleanly.
    let _ = update(
        &mut owner,
        Msg::ErrorLogsLoadFailed {
            message: "Only the hub owner may read local error logs.".to_owned(),
            hidden: true,
        },
    );
    assert_eq!(owner.error_logs.status, ErrorLogsStatus::Unavailable);
    let rt = render_general(owner);
    assert!(
        rt.find("general-error-logs-section").is_none(),
        "section must be hidden when unauthorized"
    );

    // Non-owner (family) never triggers LoadErrorLogs and never sees the section.
    let mut family = connected_family();
    let _ = update(&mut family, Msg::SelectSection(Section::System));
    let family_fx = update(&mut family, Msg::SelectSystemTab(SystemTab::General));
    assert!(!family_fx.contains(&Effect::LoadErrorLogs));
    let rt_family = render_general(family);
    assert!(rt_family.find("general-error-logs-section").is_none());

    // Demo mode never triggers LoadErrorLogs and never sees the section.
    let mut demo = State::default();
    let _ = update(&mut demo, Msg::SelectSection(Section::System));
    let demo_fx = update(&mut demo, Msg::SelectSystemTab(SystemTab::General));
    assert!(!demo_fx.contains(&Effect::LoadErrorLogs));
    let rt_demo = render_general(demo);
    assert!(rt_demo.find("general-error-logs-section").is_none());
}

#[test]
fn empty_vs_populated_state_renders_expected_status_and_controls() {
    let mut s = connected_owner();
    s.section = Section::System;
    s.system_tab = SystemTab::General;

    // Empty state
    let _ = update(&mut s, Msg::ErrorLogsLoaded(Box::new(empty_logs(true))));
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
    let _ = update(&mut s, Msg::ErrorLogsLoaded(Box::new(populated_logs(true))));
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
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let _ = update(&mut s, Msg::ErrorLogsLoaded(Box::new(populated_logs(true))));

    // Turn off
    let fx_off = update(&mut s, Msg::SetErrorLogsEnabled(false));
    assert_eq!(fx_off, vec![Effect::SetErrorLogsEnabled(false)]);
    assert!(s.error_logs.busy);
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    // Confirm saved
    let _ = update(&mut s, Msg::ErrorLogsSettingSaved { enabled: false });
    assert!(!s.error_logs.busy);
    assert_eq!(s.error_logs.is_enabled(), Some(false));

    // Turn back on, then simulate failure -> reverts cleanly to false
    let fx_on = update(&mut s, Msg::SetErrorLogsEnabled(true));
    assert_eq!(fx_on, vec![Effect::SetErrorLogsEnabled(true)]);
    assert_eq!(s.error_logs.is_enabled(), Some(true));

    let _ = update(
        &mut s,
        Msg::ErrorLogsActionFailed("Could not update local error log setting.".to_owned()),
    );
    assert!(!s.error_logs.busy);
    assert_eq!(s.error_logs.is_enabled(), Some(false));
    assert_eq!(
        s.error_logs.notice.as_deref(),
        Some("Could not update local error log setting.")
    );
}

#[test]
fn copy_export_text_and_clear_action_update_state_cleanly() {
    let mut s = connected_owner();
    s.section = Section::System;
    s.system_tab = SystemTab::General;
    let snap = populated_logs(true);
    let expected_export = snap.text.clone();
    let _ = update(&mut s, Msg::ErrorLogsLoaded(Box::new(snap)));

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
            .notice
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains("copied")),
        "expected copied notice, got {:?}",
        rt.state.error_logs.notice
    );
    assert!(rt.find("error-logs-notice").is_some());

    // Clear action emits Effect::ClearErrorLogs and resets snapshot once confirmed.
    let mut s2 = rt.state;
    let fx_clear = update(&mut s2, Msg::ClearErrorLogs);
    assert_eq!(fx_clear, vec![Effect::ClearErrorLogs]);
    assert!(s2.error_logs.busy);

    let _ = update(&mut s2, Msg::ErrorLogsCleared);
    assert!(!s2.error_logs.busy);
    assert_eq!(
        s2.error_logs.status_summary(),
        Some("No errors recorded yet".to_owned())
    );
    assert!(!s2.error_logs.can_clear());
    assert_eq!(s2.error_logs.is_enabled(), Some(true));

    // Sign out clears hub-derived error log state.
    let _ = update(&mut s2, Msg::SignOut);
    assert_eq!(s2.error_logs.status, ErrorLogsStatus::Idle);
}