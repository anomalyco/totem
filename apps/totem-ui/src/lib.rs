//! Native, web (`wasm32`), and headless Rust UI client for Totem built on Rune.
//!
//! Talks strictly over Totem's public `/v1/*` HTTP + SSE API with zero `totem-core` dependency.

#![forbid(unsafe_code)]

pub mod client;
pub mod fixtures;
pub mod protocol;
pub mod sse;
pub mod state;
pub mod view;

use rune::{App, AppSpec, ColorScheme};

use crate::client::{ConnectionConfig, run_effects};
use crate::state::{Effect, HomeLayout, Msg, Section, State, update};

/// Named scene definition accepted by `rune::AppSpec::scenes`.
pub type SceneEntry = (&'static str, fn(&mut State));

/// Named headless scenes used by `--snap` and `totem-ui-snap`.
pub const SCENES: &[SceneEntry] = &[
    ("home-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::Home;
        s.home_layout = HomeLayout::Grid;
    }),
    ("home-light", |s| {
        s.color_scheme = ColorScheme::Light;
        s.section = Section::Home;
        s.home_layout = HomeLayout::Grid;
    }),
    ("timeline-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::Timeline;
        s.selected_event_id = Some("0196a1c2-0003-7000-8000-00000000b012".to_owned());
        s.inspector_raw_json_open = true;
    }),
    ("requests-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::Requests;
    }),
    ("routines-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::Routines;
        let _ = update(s, Msg::EditRoutine("flow-garage-vacant-5m".to_owned()));
    }),
    ("system-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::System;
    }),
    ("system-setup-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::System;
        let _ = update(s, Msg::OpenDeviceSetup("disc-ha".to_owned()));
    }),
];

/// Builds the configured Rune `App<State>` shared across native, web, and headless runners.
pub fn build_app() -> App<State> {
    let mut spec = AppSpec::new("Totem", (1280.0, 800.0), State::default, view::view);
    spec.min_size = Some((1080.0, 640.0));
    spec.scenes = SCENES;
    spec.fonts = rune_theme_opencode::FONTS;
    spec.families = rune_theme_opencode::FAMILIES;

    let config = ConnectionConfig::from_env();
    let app = App::new(spec).color_scheme(ColorScheme::Dark);
    let handle = app.handle();
    let init_handle = handle.clone();
    let init_config = config.clone();
    let ready_handle = handle.clone();

    app.init(move || State::new(init_config.clone(), Some(init_handle.clone())))
        .on_ready(move |_| {
            run_effects(Some(&ready_handle), &config, vec![Effect::Bootstrap]);
        })
}

/// Unified entry point for native desktop binaries and `wasm32` browsers.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen(start))]
pub fn start() {
    #[cfg(not(target_arch = "wasm32"))]
    rune::set_app_id("dev.totem.ui");
    build_app().run();
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    fn make_runtime(dark: bool) -> Runtime<State> {
        let s = State {
            color_scheme: if dark {
                ColorScheme::Dark
            } else {
                ColorScheme::Light
            },
            ..State::default()
        };
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(dark, 2.0));
        rt.frame(0.0);
        rt
    }

    #[test]
    fn renders_all_sections_in_dark_and_light_with_nonzero_bounds() {
        for dark in [true, false] {
            let mut rt = make_runtime(dark);
            for (nav_key, pane_key) in [
                ("nav-home", "home-pane"),
                ("nav-timeline", "timeline-split"),
                ("nav-routines", "routines-pane"),
                ("nav-system", "system-pane"),
            ] {
                let (x, y) = rt.find(nav_key).expect("nav row exists");
                rt.pointer_down(x, y);
                rt.pointer_up(x, y);
                rt.frame(1.0 / 60.0);
                let rect = rt
                    .presented(pane_key)
                    .unwrap_or_else(|| panic!("pane {pane_key} should render for dark={dark}"))
                    .0;
                assert!(
                    rect[2] > 600.0 && rect[3] > 600.0,
                    "pane {pane_key} collapsed: {rect:?}"
                );
            }
        }
    }

    #[test]
    fn clicking_non_dimmable_switch_toggles_state() {
        let mut rt = make_runtime(true);
        assert_eq!(
            rt.state.latest_value("/home/kitchen/counter", "switch@1"),
            Some(&serde_json::json!({ "on": false }))
        );
        let (x, y) = rt
            .find("switch-/home/kitchen/counter")
            .expect("counter switch control");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(
            rt.state.latest_value("/home/kitchen/counter", "switch@1"),
            Some(&serde_json::json!({ "on": true }))
        );
    }

    #[test]
    fn clicking_timeline_node_opens_why_inspector() {
        let mut rt = make_runtime(true);
        let (nx, ny) = rt.find("nav-timeline").expect("timeline nav");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(1.0 / 60.0);
        assert!(rt.find("trace-inspector").is_none());

        let (ex, ey) = rt
            .find("tl-row-0196a1c2-0003-7000-8000-00000000b012")
            .expect("timeline row");
        rt.pointer_down(ex, ey);
        rt.pointer_up(ex, ey);
        rt.frame(1.0 / 60.0);
        assert!(rt.find("trace-inspector").is_some());
    }

    #[test]
    fn reviewing_and_dismissing_request_removes_pending_item() {
        let mut rt = make_runtime(true);
        let (rx, ry) = rt.find("home-req-review-all").expect("review all button");
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(1.0 / 60.0);
        assert!(rt.find("requests-pane").is_some());

        let before = rt.state.approvals.len();
        let id = rt.state.approvals[0].ask.approval_id.clone();
        let (dx, dy) = rt
            .find(&format!("approval-deny-{id}"))
            .expect("dismiss button");
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.approvals.len(), before - 1);
        assert_eq!(rt.state.resolved_approvals.len(), 1);
    }

    #[test]
    fn home_defaults_to_grid_and_toggles_cleanly_between_grid_and_list() {
        let mut rt = make_runtime(true);
        assert_eq!(rt.state.home_layout, HomeLayout::Grid);
        assert!(rt.find("home-layout-Grid").is_some());
        assert!(rt.find("home-layout-List").is_some());
        assert!(rt.find("home-layout-Floorplan").is_none());
        assert!(rt.find("home-room-grid").is_some());

        let (lx, ly) = rt.find("home-layout-List").expect("List layout toggle");
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.home_layout, HomeLayout::List);
        assert!(rt.find("home-room-grid").is_none());

        let (gx, gy) = rt.find("home-layout-Grid").expect("Grid layout toggle");
        rt.pointer_down(gx, gy);
        rt.pointer_up(gx, gy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.home_layout, HomeLayout::Grid);
        assert!(rt.find("home-room-grid").is_some());
    }

    #[test]
    fn routine_builder_creates_and_toggles_routine() {
        let mut rt = make_runtime(true);
        let (nx, ny) = rt.find("nav-routines").expect("routines nav");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(1.0 / 60.0);

        let before = rt.state.flows.len();
        let (bx, by) = rt.find("routine-new-btn").expect("new routine button");
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.routine_builder.open);
        assert!(rt.find("routine-preview-sentence").is_some());

        let (sx, sy) = rt.find("routine-save-btn").expect("save routine button");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.flows.len(), before + 1);
        assert!(!rt.state.routine_builder.open);
    }

    #[test]
    fn system_discovered_home_assistant_setup_defaults_to_read_only_mirror() {
        let mut rt = make_runtime(true);
        let (nx, ny) = rt.find("nav-system").expect("system nav");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(1.0 / 60.0);

        let (sx, sy) = rt.find("setup-btn-disc-ha").expect("HA setup button");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.setup_modal.bridge_id.as_deref(), Some("disc-ha"));
        assert!(rt.state.setup_modal.read_only_mirror);
        assert!(rt.find("setup-ha-readonly-switch").is_some());

        // Empty token keeps confirm disabled so unvalidated setups cannot fake success.
        let (cx, cy) = rt.find("setup-confirm").expect("confirm setup button");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.setup_modal.bridge_id.as_deref(), Some("disc-ha"));

        // Supplying a local token enables completion and clears token hygiene on submit.
        rt.state.setup_modal.token_input = rune::TextEdit::new("test-local-token");
        let _ = update(&mut rt.state, Msg::CompleteDeviceSetup);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.setup_modal.bridge_id.is_none());
        assert!(rt.state.setup_modal.token_input.text.is_empty());
        let ha = rt
            .state
            .discovered
            .iter()
            .find(|d| d.id == "disc-ha")
            .expect("disc-ha");
        assert!(ha.configured);
        assert!(ha.read_only_mirror);
    }

    #[test]
    fn timeline_never_prints_raw_json_and_filters_clock_ticks() {
        let mut s = State::default();
        let mut ev = s.events.back().expect("event").clone();
        ev.id = "0196a1ff-0001-7000-8000-00000000aaaa".to_owned();
        ev.schema = "brightness@1".to_owned();
        ev.payload = serde_json::json!({ "confirmed": true, "ha_result": { "ok": true } });
        assert_eq!(crate::state::human_event_headline(&ev), "Confirmed");

        ev.schema = "state@1".to_owned();
        ev.payload = serde_json::json!({
            "state": "on",
            "attributes": { "brightness": 255 }
        });
        assert_eq!(crate::state::human_event_headline(&ev), "Dimmed to 100%");

        let mut tick = ev.clone();
        tick.id = "0196a1ff-0002-7000-8000-00000000bbbb".to_owned();
        tick.path = "/adapters/clock/every-minute".to_owned();
        tick.schema = "clock.tick@1".to_owned();
        s.events.push_back(tick);
        assert!(!s.filtered_events().iter().any(|e| e.schema == "clock.tick@1"));
    }

    #[test]
    fn dimmer_commit_sends_only_brightness_without_parallel_switch_on() {
        let mut s = State {
            connection: crate::state::ConnectionStatus::Connected {
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            preview_mode: false,
            ..State::default()
        };
        let effects = update(
            &mut s,
            Msg::SetDimmer {
                path: "/home/living/ceiling".to_owned(),
                level: 1.0,
                commit: true,
            },
        );
        assert_eq!(effects.len(), 1);
        match &effects[0] {
            Effect::SendRequest { body, .. } => {
                assert_eq!(body.schema, "brightness@1");
                assert_eq!(body.payload, serde_json::json!({ "level": 1.0 }));
            }
            other => panic!("expected brightness@1 SendRequest, got {other:?}"),
        }

        let off_effects = update(
            &mut s,
            Msg::SetDimmer {
                path: "/home/living/ceiling".to_owned(),
                level: 0.0,
                commit: true,
            },
        );
        assert_eq!(off_effects.len(), 1);
        match &off_effects[0] {
            Effect::SendRequest { body, .. } => {
                assert_eq!(body.schema, "switch@1");
                assert_eq!(body.payload, serde_json::json!({ "on": false }));
            }
            other => panic!("expected switch@1 off SendRequest, got {other:?}"),
        }
    }

    #[test]
    fn home_filters_system_and_ha_utility_clutter_and_formats_names_cleanly() {
        let mk = |path: &str| crate::protocol::ThingRecord {
            thing_id: crate::protocol::ThingId {
                id: "0196a100-0000-7000-8000-000000009999".to_owned(),
                generation: 1,
            },
            primary_path: path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["state@1".to_owned()],
            schemas_accepted: Vec::new(),
            owner: None,
            created_at: String::new(),
            mount_timestamps: std::collections::BTreeMap::new(),
        };
        assert!(!crate::state::is_home_thing(&mk("/adapters/clock/every-minute")));
        assert!(!crate::state::is_home_thing(&mk("/system/bus")));
        assert!(!crate::state::is_home_thing(&mk("/home/ha/automation.morning")));
        assert!(!crate::state::is_home_thing(&mk("/home/ha/update.core")));
        assert!(!crate::state::is_home_thing(&mk("/home/ha/tts.cloud")));
        assert!(!crate::state::is_home_thing(&mk("/home/ha/backup.nightly")));
        assert!(!crate::state::is_home_thing(&mk("/home/ha/hassio.host")));
        assert!(crate::state::is_home_thing(&mk("/home/kitchen/light.pendants")));

        assert_eq!(
            crate::state::human_thing_name("/home/kitchen/light.kitchen_pendants"),
            "Kitchen Pendants"
        );
        assert_eq!(
            crate::state::human_thing_name("/home/garage/cover.main_door"),
            "Main Door"
        );
        assert_eq!(
            crate::protocol::human_fallback_value(&serde_json::json!({
                "state": "closed",
                "attributes": { "device_class": "garage" }
            })),
            "Closed"
        );
        assert_eq!(
            crate::protocol::human_fallback_value(&serde_json::json!({
                "emitted_at": "2026-12-01T00:00:00Z"
            })),
            "—"
        );
    }

    #[test]
    fn unassigned_diagnostic_noise_is_hidden_from_home_and_rooms_sidebar() {
        let mk = |id: &str, path: &str, accepted: &[&str]| crate::protocol::ThingRecord {
            thing_id: crate::protocol::ThingId {
                id: id.to_owned(),
                generation: 1,
            },
            primary_path: path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["state@1".to_owned()],
            schemas_accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
            owner: Some("/adapters/ha-bridge".to_owned()),
            created_at: String::new(),
            mount_timestamps: std::collections::BTreeMap::new(),
        };

        let mut s = State::default();
        let initial_things = s.things.len();
        s.things.extend([
            mk("u1", "/home/unassigned/phone_battery_level", &[]),
            mk("u2", "/home/unassigned/kiosk_screen_brightness", &[]),
            mk("u3", "/home/unassigned/sim_1_carrier", &[]),
            mk("u4", "/home/unassigned/geocoded_location", &[]),
            mk("u5", "/home/unassigned/sun_next_dawn", &[]),
            mk("u6", "/home/unassigned/update.core", &[]),
            mk("u7", "/home/unassigned/backup.automatic", &[]),
            mk("u8", "/home/unassigned/tts.cloud", &[]),
            mk("u9", "/home/unassigned/weather.forecast_home", &[]),
        ]);

        // System -> Paths still sees every Thing (all paths preserved).
        assert_eq!(s.things.len(), initial_things + 9);

        // Home rooms & ROOMS sidebar hide Unassigned completely when 0 controllable devices remain.
        assert!(
            !s.rooms().iter().any(|r| r.label == "Unassigned"),
            "Unassigned must be hidden from ROOMS sidebar when it has 0 controllable devices"
        );
        assert!(
            !s.grouped_things()
                .iter()
                .any(|(prefix, _)| prefix.ends_with("/unassigned")),
            "Unassigned diagnostic sensors must not appear in Home"
        );

        // Adding a real controllable device in Unassigned surfaces Unassigned with count 1.
        s.things
            .push(mk("u10", "/home/unassigned/porch_plug", &["switch@1"]));
        let unassigned = s
            .rooms()
            .into_iter()
            .find(|r| r.label == "Unassigned")
            .expect("Unassigned appears when it has a controllable device");
        assert_eq!(unassigned.count, 1);
    }

    #[test]
    fn sse_lag_sets_quiet_timeline_note_instead_of_error_banner() {
        let mut s = State::default();
        let _ = update(
            &mut s,
            Msg::SseControl(crate::protocol::StreamControl::Lagged { dropped: 77 }),
        );
        assert!(s.last_error.is_none());
        assert_eq!(
            s.timeline_lag_note.as_deref(),
            Some("77 earlier events omitted")
        );
    }

    #[test]
    fn home_switcher_opens_and_adds_new_home_profile() {
        let mut rt = make_runtime(true);
        let (x, y) = rt.find("home-switcher-btn").expect("home switcher button");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.home_switcher_open);

        let (ax, ay) = rt.find("home-switcher-add-btn").expect("add home button");
        rt.pointer_down(ax, ay);
        rt.pointer_up(ax, ay);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.add_home_open);

        rt.state.add_home_name = rune::TextEdit::new("Lake House");
        rt.state.add_home_url = rune::TextEdit::new("http://lake-totem.local:7777");
        rt.frame(1.0 / 60.0);

        let effects = update(&mut rt.state, Msg::SubmitAddHome);
        assert_eq!(effects, vec![Effect::Bootstrap]);
        assert_eq!(rt.state.active_home_name(), "Lake House");
        assert_eq!(rt.state.homes.len(), 2);
        assert!(!rt.state.home_switcher_open);
    }

    #[test]
    fn incoming_request_events_never_flip_lock_state_until_fact_arrives() {
        let mut s = State::default();
        assert_eq!(
            s.latest_value("/home/entry/front-lock", "lock@1")
                .and_then(|v| v.get("locked"))
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        let mut req_ev = s.events.back().expect("event").clone();
        req_ev.id = "0196a1ff-0009-7000-8000-00000000cccc".to_owned();
        req_ev.path = "/home/entry/front-lock".to_owned();
        req_ev.schema = "lock@1".to_owned();
        req_ev.payload = serde_json::json!({ "locked": false });
        req_ev.kind = crate::protocol::EventKind::Request {
            correlation_id: "0196a1ee-0009-7000-8000-00000000cccc".to_owned(),
            deadline_ms: 5000,
        };
        let _ = update(&mut s, Msg::EventReceived(Box::new(req_ev.clone())));
        assert_eq!(
            s.latest_value("/home/entry/front-lock", "lock@1")
                .and_then(|v| v.get("locked"))
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );

        let mut fact_ev = req_ev;
        fact_ev.id = "0196a1ff-0010-7000-8000-00000000dddd".to_owned();
        fact_ev.kind = crate::protocol::EventKind::Fact;
        let _ = update(&mut s, Msg::EventReceived(Box::new(fact_ev)));
        assert_eq!(
            s.latest_value("/home/entry/front-lock", "lock@1")
                .and_then(|v| v.get("locked"))
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
    }
}
