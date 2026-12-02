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
use crate::state::{Effect, Section, State};

/// Named scene definition accepted by `rune::AppSpec::scenes`.
pub type SceneEntry = (&'static str, fn(&mut State));

/// Named headless scenes used by `--snap` and `totem-ui-snap`.
pub const SCENES: &[SceneEntry] = &[
    ("home-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::Home;
    }),
    ("home-light", |s| {
        s.color_scheme = ColorScheme::Light;
        s.section = Section::Home;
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
    }),
    ("system-dark", |s| {
        s.color_scheme = ColorScheme::Dark;
        s.section = Section::System;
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
}
