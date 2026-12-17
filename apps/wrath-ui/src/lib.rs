//! Native, web (`wasm32`), and headless Rust UI client for Wrath built on Rune.
//!
//! Talks strictly over Wrath's public `/v1/*` HTTP + SSE API with zero `wrath-core` dependency.

#![forbid(unsafe_code)]

pub mod activity;
pub mod approval_words;
pub mod client;
pub mod connection;
pub mod devices;
pub mod error_logs;
#[cfg(not(target_arch = "wasm32"))]
pub mod first_frame;
pub mod fixtures;
pub mod hub_error;
pub mod hub_snaps;
pub mod integrations;
#[cfg(not(target_arch = "wasm32"))]
pub mod local_hub;
pub mod manage;
pub use wrath_routines::reader as nl_parser;
pub mod protocol;
pub mod rooms;
pub mod send_order;
pub mod routine_choices;
pub mod routine_edit;
#[cfg(test)]
mod approval_flow_tests;
#[cfg(test)]
mod error_logs_tests;
#[cfg(test)]
mod hub_catchup_tests;
#[cfg(test)]
mod hub_needs_tests;
#[cfg(test)]
mod role_tests;
#[cfg(test)]
mod routine_flow_tests;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod sequence_tests;
pub use wrath_routines::model as routine_model;
pub mod routine_snaps;
pub use wrath_routines::wire as routine_wire;
pub mod sse;
pub mod state;
pub mod store;
pub mod view;

use rune::{App, AppSpec, ColorScheme};

use crate::client::{ConnectionConfig, ServerSnapshot, run_effects};
use crate::state::{HomeLayout, Msg, Section, State, SystemTab, update};

/// Named scene definition accepted by `rune::AppSpec::scenes`.
pub type SceneEntry = (&'static str, fn(&mut State));

/// Replaces the launch state with the demo home, detached from any hub.
///
/// Every scene starts from a fixed state rather than whatever the machine running the snap
/// has saved, and with no app handle, so no scene ever reaches the network.
fn demo_scene(s: &mut State, scheme: ColorScheme) {
    *s = State::default();
    s.color_scheme = scheme;
}

/// A first launch with nothing saved: the Connect screen.
fn connect_scene(s: &mut State, scheme: ColorScheme) {
    *s = State::new(None, None);
    s.color_scheme = scheme;
}

/// A hub that answered with an empty snapshot: connected, no devices yet.
fn live_scene(s: &mut State, scheme: ColorScheme) {
    *s = State::new(
        Some(ConnectionConfig {
            base_url: crate::connection::DEFAULT_HUB_URL.to_owned(),
            token: Some("scene-token".to_owned()),
        }),
        None,
    );
    s.color_scheme = scheme;
    s.persist_connection = false;
    let _ = update(s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
    let _ = update(
        s,
        Msg::HubInfoLoaded(crate::integrations::HubInfo {
            name: Some("Wrath".to_owned()),
            version: Some("0.1.0".to_owned()),
            hub_id: Some("home".to_owned()),
        }),
    );
}

/// An answer from a hub with no devices, rooms, routines or permissions configured.
pub fn empty_snapshot() -> ServerSnapshot {
    ServerSnapshot {
        health: crate::protocol::HealthResponse {
            status: "ok".to_owned(),
            bus_id: String::new(),
            adapters_running: 0,
        },
        paths: crate::protocol::PathsResponse { paths: Vec::new() },
        schemas: crate::protocol::SchemasResponse {
            schemas: Vec::new(),
        },
        grants: crate::protocol::GrantsResponse {
            principal: String::new(),
            grant_epoch: 0,
            grants: Vec::new(),
        },
    }
}

/// Four integrations as a hub reports them, one of them failing and retrying.
fn sample_integrations(now_ms: u64) -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({
            "id": "hue", "name": "Philips Hue", "state": "retrying",
            "message": "Could not reach the bridge at 192.0.2.10",
            "since_ms": now_ms.saturating_sub(120_000), "retry_at_ms": now_ms + 30_000
        }),
        serde_json::json!({ "id": "lutron", "name": "Lutron Caseta", "state": "running" }),
        serde_json::json!({ "id": "homekit", "name": "Apple Home", "state": "running" }),
        serde_json::json!({ "id": "weather", "name": "Weather", "state": "stopped" }),
    ]
}

/// Named headless scenes used by `--snap` and `wrath-ui-snap`.
pub const SCENES: &[SceneEntry] = &[
    ("home-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Home;
        s.home_layout = HomeLayout::Grid;
    }),
    ("home-light", |s| {
        demo_scene(s, ColorScheme::Light);
        s.section = Section::Home;
        s.home_layout = HomeLayout::Grid;
    }),
    ("activity-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Timeline;
        s.selected_event_id = Some("0196a1c2-0003-7000-8000-00000000b012".to_owned());
        s.inspector_raw_json_open = true;
    }),
    ("requests-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Requests;
    }),
    ("routines-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Routines;
        let _ = update(s, Msg::EditRoutine("flow-front-door-night".to_owned()));
    }),
    ("routines-prompt-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Routines;
        let _ = update(s, Msg::OpenNewRoutine);
        s.routine_builder.prompt = rune::TextEdit::new(
            "When motion is detected in Studio, turn on Studio Desk Lamp to 80%",
        );
        let _ = update(s, Msg::SubmitRoutinePrompt);
    }),
    ("routines-cascade-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Routines;
        let _ = update(s, Msg::OpenNewRoutine);
        let _ = update(
            s,
            Msg::AddRoutineAction(crate::state::RoutineAction::new(
                crate::state::ActionKind::Lock,
                "Entry Front Lock",
            )),
        );
        let _ = update(
            s,
            Msg::AddRoutineCondition(crate::state::RoutineCondition::TimeWindow {
                from_hour: 22,
                from_minute: 0,
                to_hour: 6,
                to_minute: 0,
            }),
        );
    }),
    ("scenes-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Routines;
        s.routines_tab = crate::state::RoutinesTab::Scenes;
        s.scenes = vec![crate::state::SceneSummary {
            id: "scene-movie-night".to_owned(),
            name: "Movie Night".to_owned(),
            entries: 2,
            captured_at: Some("2026-12-01T19:00:00Z".to_owned()),
            raw: serde_json::json!({
                "id": "scene-movie-night",
                "name": "Movie Night",
                "entries": [
                    {
                        "target_path": "/home/living/ceiling",
                        "schema": "brightness@1",
                        "payload": { "level": 0.2 }
                    },
                    {
                        "target_path": "/home/kitchen/pendants",
                        "schema": "switch@1",
                        "payload": { "on": false }
                    }
                ],
                "captured_at": "2026-12-01T19:00:00Z"
            }),
        }];
        let _ = update(s, Msg::InspectScene("scene-movie-night".to_owned()));
    }),
    ("scenes-empty-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Routines;
        s.routines_tab = crate::state::RoutinesTab::Scenes;
        s.scenes.clear();
    }),
    ("home-lock-confirm-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Home;
        // The lock's room, so the confirm is on screen rather than below the fold.
        s.selected_room = s.room_key_for("Entry");
        let _ = update(
            s,
            Msg::ArmLockConfirm {
                path: "/home/entry/front-lock".to_owned(),
                locked: false,
            },
        );
    }),
    ("connect-dark", |s| connect_scene(s, ColorScheme::Dark)),
    ("connect-light", |s| connect_scene(s, ColorScheme::Light)),
    ("connect-unauthorized-dark", |s| {
        connect_scene(s, ColorScheme::Dark);
        s.connect.token = rune::TextEdit::new("expired-token");
        let _ = update(s, Msg::SubmitConnect);
        let _ = update(
            s,
            Msg::TransportOffline(crate::hub_error::HubError::Unauthorized),
        );
    }),
    ("offline-dark", |s| {
        // A hub that was connected and then dropped: the last-known devices stay visible
        // under a banner, and nothing is sample data.
        demo_scene(s, ColorScheme::Dark);
        s.approvals.clear();
        s.connection = crate::state::SessionState::connecting();
        let _ = update(
            s,
            Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
        );
    }),
    ("empty-home-dark", |s| {
        live_scene(s, ColorScheme::Dark);
        s.section = Section::Home;
    }),
    ("settings-integrations-dark", |s| {
        live_scene(s, ColorScheme::Dark);
        s.section = Section::System;
        s.system_tab = SystemTab::Integrations;
        let list = sample_integrations(s.clock_ms);
        let _ = update(s, Msg::IntegrationsLoaded(list));
    }),
    ("settings-integrations-empty-dark", |s| {
        live_scene(s, ColorScheme::Dark);
        s.section = Section::System;
        s.system_tab = SystemTab::Integrations;
    }),
    ("settings-about-dark", |s| {
        live_scene(s, ColorScheme::Dark);
        s.section = Section::System;
        s.system_tab = SystemTab::About;
    }),
    ("settings-developer-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::System;
        s.system_tab = SystemTab::Developer;
        let _ = update(s, Msg::ToggleDevPanel(crate::state::DevPanel::Parts));
    }),
    ("settings-general-dark", |s| {
        live_scene(s, ColorScheme::Dark);
        s.section = Section::System;
        s.system_tab = SystemTab::General;
    }),
    ("settings-general-light", |s| {
        live_scene(s, ColorScheme::Light);
        s.section = Section::System;
        s.system_tab = SystemTab::General;
        let _ = update(
            s,
            Msg::SetTempUnit(crate::devices::format::TempUnit::Fahrenheit),
        );
    }),
    ("approvals-from-hub-dark", |s| {
        // Approvals the hub kept while the app was away: listed again on connect.
        live_scene(s, ColorScheme::Dark);
        s.section = Section::Requests;
        let _ = update(s, Msg::ApprovalsLoaded(sample_hub_approvals()));
    }),
    ("home-integration-notice-dark", |s| {
        // Zigbee lost its coordinator: Home says so once, above the devices it brings in. The
        // demo's cameras answer here, so Zigbee is the only one.
        connected_demo_scene(s, ColorScheme::Dark);
        s.values.retain(|(path, _), _| !path.ends_with("/camera"));
        let _ = update(
            s,
            Msg::IntegrationsLoaded(vec![serde_json::json!({
                "id": "zigbee", "name": "Zigbee", "state": "retrying",
                "message": "Could not reach the coordinator.", "retry_at_ms": s.clock_ms + 30_000
            })]),
        );
    }),
    ("home-two-cameras-dark", two_cameras_scene),
    ("narrow-home-two-cameras-dark", two_cameras_scene),
    ("home-lock-pending-dark", |s| {
        // A connected hub: the lock is being unlocked, and the garage door refused to move.
        connected_demo_scene(s, ColorScheme::Dark);
        s.selected_room = s.room_key_for("Entry");
        let lock = "/home/entry/front-lock".to_owned();
        let _ = update(s, Msg::ArmLockConfirm { path: lock.clone(), locked: false });
        let _ = update(s, Msg::ConfirmLock { path: lock, locked: false });
    }),
    ("home-door-failed-dark", |s| {
        connected_demo_scene(s, ColorScheme::Dark);
        s.selected_room = s.room_key_for("Garage");
        let door = "/home/garage/main-door".to_owned();
        let _ = update(s, Msg::ArmCoverConfirm { path: door.clone(), position: 1.0 });
        let effects = update(s, Msg::ConfirmCover { path: door, position: 1.0 });
        if let Some(crate::state::Effect::SendRequest { rollback, .. }) = effects.into_iter().next() {
            let _ = update(
                s,
                Msg::RequestFailed {
                    message: String::new(),
                    rollback,
                    approval_id: None,
                },
            );
        }
    }),
    ("offline-light", |s| {
        demo_scene(s, ColorScheme::Light);
        s.connection = crate::state::SessionState::connecting();
        s.approvals.clear();
        s.selected_room = s.room_key_for("Kitchen");
        let _ = update(
            s,
            Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
        );
    }),
    ("narrow-connect-light", |s| connect_scene(s, ColorScheme::Light)),
    ("narrow-home-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Home;
        s.selected_room = s.room_key_for("Entry");
    }),
    ("narrow-room-sheet-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Home;
        let _ = update(s, Msg::ToggleRoomPicker);
    }),
    ("narrow-activity-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.section = Section::Timeline;
    }),
    ("narrow-routines-light", |s| {
        demo_scene(s, ColorScheme::Light);
        s.section = Section::Routines;
    }),
    ("narrow-settings-dark", |s| {
        live_scene(s, ColorScheme::Dark);
        s.section = Section::System;
        s.system_tab = SystemTab::General;
    }),
    ("narrow-approvals-light", |s| {
        demo_scene(s, ColorScheme::Light);
        s.section = Section::Requests;
    }),
    ("narrow-offline-dark", |s| {
        demo_scene(s, ColorScheme::Dark);
        s.connection = crate::state::SessionState::connecting();
        s.approvals.clear();
        s.selected_room = s.room_key_for("Kitchen");
        let _ = update(
            s,
            Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
        );
    }),
];

/// The demo home's devices as if a hub had sent them: connected, nothing is sample data.
fn connected_demo_scene(s: &mut State, scheme: ColorScheme) {
    demo_scene(s, scheme);
    s.approvals.clear();
    s.connection = crate::state::SessionState::Connected {
        hub_info: None,
        bus_id: "home".to_owned(),
        principal: "/principals/root".to_owned(),
        grant_epoch: 1,
    };
}

/// Two cameras from the camera integration, in no room yet: the porch one answers, the garden
/// one has stopped, and Home says so once.
fn two_cameras_scene(s: &mut State) {
    connected_demo_scene(s, ColorScheme::Dark);
    let _ = update(
        s,
        Msg::IntegrationsLoaded(vec![serde_json::json!({
            "id": "camera", "name": "Cameras", "state": "running",
            "message": "1 of 2 devices is not answering: the device could not be reached"
        })]),
    );
    s.selected_room = Some(crate::rooms::NO_ROOM_KEY.to_owned());
}

/// Two approvals as `GET /v1/approvals` lists them.
fn sample_hub_approvals() -> Vec<crate::integrations::HubApproval> {
    let body = serde_json::json!({ "approvals": [
        {
            "id": "0196a1c2-0000-7000-8000-0000000000a1",
            "device_path": "/home/entry/front-lock",
            "device_name": "Front Lock",
            "action": "Change lock",
            "requested_by": "Assistant",
            "reason": "Your access rules ask for approval before this change.",
            "created_ms": 1_796_300_000_000_i64,
            "expires_ms": 1_796_300_300_000_i64,
            "schema": "lock@1",
            "principal": "/principals/home-agent",
            "correlation_id": "0196a1c2-0000-7000-8000-0000000000c1",
            "payload_hash": "5f0c1d2e",
            "expires_at": "2026-12-03T18:05:00Z",
            "change": "Unlock",
            "payload": { "locked": false }
        },
        {
            "id": "0196a1c2-0000-7000-8000-0000000000a2",
            "device_path": "/home/garage/main-door",
            "device_name": "Main Door",
            "action": "Change cover",
            "requested_by": "Front Gate",
            "reason": "This device was added recently, so changes to it need your approval first.",
            "created_ms": 1_796_300_060_000_i64,
            "expires_ms": 1_796_300_360_000_i64,
            "schema": "cover@1",
            "principal": "/principals/front-gate",
            "correlation_id": "0196a1c2-0000-7000-8000-0000000000c2",
            "payload_hash": "9a7b3c4d",
            "expires_at": "2026-12-03T18:06:00Z"
        }
    ]});
    crate::integrations::approvals_from(&body)
}

/// One snapshot to render: scene name, dark or light, window size in points.
pub type Snapshot = (&'static str, bool, (u32, u32));

const SCENE_GROUPS: &[&[devices::scenes::DeviceScene]] = &[
    devices::scenes::SCENES,
    manage::scenes::SCENES,
    routine_snaps::SCENES,
    rooms::scenes::SCENES,
    hub_snaps::SCENES,
];

/// Every scene with the theme and window size it is rendered at by `wrath-ui-snap`.
///
/// Scenes named `narrow-*` render at phone width; device scenes carry their own size.
pub fn snapshot_plan() -> Vec<Snapshot> {
    SCENES
        .iter()
        .map(|(name, _)| {
            let dark = !name.ends_with("-light");
            let size = if name.starts_with("narrow-") {
                (390, 844)
            } else {
                (1280, 800)
            };
            (*name, dark, size)
        })
        .chain(SCENE_GROUPS.iter().flat_map(|group| {
            group.iter().map(|&(name, dark, size, _)| (name, dark, size))
        }))
        .collect()
}

/// Rune needs a single static slice. Flatten the groups at compile time in snapshot order.
pub fn all_scenes() -> &'static [SceneEntry] {
    const COUNT: usize = {
        let mut count = SCENES.len();
        let mut groups = SCENE_GROUPS;
        while let [group, rest @ ..] = groups {
            count += group.len();
            groups = rest;
        }
        count
    };
    static ALL: [SceneEntry; COUNT] = {
        let mut all = [SCENES[0]; COUNT];
        let mut i = SCENES.len();
        all.split_at_mut(i).0.copy_from_slice(SCENES);
        let mut groups = SCENE_GROUPS;
        while let [group, rest @ ..] = groups {
            let mut scenes = *group;
            while let [(name, _, _, setup), tail @ ..] = scenes {
                all[i] = (*name, *setup);
                i += 1;
                scenes = tail;
            }
            groups = rest;
        }
        all
    };
    &ALL
}

/// Builds the configured Rune `App<State>` shared across native, web, and headless runners.
pub fn build_app() -> App<State> {
    let mut spec = AppSpec::new("Wrath", (1280.0, 800.0), State::default, view::view);
    // Narrow windows get the compact layout (bottom section bar, room sheet), so the window
    // may shrink to phone width.
    spec.min_size = Some((360.0, 560.0));
    spec.scenes = all_scenes();
    spec.fonts = rune_theme_opencode::FONTS;
    spec.families = rune_theme_opencode::FAMILIES;

    // The saved appearance from the first frame, so a light choice never flashes dark.
    let saved = crate::store::load_preferences();
    let scheme = if saved.light() { ColorScheme::Light } else { ColorScheme::Dark };
    let app = App::new(spec).color_scheme(scheme);
    let handle = app.handle();
    let init_handle = handle.clone();
    let ready_handle = handle.clone();

    #[cfg(not(target_arch = "wasm32"))]
    let first_frame_prefs = saved.clone();
    app.init(move || launch_state(Some(init_handle.clone()), &saved))
    .on_ready(move |_window| {
        #[cfg(target_arch = "wasm32")]
        {
            watch_sign_in_links(ready_handle.clone());
            watch_visual_viewport(ready_handle.clone());
        }
        // `WRATH_FIRST_FRAME`: proof that an installed app draws (see first_frame.rs).
        #[cfg(not(target_arch = "wasm32"))]
        crate::first_frame::after_first_frame(_window, || launch_state(None, &first_frame_prefs));
        ready_handle.update(|s, _| {
            let effects = s.startup_effects();
            let handle = s.app_handle.clone();
            let config = s.config.clone();
            run_effects(handle.as_ref(), &config, effects);
        });
    })
}

/// The state the app opens with: the saved connection (or the Connect screen) and the saved
/// display choices.
fn launch_state(handle: Option<rune::AppHandle<State>>, prefs: &crate::connection::Preferences) -> State {
    let startup = crate::store::startup();
    let mut s = State::new(startup.config, handle);
    crate::store::refresh_clock(&mut s);
    s.persist_connection = !startup.from_env;
    s.apply_preferences(prefs);
    s.connect.fixed_address = crate::store::address_is_fixed();
    if s.connection.form_open() {
        s.connect.address = rune::TextEdit::new(crate::store::suggested_address());
    }
    s
}

/// On mobile the keyboard can resize only the visual viewport, leaving the window unchanged.
#[cfg(target_arch = "wasm32")]
fn watch_visual_viewport(handle: rune::AppHandle<State>) {
    use wasm_bindgen::JsCast as _;
    let Some(window) = web_sys::window() else { return };
    let Ok(viewport) = js_sys::Reflect::get(&window, &"visualViewport".into()) else { return };
    let Some(target) = viewport.dyn_ref::<web_sys::EventTarget>() else { return };
    let source = viewport.clone();
    let resize = move || {
        let number = |key: &str| js_sys::Reflect::get(&source, &key.into()).ok()?.as_f64();
        // Pinching changes the visible height too. Keep zoom independent of the form layout.
        if let Some(height) = number("height") {
            let visible = (height * number("scale").unwrap_or(1.0)) as f32;
            handle.update(move |s, _| s.connect.visible_height = Some(visible));
        }
    };
    resize();
    let on_resize = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(resize);
    if target.add_event_listener_with_callback("resize", on_resize.as_ref().unchecked_ref()).is_ok() {
        // The listener lives as long as the page.
        on_resize.forget();
    }
}

/// A `#token=` link pasted into a tab that already runs the app changes only the fragment, so
/// the page does not reload; the app picks the token up from the `hashchange` event.
#[cfg(target_arch = "wasm32")]
fn watch_sign_in_links(handle: rune::AppHandle<State>) {
    use wasm_bindgen::JsCast as _;
    let Some(window) = web_sys::window() else {
        return;
    };
    let on_change = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(move || {
        let Some(config) = crate::store::take_sign_in_link() else {
            return;
        };
        handle.update(move |s, tx| crate::state::dispatch(s, Msg::SignInLink(config), tx));
    });
    window.set_onhashchange(Some(on_change.as_ref().unchecked_ref()));
    // The listener lives as long as the page.
    on_change.forget();
}

/// Unified entry point for native desktop binaries and `wasm32` browsers.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen(start))]
pub fn start() {
    #[cfg(not(target_arch = "wasm32"))]
    {
        rune::set_app_id("anomaly.wrath");
        // macOS shows app icons as an inset rounded square; the square art is for elsewhere.
        #[cfg(target_os = "macos")]
        let icon = include_bytes!("../assets/wrath-icon-macos-512.png").as_slice();
        #[cfg(not(target_os = "macos"))]
        let icon = include_bytes!("../assets/wrath-icon-512.png").as_slice();
        let _ = rune::set_app_icon(icon);
    }
    build_app().run();
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::state::Effect;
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
                ("nav-settings", "settings-pane"),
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
        // The demo home is taller than the window; show the one room under test.
        rt.state.selected_room = Some("kitchen".to_owned());
        rt.invalidate();
        rt.frame(1.0 / 60.0);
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
    fn a_first_launch_shows_the_connect_screen_not_a_sample_home() {
        let s = State::new(None, None);
        assert!(s.connection.form_open());
        assert_eq!(s.connect.address.text, "http://127.0.0.1:8787");
        assert!(s.things.is_empty() && s.events.is_empty() && s.approvals.is_empty());
        assert!(!s.connection.is_demo());
        assert_eq!(
            s.startup_effects(),
            vec![crate::state::Effect::FindLocalHub],
            "nothing saved: the desktop app looks for a hub on this computer"
        );

        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("connect-screen").is_some());
        assert!(rt.find("connect-demo").is_some());
        assert!(rt.find("left-rail").is_none(), "no app chrome before a hub is chosen");
        assert!(rt.find("demo-tag").is_none());
    }

    #[test]
    fn the_hub_on_this_computer_is_offered_and_signs_in_with_no_typing() {
        use crate::state::Effect;
        let mut s = State::new(None, None);
        assert!(update(&mut s, Msg::ConnectLocalHub).is_empty(), "nothing offered yet");
        let _ = update(&mut s, Msg::LocalHubFound("http://192.0.2.10:8787".to_owned()));
        assert_eq!(s.connection.local_hub(), None, "only a hub on this computer");
        let _ = update(&mut s, Msg::LocalHubFound("http://127.0.0.1:8787".to_owned()));
        assert_eq!(s.connection.local_hub(), Some("http://127.0.0.1:8787"));

        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("connect-local-submit").is_some());
        assert!(rt.find("connect-token").is_some(), "the token field stays for another hub");
        let mut s = rt.state;

        assert_eq!(update(&mut s, Msg::ConnectLocalHub), vec![Effect::ConnectLocalHub]);
        assert!(s.connection.submitting());
        assert!(update(&mut s, Msg::ConnectLocalHub).is_empty(), "one press at a time");
        let _ = update(&mut s, Msg::LocalHubProblem("This account can't read the hub's access token.".to_owned()));
        assert!(!s.connection.submitting());
        assert!(s.connection.notice().unwrap().starts_with("This account can't read"));

        let _ = update(&mut s, Msg::ConnectLocalHub);
        let effects = update(
            &mut s,
            Msg::LocalHubSignIn(ConnectionConfig {
                base_url: "http://127.0.0.1:8787".to_owned(),
                token: Some("hub-token".to_owned()),
            }),
        );
        assert_eq!(effects, vec![Effect::Bootstrap]);
        assert_eq!(s.config.token.as_deref(), Some("hub-token"));

        // The web app served by the hub never looks at the computer it runs on.
        let mut web = State::new(None, None);
        web.connect.fixed_address = true;
        assert!(web.startup_effects().is_empty());
        let _ = update(&mut web, Msg::LocalHubFound("http://127.0.0.1:8787".to_owned()));
        assert_eq!(web.connection.local_hub(), None);
    }

    #[test]
    fn a_saved_connection_connects_on_launch() {
        let s = State::new(
            Some(ConnectionConfig {
                base_url: "http://127.0.0.1:8787".to_owned(),
                token: Some("t".to_owned()),
            }),
            None,
        );
        assert!(!s.connection.form_open());
        assert_eq!(s.connection, crate::state::SessionState::connecting());
        assert_eq!(s.startup_effects(), vec![crate::state::Effect::Bootstrap]);
        assert!(s.things.is_empty(), "never sample data while connecting");
    }

    #[test]
    fn the_demo_home_is_explicit_and_tagged() {
        let mut s = State::new(None, None);
        let _ = update(&mut s, Msg::ExploreDemo);
        assert!(s.connection.is_demo() && !s.connection.form_open());
        assert!(!s.things.is_empty());
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("demo-tag").is_some(), "the Demo tag must show in the header");

        // Leaving the demo drops every sample device.
        let _ = update(&mut rt.state, Msg::OpenConnect);
        assert!(rt.state.connection.form_open() && rt.state.things.is_empty() && !rt.state.connection.is_demo());
    }

    #[test]
    fn connect_submits_saves_on_success_and_returns_to_the_token_on_refusal() {
        let mut s = State::new(None, None);
        s.connect.address = rune::TextEdit::new("hub.local:8787/");
        assert!(update(&mut s, Msg::SubmitConnect).is_empty(), "no token, no attempt");
        s.connect.token = rune::TextEdit::new("secret");
        assert_eq!(update(&mut s, Msg::SubmitConnect), vec![crate::state::Effect::Bootstrap]);
        assert_eq!(s.config.base_url, "http://hub.local:8787");
        assert!(s.connection.form_open() && s.connection.submitting());

        // A refused token keeps the Connect screen, says why, clears the token field and
        // forgets the saved one.
        let effects = update(
            &mut s,
            Msg::TransportOffline(crate::hub_error::HubError::Unauthorized),
        );
        assert_eq!(effects, vec![Effect::ForgetConnection]);
        assert!(s.connection.form_open() && !s.connection.submitting());
        assert!(s.connect.token.text.is_empty());
        let notice = s.connection.notice().expect("notice");
        assert!(notice.starts_with("The hub didn't accept this access token."), "{notice}");

        // A good answer closes the screen and saves the connection for the next launch.
        s.connect.token = rune::TextEdit::new("secret");
        let _ = update(&mut s, Msg::SubmitConnect);
        let effects = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        assert!(!s.connection.form_open());
        assert!(s.connection.is_connected());
        assert!(effects.iter().any(|e| matches!(
            e,
            crate::state::Effect::SaveConnection(saved)
                if saved.url == "http://hub.local:8787" && saved.token.as_deref() == Some("secret")
        )));
    }

    #[test]
    fn a_dropped_hub_shows_a_plain_banner_and_reconnects_with_backoff() {
        let mut s = State::new(None, None);
        s.connect.token = rune::TextEdit::new("secret");
        let _ = update(&mut s, Msg::SubmitConnect);
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));

        let mut delays = Vec::new();
        for _ in 0..3 {
            let effects = update(
                &mut s,
                Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
            );
            let crate::state::Effect::ScheduleReconnect {
                delay_ms,
                generation,
            } = effects[0]
            else {
                panic!("expected a scheduled reconnect, got {effects:?}");
            };
            delays.push(delay_ms);
            assert_eq!(update(&mut s, Msg::ReconnectDue(generation)), vec![crate::state::Effect::Bootstrap]);
        }
        assert_eq!(delays, [1_000, 2_000, 4_000]);

        let _ = update(
            &mut s,
            Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
        );
        let problem = s.connection.problem().expect("problem");
        assert_eq!(problem.what, "Can't reach the hub at 127.0.0.1:8787.");

        // Retry cancels the pending timer: its late firing must not start a second loop.
        let stale = s.session_generation;
        assert_eq!(update(&mut s, Msg::RetryConnect), vec![crate::state::Effect::Bootstrap]);
        let _ = update(
            &mut s,
            Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
        );
        assert!(update(&mut s, Msg::ReconnectDue(stale)).is_empty());

        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("offline-banner").is_some());
        assert!(rt.find("offline-retry").is_some());
        assert!(rt.find("home-empty").is_some(), "the empty Home explains itself");
    }

    #[test]
    fn a_revoked_session_goes_back_to_the_token_field() {
        let mut s = State::new(None, None);
        s.connect.token = rune::TextEdit::new("secret");
        let _ = update(&mut s, Msg::SubmitConnect);
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        let _ = update(
            &mut s,
            Msg::SseControl(crate::protocol::StreamControl::Revoked {
                reason: "grant epoch advanced".to_owned(),
            }),
        );
        assert!(s.connection.form_open());
        assert_eq!(
            s.connection.notice(),
            Some("The hub ended this session. Sign in again with your access token.")
        );
    }

    #[test]
    fn a_new_hub_with_no_devices_points_to_integrations() {
        let mut s = State::new(None, None);
        s.connect.token = rune::TextEdit::new("secret");
        let _ = update(&mut s, Msg::SubmitConnect);
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("home-empty-integrations").is_some());
        click(&mut rt, "home-empty-integrations");
        assert_eq!(rt.state.section, Section::System);
        assert_eq!(rt.state.system_tab, SystemTab::Integrations);
        assert_eq!(rt.state.manage.page, crate::manage::ManagePage::Picker, "straight into the picker");
        assert!(rt.find("integrations-picker").is_some());
        assert!(rt.find("integrations-search").is_some());
    }

    #[test]
    fn an_empty_settings_list_offers_add_without_mentioning_the_config_file() {
        let mut s = State::new(None, None);
        s.connect.token = rune::TextEdit::new("secret");
        let _ = update(&mut s, Msg::SubmitConnect);
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        let effects = update(&mut s, Msg::SelectSection(Section::System));
        assert!(
            effects.iter().any(|e| matches!(e, Effect::Admin(c) if c.path == "/v1/integrations/catalog")),
            "opening Integrations asks the hub what can be added"
        );
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("integrations-empty").is_some(), "an honest empty list");
        assert!(rt.find("integrations-add-btn").is_some());
        assert!(rt.find("integrations-add-howto").is_none());
    }

    #[test]
    fn a_sign_in_link_in_a_running_tab_connects_with_its_token() {
        let mut s = State::new(None, None);
        s.connect.fixed_address = true;
        let link = ConnectionConfig {
            base_url: "http://192.0.2.5:8787".to_owned(),
            token: Some("fresh".to_owned()),
        };
        assert_eq!(update(&mut s, Msg::SignInLink(link.clone())), vec![Effect::Bootstrap]);
        assert!(s.connection.submitting(), "the Connect screen closes once the hub answers");
        let effects = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        assert!(!s.connection.form_open() && s.connection.is_connected());
        assert!(effects.iter().any(|e| matches!(e, Effect::SaveConnection(c) if c.token.as_deref() == Some("fresh"))));
        assert!(update(&mut s, Msg::SignInLink(link)).is_empty(), "the same link twice is a no-op");
        let none = ConnectionConfig { base_url: "http://192.0.2.5:8787".to_owned(), token: None };
        assert!(update(&mut s, Msg::SignInLink(none)).is_empty());
    }

    #[test]
    fn settings_lists_integrations_from_hub_facts_with_the_failure_in_words() {
        let mut s = State::new(None, None);
        s.connect.token = rune::TextEdit::new("secret");
        let _ = update(&mut s, Msg::SubmitConnect);
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        let _ = update(&mut s, Msg::IntegrationsLoaded(sample_integrations(0)));
        s.section = Section::System;
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("integration-hue").is_some());
        assert!(rt.find("integration-detail-hue").is_some());
        assert!(rt.find("integration-lutron").is_some());
        // No raw tables in the default Settings view.
        assert!(rt.find("adapters-table").is_none());
        assert!(rt.find("grants-table").is_none());
    }

    #[test]
    fn developer_tables_stay_closed_until_opened() {
        let mut s = State {
            section: Section::System,
            system_tab: SystemTab::Developer,
            ..State::default()
        };
        let mut rt = Runtime::new(
            std::mem::take(&mut s),
            view::view,
            (1280.0, 800.0),
            Env::new(true, 2.0),
        );
        rt.frame(0.0);
        assert!(rt.find("dev-toggle-Paths").is_some());
        assert!(rt.find("paths-table").is_none());
        let _ = update(&mut rt.state, Msg::ToggleDevPanel(crate::state::DevPanel::Paths));
        settle(&mut rt);
        assert!(rt.find("paths-table").is_some());
    }

    #[test]
    fn sign_out_forgets_the_connection() {
        let mut s = State::new(None, None);
        s.connect.token = rune::TextEdit::new("secret");
        let _ = update(&mut s, Msg::SubmitConnect);
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        assert_eq!(
            update(&mut s, Msg::SignOut),
            vec![crate::state::Effect::ForgetConnection, crate::state::Effect::FindLocalHub],
            "the desktop app looks for a hub on this computer again"
        );
        assert!(s.connection.form_open() && s.config.token.is_none());
        assert_eq!(s.connection, crate::state::SessionState::signed_out());
    }

    #[test]
    fn timeline_never_prints_raw_json_and_filters_clock_ticks() {
        let mut s = State::default();
        let mut ev = s.events.back().expect("event").clone();
        ev.id = "0196a1ff-0001-7000-8000-00000000aaaa".to_owned();
        ev.schema = "brightness@1".to_owned();
        ev.payload = serde_json::json!({ "confirmed": true, "ha_result": { "ok": true } });
        assert_eq!(crate::state::human_event_headline(Default::default(), &ev), "Confirmed");

        ev.schema = "state@1".to_owned();
        ev.payload = serde_json::json!({
            "state": "on",
            "attributes": { "brightness": 255 }
        });
        assert_eq!(crate::state::human_event_headline(Default::default(), &ev), "Dimmed to 100%");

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
            connection: crate::state::SessionState::Connected {
                hub_info: None,
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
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
        // The hub answered: the light's next change goes at once.
        let _ = update(&mut s, Msg::RequestSettled { path: "/home/living/ceiling".to_owned() });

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
            }), Default::default()),
            "Closed"
        );
        assert_eq!(
            crate::protocol::human_fallback_value(&serde_json::json!({
                "emitted_at": "2026-12-01T00:00:00Z"
            }), Default::default()),
            "No data"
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

        s.refresh_room_index();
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

        // A real controllable device there shows in No room: "unassigned" is never a room.
        let before = s.no_room_count();
        s.things
            .push(mk("u10", "/home/unassigned/porch_plug", &["switch@1"]));
        s.refresh_room_index();
        assert!(!s.rooms().iter().any(|r| r.label == "Unassigned"));
        assert_eq!(s.no_room_count(), before + 1);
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
            Some("77 earlier items not shown")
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
        rt.state.add_home_url = rune::TextEdit::new("http://lake-wrath.local:8787");
        rt.frame(1.0 / 60.0);

        let effects = update(&mut rt.state, Msg::SubmitAddHome);
        assert_eq!(effects, vec![Effect::Bootstrap]);
        assert_eq!(rt.state.active_home_name(), "Lake House");
        assert_eq!(rt.state.homes.len(), 2);
        assert!(!rt.state.home_switcher_open);
    }

    /// Presses an element by key, twice.
    ///
    /// Rune's headless runtime swallows the first press on a control that appeared, or became
    /// enabled, since the previous pointer interaction: the press is consumed rebuilding the hit
    /// tree. The helper therefore primes with one press and then presses for real.
    ///
    /// Only use this on **idempotent** controls (Parse, Apply, Cancel, Confirm, Arm, Inspect):
    /// a toggle would fire twice. Toggles are driven through `update` instead.
    fn click(rt: &mut rune::Runtime<State>, key: &str) {
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        let (x, y) = rt
            .find(key)
            .unwrap_or_else(|| panic!("control {key} should render"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
    }

    /// Marks the runtime dirty and renders, so a message dispatched straight onto `rt.state`
    /// (rather than through a press) is reflected in the element tree.
    fn settle(rt: &mut rune::Runtime<State>) {
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        rt.frame(1.0 / 60.0);
    }

    #[test]
    fn lock_control_opens_a_confirm_strip_instead_of_unlocking_on_one_click() {
        let mut rt = make_runtime(true);
        rt.state.selected_room = Some("entry".to_owned());
        // A bare click must not send anything; it only opens the inline strip.
        click(&mut rt, "lock-btn-/home/entry/front-lock");
        assert!(rt.state.lock_confirm.is_some(), "the strip must arm");
        assert!(
            rt.find("lock-confirm-/home/entry/front-lock").is_some(),
            "the confirm strip must render"
        );

        // The strip is full width, so neither action is clipped by the fixed control slot.
        let slot = rt
            .presented("lock-confirm-/home/entry/front-lock")
            .expect("strip rect")
            .0;
        assert!(slot[2] > 300.0, "the strip must not be clipped: {slot:?}");

        // Cancelling closes the strip and sends nothing.
        click(&mut rt, "lock-confirm-cancel-/home/entry/front-lock");
        assert!(rt.state.lock_confirm.is_none());
        assert!(rt.find("lock-confirm-/home/entry/front-lock").is_none());

        // Re-arming and confirming actually requests the change.
        click(&mut rt, "lock-btn-/home/entry/front-lock");
        click(&mut rt, "lock-confirm-yes-/home/entry/front-lock");
        assert!(rt.state.lock_confirm.is_none());
    }

    #[test]
    fn a_long_error_never_clips_the_dismiss_action() {
        let mut rt = make_runtime(true);
        rt.state.last_error = Some(
            "The bus refused the request because the adapter reported a confirmation timeout \
             after the door never reached its requested end state; retry once the door is \
             reachable and no obstruction is reported"
                .to_owned(),
        );
        rt.invalidate();
        rt.frame(1.0 / 60.0);

        let banner = rt
            .presented("error-banner")
            .expect("the error banner renders")
            .0;
        let dismiss = rt
            .presented("error-dismiss")
            .expect("the Dismiss action renders")
            .0;
        assert!(
            dismiss[2] >= 79.0,
            "Dismiss must keep its full width beside a long message: {dismiss:?}"
        );
        assert!(
            dismiss[0] + dismiss[2] <= banner[0] + banner[2] + 0.5,
            "Dismiss must stay inside the banner instead of being clipped: {dismiss:?} in {banner:?}"
        );
    }

    #[test]
    fn a_stuck_garage_door_offers_close_as_well_as_open() {
        let door = "/home/garage/main-door";
        let stuck = [
            serde_json::json!({ "state": "open_timeout", "fault": "open_timeout" }),
            serde_json::json!({ "state": "closed_timeout", "fault": "closed_timeout" }),
            serde_json::json!({ "state": "stopped", "position": 0.4 }),
            serde_json::json!({ "state": "closing", "position": 0.5, "obstruction": true }),
            serde_json::json!({ "state": "closed", "position": 0.0, "fault": "device reported fault code 2" }),
        ];
        for report in stuck {
            let mut rt = make_runtime(true);
            rt.state.selected_room = Some("garage".to_owned());
            rt.state.values.insert((door.to_owned(), "cover@1".to_owned()), report.clone());
            rt.invalidate();
            rt.frame(1.0 / 60.0);
            let open = rt.presented(&format!("cover-btn-open-{door}")).map(|r| r.0);
            let close = rt.presented(&format!("cover-btn-close-{door}")).map(|r| r.0);
            let (Some(open), Some(close)) = (open, close) else {
                panic!("a stuck door must offer both Open and Close: {report}");
            };
            assert!(open[2] >= 60.0 && close[2] >= 60.0, "neither action may be clipped: {open:?} {close:?}");
            assert!(
                close[0] + close[2] - open[0] <= 184.5,
                "both actions must fit the control slot: {open:?} {close:?}"
            );
            // Close arms the same two-step confirmation, aimed at closed.
            click(&mut rt, &format!("cover-btn-close-{door}"));
            let armed = rt.state.cover_confirm.as_ref().expect("the confirm strip arms");
            assert!(armed.target_position.abs() < f32::EPSILON, "{report}");
        }
    }

    #[test]
    fn garage_door_control_is_one_status_badge_and_two_step_open_button() {
        let mut rt = make_runtime(true);
        rt.state.selected_room = Some("garage".to_owned());
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        // A binary garage door is not a position slider: one badge plus one action button.
        assert!(
            rt.find("cover-slider-/home/garage/main-door").is_none(),
            "a binary cover must not render a percentage slider"
        );
        assert!(
            rt.find("cover-control-badge-/home/garage/main-door")
                .is_some(),
            "the live status badge must render in the control slot"
        );

        // The longest status beside one action ("Closing") and the button must still fit the
        // 184 pt control slot: clipping either one would hide a safety fact or the action.
        rt.state.values.insert(
            (
                "/home/garage/main-door".to_owned(),
                "cover@1".to_owned(),
            ),
            serde_json::json!({
                "position": 0.5,
                "state": "closing"
            }),
        );
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        let badge = rt
            .presented("cover-control-badge-/home/garage/main-door")
            .expect("status badge rect")
            .0;
        let button = rt
            .presented("cover-btn-/home/garage/main-door")
            .expect("cover action rect")
            .0;
        assert!(
            button[0] + button[2] - badge[0] <= 184.5,
            "the badge and action must fit the control slot: {badge:?} {button:?}"
        );
        assert!(button[2] >= 60.0, "the action must not be clipped: {button:?}");

        // A bare click must not move the door; it only arms the inline strip.
        click(&mut rt, "cover-btn-/home/garage/main-door");
        assert!(
            rt.state.cover_confirm.is_some(),
            "the confirm strip must arm"
        );
        assert!(
            rt.find("cover-confirm-/home/garage/main-door").is_some(),
            "the confirm strip must render beneath the row"
        );

        // Cancelling closes the strip and sends nothing.
        click(&mut rt, "cover-confirm-cancel-/home/garage/main-door");
        assert!(rt.state.cover_confirm.is_none());
        assert!(rt.find("cover-confirm-/home/garage/main-door").is_none());

        // Re-arming and confirming actually requests the change.
        click(&mut rt, "cover-btn-/home/garage/main-door");
        click(&mut rt, "cover-confirm-yes-/home/garage/main-door");
        assert!(rt.state.cover_confirm.is_none());
    }

    #[test]
    fn routine_prompt_bar_produces_a_reviewable_proposal_and_applies_it() {
        let mut rt = make_runtime(true);
        let (nx, ny) = rt.find("nav-routines").expect("routines nav");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(1.0 / 60.0);
        let (bx, by) = rt.find("routine-new-btn").expect("new routine");
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(1.0 / 60.0);
        assert!(rt.find("routine-prompt-input").is_some());

        rt.state.routine_builder.prompt = rune::TextEdit::new(
            "When motion is detected in Studio, turn on Studio Desk Lamp to 80%",
        );
        click(&mut rt, "routine-prompt-parse");

        assert!(rt.state.routine_proposal.is_some());
        assert!(
            rt.find("routine-proposal").is_some(),
            "the proposal preview must render before anything changes"
        );
        assert_ne!(
            rt.state.routine_builder.spec.trigger_kind,
            crate::state::TriggerKind::Motion,
            "parsing must not mutate the draft"
        );

        click(&mut rt, "routine-proposal-apply");
        assert!(rt.state.routine_proposal.is_none());
        assert_eq!(
            rt.state.routine_builder.spec.trigger_kind,
            crate::state::TriggerKind::Motion
        );
    }

    #[test]
    fn routine_builder_offers_conditions_and_a_multi_action_cascade() {
        let mut rt = make_runtime(true);
        let (nx, ny) = rt.find("nav-routines").expect("routines nav");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(1.0 / 60.0);
        let (bx, by) = rt.find("routine-new-btn").expect("new routine");
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(1.0 / 60.0);

        assert!(rt.find("routine-only-if-card").is_some());
        assert!(rt.find("routine-then-card").is_some());
        assert_eq!(rt.state.routine_builder.spec.action_count(), 1);

        // Adding a condition is not idempotent, so it is driven through the state machine.
        // Only what the hub can check is offered: a time window, never daylight or devices.
        assert!(rt.find("routine-condition-add-window").is_some());
        assert!(rt.find("routine-condition-add-sunset").is_none());
        let _ = update(
            &mut rt.state,
            Msg::AddRoutineCondition(crate::state::RoutineCondition::TimeWindow {
                from_hour: 22,
                from_minute: 0,
                to_hour: 6,
                to_minute: 0,
            }),
        );
        settle(&mut rt);
        assert_eq!(rt.state.routine_builder.spec.conditions.len(), 1);
        assert!(rt.find("routine-condition-0").is_some());

        // `Add action` sits at the bottom of the scrolling clause stack, so drive it through the
        // state machine rather than a click that would land outside the clipped scroll viewport.
        assert!(rt.find("routine-action-add-btn").is_some());
        let _ = update(
            &mut rt.state,
            Msg::AddRoutineAction(crate::state::RoutineAction::new(
                crate::state::ActionKind::Notify,
                "Household",
            )),
        );
        settle(&mut rt);
        assert_eq!(rt.state.routine_builder.spec.action_count(), 2);
        // Each action owns its own message slot, so a cascade of notifications stays editable.
        assert_eq!(rt.state.routine_builder.notify_texts.len(), 2);

        // Saving folds each editor back into its own action. The demo home has nothing that
        // sends notifications, so this hub gets one.
        let mut notifier = rt.state.things[0].clone();
        notifier.primary_path = "/notify/send".to_owned();
        notifier.schemas_emitted.clear();
        notifier.schemas_accepted = vec!["notify.send.request@1".to_owned()];
        rt.state.things.push(notifier);
        rt.state.refresh_room_index();
        rt.state.routine_builder.notify_texts[1] = rune::TextEdit::new("Front door was left open");
        let _ = update(&mut rt.state, Msg::SaveRoutine);
        let saved = rt.state.flows.last().expect("saved routine");
        let spec = saved.spec.as_ref().expect("spec");
        assert_eq!(spec.then_more[0].notify_message, "Front door was left open");
    }

    #[test]
    fn scene_row_opens_the_inspector_and_delete_is_two_step() {
        let s = State {
            // Deleting a scene is a hub operation, so the test runs against a connected hub.
            connection: crate::state::SessionState::Connected {
                hub_info: None,
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            section: Section::Routines,
            routines_tab: crate::state::RoutinesTab::Scenes,
            scenes: vec![crate::state::SceneSummary {
                id: "scene-movie-night".to_owned(),
                name: "Movie Night".to_owned(),
                entries: 2,
                captured_at: Some("2026-12-01T19:00:00Z".to_owned()),
                raw: serde_json::json!({
                    "id": "scene-movie-night",
                    "name": "Movie Night",
                    "entries": [
                        {
                            "target_path": "/home/living/ceiling",
                            "schema": "brightness@1",
                            "payload": { "level": 0.2 }
                        },
                        {
                            "target_path": "/home/kitchen/pendants",
                            "schema": "switch@1",
                            "payload": { "on": false }
                        }
                    ]
                }),
            }],
            ..State::default()
        };
        let mut rt = rune::Runtime::new(s, view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
        rt.frame(0.0);

        click(&mut rt, "scene-row-scene-movie-night");
        assert!(rt.state.scene_inspector.draft().is_some());
        assert!(rt.find("scene-inspector").is_some());
        assert!(
            rt.find("scene-entry-0").is_some() && rt.find("scene-entry-1").is_some(),
            "every entry must be inspectable"
        );

        // The first Delete press only arms; nothing is removed.
        assert!(rt.find("scene-delete-btn").is_some());
        let _ = update(&mut rt.state, Msg::ArmSceneDelete);
        settle(&mut rt);
        assert_eq!(rt.state.scenes.len(), 1, "arming must not delete");
        assert!(rt.state.scene_inspector.delete_armed());
        assert!(
            rt.find("scene-delete-confirm-btn").is_some(),
            "the confirming control only appears once Delete is armed"
        );

        let _ = update(
            &mut rt.state,
            Msg::DeleteScene("scene-movie-night".to_owned()),
        );
        settle(&mut rt);
        assert!(rt.state.scenes.is_empty());
        assert!(rt.state.scene_inspector.draft().is_none());
    }

    #[test]
    fn scene_picker_shows_power_and_optional_brightness_only_for_included_lights() {
        for size in [(390.0, 844.0), (1280.0, 800.0)] {
            let mut s = connected();
            s.section = Section::Routines;
            s.routines_tab = crate::state::RoutinesTab::Scenes;
            update(&mut s, Msg::PickSceneSettings);
            let mut rt = rune::Runtime::new(s, view::view, size, rune::Env::new(true, 2.0));
            settle(&mut rt);
            assert!(rt.find("scene-name-input").is_some());
            assert!(rt.find("scene-include-/home/entry/front-lock").is_none());
            assert!(rt.find("scene-power-/home/living/ceiling-true").is_none());
            let path = "/home/living/ceiling".to_owned();
            update(&mut rt.state, Msg::SetSceneSetting(path.clone(), crate::state::SceneSetting::Power(true)));
            settle(&mut rt);
            assert!(rt.find("scene-power-/home/living/ceiling-false").is_some());
            assert!(rt.find("scene-dim-/home/living/ceiling").is_some());
            update(&mut rt.state, Msg::SetSceneSetting(path, crate::state::SceneSetting::Brightness(30)));
            settle(&mut rt);
            assert!(rt.find("scene-level-/home/living/ceiling").is_some());
            assert!(rt.find("scene-save-btn").is_some());
        }
    }

    #[test]
    fn empty_scenes_state_is_centred_in_its_card() {
        let s = State {
            section: Section::Routines,
            routines_tab: crate::state::RoutinesTab::Scenes,
            scenes: Vec::new(),
            ..State::default()
        };
        let mut rt = rune::Runtime::new(s, view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
        rt.frame(0.0);

        let card = rt.presented("scenes-card").expect("scenes card").0;
        let title = rt.presented("scenes-empty-title").expect("empty title").0;
        let card_cx = card[0] + card[2] / 2.0;
        let title_cx = title[0] + title[2] / 2.0;
        assert!(
            (card_cx - title_cx).abs() < 2.0,
            "the empty-state title must be horizontally centred: card {card:?} title {title:?}"
        );
        let card_cy = card[1] + card[3] / 2.0;
        let title_cy = title[1] + title[3] / 2.0;
        assert!(
            (card_cy - title_cy).abs() < 40.0,
            "the empty-state title must sit near the vertical centre: card {card:?} title {title:?}"
        );
    }

    #[test]
    fn adapter_rows_expand_to_show_their_mounted_paths_and_schemas() {
        let mut rt = make_runtime(true);
        rt.state.section = Section::System;
        rt.state.system_tab = SystemTab::Developer;
        let _ = update(&mut rt.state, Msg::ToggleDevPanel(crate::state::DevPanel::Parts));
        settle(&mut rt);
        assert!(rt.find("adapter-row-/adapters/homekit-controller").is_some());
        assert!(rt.find("adapter-paths-/adapters/homekit-controller").is_none());

        // Expanding is a toggle, so it is driven through the state machine.
        let _ = update(
            &mut rt.state,
            Msg::ToggleAdapterExpanded("/adapters/homekit-controller".to_owned()),
        );
        settle(&mut rt);
        assert!(
            rt.find("adapter-paths-/adapters/homekit-controller").is_some(),
            "expanding an adapter must reveal its mounted paths and schemas"
        );
    }

    #[test]
    fn timeline_technical_details_are_human_readable() {
        let mut rt = make_runtime(true);
        let (nx, ny) = rt.find("nav-timeline").expect("timeline nav");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(1.0 / 60.0);
        click(&mut rt, "tl-row-0196a1c2-0003-7000-8000-00000000b012");
        assert!(rt.find("trace-inspector").is_some());
        // The disclosure is a toggle, so it is driven through the state machine.
        assert!(rt.find("why-tech-toggle").is_some());
        let _ = update(&mut rt.state, Msg::ToggleInspectorRawJson);
        settle(&mut rt);
        assert!(rt.find("why-tech-body").is_some());
        assert!(
            rt.find("why-copy-trace").is_some(),
            "the full trace id must be copyable"
        );
    }

    #[test]
    fn the_rail_and_workspace_header_rules_meet_on_one_line() {
        for dark in [true, false] {
            let rt = make_runtime(dark);
            let rail_sep = rt.presented("rail-hdr-sep").expect("rail header rule").0;
            let header = rt.presented("workspace-header").expect("workspace header").0;
            let header_bottom = header[1] + header[3];
            assert!(
                (rail_sep[1] - header_bottom).abs() < 1.5,
                "the header rule must not step at the rail edge (dark={dark}): \
                 rail rule y={} workspace header bottom y={header_bottom}",
                rail_sep[1]
            );
        }
    }

    #[test]
    fn no_card_stops_halfway_across_a_wide_window() {
        for (nav, pane, card) in [
            ("nav-routines", "routines-pane", "routines-card"),
            ("nav-settings", "settings-pane", "integrations-card"),
        ] {
            let mut rt = make_runtime(true);
            let (x, y) = rt.find(nav).expect("nav row");
            rt.pointer_down(x, y);
            rt.pointer_up(x, y);
            rt.frame(1.0 / 60.0);
            let pane_rect = rt.presented(pane).expect("pane").0;
            let card_rect = rt.presented(card).expect("card").0;
            assert!(
                card_rect[2] > pane_rect[2] - 80.0,
                "{card} must fill the pane rather than stopping halfway: \
                 card {card_rect:?} pane {pane_rect:?}"
            );
        }
    }

    #[test]
    fn rooms_with_the_same_display_name_merge_across_adapters() {
        let mk = |id: &str, path: &str, owner: &str| crate::protocol::ThingRecord {
            thing_id: crate::protocol::ThingId {
                id: id.to_owned(),
                generation: 1,
            },
            primary_path: path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["switch@1".to_owned()],
            schemas_accepted: vec!["switch@1".to_owned()],
            owner: Some(owner.to_owned()),
            created_at: String::new(),
            mount_timestamps: std::collections::BTreeMap::new(),
        };

        let mut s = State::default();
        s.things.extend([
            mk("m1", "/home/insteon/kitchen/pendants", "/adapters/insteon"),
            mk("m2", "/home/lutron/kitchen/pendants", "/adapters/lutron"),
            mk("m3", "/home/insteon/garage/lamp", "/adapters/insteon"),
            mk("m4", "/home/lutron/garage/lamp", "/adapters/lutron"),
            mk("m5", "/home/insteon/office/desk", "/adapters/insteon"),
            mk("m6", "/home/hue/rooms/office/desk", "/adapters/hue"),
        ]);

        s.refresh_room_index();
        let rooms = s.rooms();
        let kitchen = rooms
            .iter()
            .find(|r| r.label == "Kitchen")
            .expect("one merged Kitchen room");
        assert_eq!(
            kitchen.count, 4,
            "the fixture Kitchen plus both adapter Kitchens must merge"
        );
        assert_eq!(kitchen.key, "kitchen", "one room id for every integration's kitchen");
        assert_eq!(
            rooms.iter().filter(|r| r.label == "Kitchen").count(),
            1,
            "a multi-protocol house must never show the same room twice"
        );
        assert_eq!(
            rooms.iter().filter(|r| r.label == "Office").count(),
            1,
            "Office must merge across the Insteon and Hue prefixes"
        );

        // Selecting the merged room covers every adapter prefix that shares its name.
        let _ = update(&mut s, Msg::SelectRoom(Some("Kitchen".to_owned())));
        let groups = s.grouped_things();
        assert_eq!(groups.len(), 1, "one merged Kitchen group");
        assert_eq!(groups[0].0, "Kitchen");
        assert_eq!(groups[0].1.len(), 4);
        for thing in &groups[0].1 {
            assert!(s.path_in_room(&thing.primary_path, "Kitchen"));
        }

        // A path prefix is still accepted and normalised to the room's id.
        let _ = update(&mut s, Msg::SelectRoom(Some("/home/lutron/garage".to_owned())));
        assert_eq!(s.selected_room.as_deref(), Some("garage"));
        let groups = s.grouped_things();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].1.len(), 3, "fixture Garage plus both adapter Garages");
    }

    #[test]
    fn a_cover_never_moves_without_the_two_step_confirm() {
        let mut s = connected();
        // A committed cover write is refused outright: only `ConfirmCover` may send.
        let effects = update(
            &mut s,
            Msg::SetCoverPosition {
                path: "/home/garage/main-door".to_owned(),
                position: 1.0,
                commit: true,
            },
        );
        assert!(effects.is_empty(), "a stray release must not actuate a cover");
        assert!(s.devices.failures.contains_key("/home/garage/main-door"));

        // Arming sends nothing; confirming sends exactly one request.
        assert!(
            update(
                &mut s,
                Msg::ArmCoverConfirm {
                    path: "/home/garage/main-door".to_owned(),
                    position: 1.0,
                },
            )
            .is_empty(),
            "arming must not send"
        );
        assert!(s.cover_confirm.is_some());

        let effects = update(
            &mut s,
            Msg::ConfirmCover {
                path: "/home/garage/main-door".to_owned(),
                position: 1.0,
            },
        );
        assert_eq!(effects.len(), 1);
        assert!(s.cover_confirm.is_none());
        assert!(
            !s.cover_drag.contains_key("/home/garage/main-door"),
            "a confirmed move must release the optimistic thumb"
        );

        // A confirm naming a different position is refused.
        let _ = update(
            &mut s,
            Msg::ArmCoverConfirm {
                path: "/home/garage/main-door".to_owned(),
                position: 1.0,
            },
        );
        assert!(
            update(
                &mut s,
                Msg::ConfirmCover {
                    path: "/home/garage/main-door".to_owned(),
                    position: 0.0,
                },
            )
            .is_empty(),
            "a mismatched confirm must send nothing"
        );

        // Cancelling releases the thumb and sends nothing.
        let _ = update(
            &mut s,
            Msg::ArmCoverConfirm {
                path: "/home/garage/main-door".to_owned(),
                position: 1.0,
            },
        );
        assert!(update(&mut s, Msg::CancelCoverConfirm).is_empty());
        assert!(s.cover_confirm.is_none());
    }

    #[test]
    fn a_rejection_restores_the_optimistic_value_the_bus_refused() {
        let mut s = connected();
        let _ = update(
            &mut s,
            Msg::ToggleSwitch {
                path: "/home/kitchen/counter".to_owned(),
                on: true,
            },
        );
        assert_eq!(
            s.latest_value("/home/kitchen/counter", "switch@1"),
            Some(&serde_json::json!({ "on": true }))
        );

        // The bus answers a denial with a synthetic rejection whose schema is
        // `request.rejected@1`, not the schema that was requested.
        let mut rejection = s.events.back().expect("event").clone();
        rejection.id = "0196a1ff-0050-7000-8000-00000000cc01".to_owned();
        rejection.path = "/home/kitchen/counter".to_owned();
        rejection.schema = "request.rejected@1".to_owned();
        rejection.kind = crate::protocol::EventKind::Rejection {
            correlation_id: "0196a1ee-0000-7000-8000-0000000000cc".to_owned(),
            reason: serde_json::json!("not permitted"),
        };
        let _ = update(&mut s, Msg::EventReceived(Box::new(rejection)));
        assert_eq!(
            s.latest_value("/home/kitchen/counter", "switch@1"),
            Some(&serde_json::json!({ "on": false })),
            "a refused write must not keep showing the value the bus denied"
        );
        assert!(
            s.inflight_rollbacks.is_empty(),
            "the rollback must be consumed, not left to misfire"
        );
    }

    #[test]
    fn a_no_op_edit_of_a_hub_routine_keeps_every_action_in_place() {
        let mut s = connected();
        // An unexpressible action sits *before* an editable one, the order that used to
        // misalign the two lists and silently drop the editable action.
        let spec = serde_json::json!({
            "id": "flow-mixed",
            "enabled": true,
            "trigger_route": {
                "filter": {
                    "target": { "kind": "exact_path", "value": "/home/studio/motion" },
                    "schema": { "kind": "exact", "value": "motion@1" },
                    "include_retained": true
                },
                "delivery": { "class": "latest", "capacity": 64 },
                "execution_mode": { "mode": "single" }
            },
            "filter_predicates": [
                { "op": "field_equals", "pointer": "detected", "value": true }
            ],
            "transform": { "kind": "identity" },
            "emit_actions": [
                {
                    "kind": "emit_fact",
                    "target_path": "/home/studio/motion",
                    "schema": "state@1",
                    "payload_override": { "state": "on" }
                },
                {
                    "kind": "emit_request",
                    "target_path": "/home/studio/desk-lamp",
                    "schema": "brightness@1",
                    "deadline_ms": 9000,
                    "payload_override": { "level": 0.4 }
                }
            ]
        });
        let mut list = s.events.back().expect("event").clone();
        list.id = "0196a1ff-0060-7000-8000-00000000dd01".to_owned();
        list.path = crate::protocol::FLOW_MANAGEMENT_PATH.to_owned();
        list.schema = crate::protocol::FLOW_LIST_RESPONSE_SCHEMA.to_owned();
        list.payload = serde_json::json!({ "ok": true, "flows": [spec] });
        let _ = update(&mut s, Msg::EventReceived(Box::new(list)));

        let _ = update(&mut s, Msg::EditRoutine("flow-mixed".to_owned()));
        let effects = update(&mut s, Msg::SaveRoutine);
        let Effect::SendManagementRequest { body } = &effects[0] else {
            panic!("expected an upsert");
        };
        let actions = body.payload["spec"]["emit_actions"]
            .as_array()
            .expect("emit_actions");
        assert_eq!(actions.len(), 2, "both actions must survive a no-op edit");
        assert_eq!(actions[0]["kind"], serde_json::json!("emit_fact"));
        assert_eq!(actions[1]["kind"], serde_json::json!("emit_request"));
        assert_eq!(
            actions[1]["target_path"],
            serde_json::json!("/home/studio/desk-lamp")
        );
        assert_eq!(actions[1]["deadline_ms"], serde_json::json!(9000));
    }

    #[test]
    fn grants_survive_a_live_snapshot() {
        let mut s = State::new(Some(ConnectionConfig::default()), None);
        let _ = update(
            &mut s,
            Msg::SnapshotLoaded(Box::new(crate::client::ServerSnapshot {
                health: crate::protocol::HealthResponse {
                    status: "ok".to_owned(),
                    bus_id: "bus-live".to_owned(),
                    adapters_running: 1,
                },
                paths: crate::protocol::PathsResponse { paths: Vec::new() },
                schemas: crate::protocol::SchemasResponse {
                    schemas: Vec::new(),
                },
                grants: crate::protocol::GrantsResponse {
                    principal: "/principals/root".to_owned(),
                    grant_epoch: 4,
                    grants: vec![crate::protocol::Grant {
                        id: "0196a101-0001-7000-8000-000000000001".to_owned(),
                        principal: "/adapters/homekit-controller".to_owned(),
                        action: "request".to_owned(),
                        target: crate::protocol::GrantTarget::PathGlob("/**".to_owned()),
                        schema: crate::protocol::SchemaPattern::Any,
                        effect: crate::protocol::GrantEffect::Allow,
                        created_at: String::new(),
                        issued_by: "/principals/root".to_owned(),
                    }],
                },
            })),
        );
        assert_eq!(
            s.grants.len(),
            1,
            "a snapshot must not wipe the grants it just loaded"
        );
        assert!(
            s.adapters
                .iter()
                .any(|adapter| adapter.principal == "/adapters/homekit-controller"),
            "an adapter that holds grants but mounts no paths must still be listed"
        );
    }

    #[test]
    fn a_scene_can_keep_settings_across_unrelated_roots() {
        let mut s = connected();
        let mut list = s.events.back().expect("event").clone();
        list.id = "0196a1ff-0070-7000-8000-00000000ee01".to_owned();
        list.path = crate::protocol::FLOW_MANAGEMENT_PATH.to_owned();
        list.schema = crate::protocol::SCENE_LIST_RESPONSE_SCHEMA.to_owned();
        list.payload = serde_json::json!({
            "ok": true,
            "scenes": [{
                "id": "scene-wide",
                "name": "Wide",
                "entries": [
                    {
                        "target_path": "/home/living/ceiling",
                        "schema": "brightness@1",
                        "payload": { "level": 0.3 }
                    },
                    {
                        "target_path": "/studio/lamp",
                        "schema": "switch@1",
                        "payload": { "on": true }
                    }
                ]
            }]
        });
        let _ = update(&mut s, Msg::EventReceived(Box::new(list)));
        let _ = update(&mut s, Msg::InspectScene("scene-wide".to_owned()));
        let lamp = s.things.iter_mut().find(|thing| thing.primary_path == "/home/studio/desk-lamp").unwrap();
        lamp.primary_path = "/studio/lamp".into();
        let plan = s.scene_edit_plan().expect("an exact list across roots");
        assert_eq!(plan.entries.len(), 2);
        assert_eq!(plan.entries[1].target_path, "/studio/lamp");
    }

    /// A connected, non-preview state used by the state-machine tests below.
    fn connected() -> State {
        State {
            connection: crate::state::SessionState::Connected {
                hub_info: None,
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            ..State::default()
        }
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

    #[test]
    fn every_room_count_in_the_rail_equals_the_rows_home_shows() {
        let mut s = State::default();
        let rooms = s.rooms();
        assert!(!rooms.is_empty());
        let mut total = 0;
        for room in rooms {
            let _ = update(&mut s, Msg::SelectRoom(Some(room.key.clone())));
            let rows: usize = s.grouped_things().iter().map(|(_, items)| items.len()).sum();
            assert_eq!(room.count, rows, "{} says {} but Home shows {rows}", room.label, room.count);
            total += rows;
        }
        let _ = update(&mut s, Msg::SelectRoom(None));
        assert_eq!(s.home_things_count(), total, "All rooms is the sum of the rooms");
    }

    fn hub_approval(id: &str) -> crate::integrations::HubApproval {
        crate::integrations::HubApproval {
            id: id.to_owned(),
            device_path: "/home/entry/front-lock".to_owned(),
            device_name: "Front Lock".to_owned(),
            action: "Change lock".to_owned(),
            requested_by: "Assistant".to_owned(),
            reason: "Your access rules ask for approval before this change.".to_owned(),
            created_ms: Some(1_796_300_000_000),
            expires_ms: Some(1_796_300_300_000),
            schema: "lock@1".to_owned(),
            principal: "/principals/home-agent".to_owned(),
            correlation_id: format!("corr-{id}"),
            payload_hash: "abc123".to_owned(),
            expires_at: "2026-12-03T10:05:00Z".to_owned(),
            change: None,
            payload: None,
        }
    }

    #[test]
    fn fallback_clock_tracks_offset_changes_without_overriding_the_home() {
        let mut s = connected();
        let ts = "2026-03-08T07:05:30Z";
        s.utc_offset_minutes = -300;
        assert_eq!(s.clock_at_home(ts), "2:05 AM");
        s.utc_offset_minutes = -240;
        assert_eq!(s.clock_secs_at_home(ts), "3:05:30 AM");
        assert_eq!(s.clock_at_home_ms(7 * 3_600_000 + 300_000), "3:05 AM");
        assert_eq!(s.clock_at_home("2026-03-08T12:35:30+05:30"), "12:35 PM");
        s.home_zone = Some(activity::HomeZone { offset_now: 330, ..Default::default() });
        assert_eq!(s.clock_at_home(ts), "12:35 PM");
    }

    #[test]
    fn an_answered_approval_is_listed_with_the_time_it_was_answered() {
        assert_eq!(crate::protocol::human_time_12h_from_ms(13 * 3_600_000 + 5 * 60_000, 0), "1:05 PM");
        assert_eq!(crate::protocol::human_time_12h_from_ms(86_400_000 + 30_000, 0), "12:00 AM");
        let mut s = connected();
        s.approvals.clear();
        let _ = update(&mut s, Msg::ApprovalsLoaded(vec![hub_approval("a1")]));
        let _ = update(&mut s, Msg::ApprovalConfirmed { approval_id: "a1".to_owned(), approved: false });
        let at = &s.resolved_approvals[0].decided_at;
        assert!(at.ends_with(" AM") || at.ends_with(" PM"), "a time, not a word: {at}");
    }

    #[test]
    fn an_approval_reloaded_from_the_hub_can_be_allowed_and_says_what_it_changes() {
        let mut s = connected();
        s.approvals.clear();
        let mut known = hub_approval("a1");
        known.change = Some("Unlock".to_owned());
        known.payload = Some(serde_json::json!({ "locked": false }));
        let _ = update(&mut s, Msg::ApprovalsLoaded(vec![known, hub_approval("a2")]));
        assert_eq!(s.approvals[0].change.as_deref(), Some("Unlock"));
        assert_eq!(s.approvals[0].change_line(), None, "the headline already says unlock");
        assert_eq!(s.approvals[0].headline, "Assistant wants to unlock Front Lock");
        assert_eq!(s.approvals[1].change, None, "no words without the exact request");

        let effects = update(&mut s, Msg::DecideApproval { approval_id: "a1".to_owned(), approved: true });
        let [crate::state::Effect::SubmitApproval { body, .. }] = effects.as_slice() else {
            panic!("allowed: {effects:?}")
        };
        assert!(body.approved);
        assert_eq!(body.correlation_id, "corr-a1");
        assert_eq!(body.payload_hash, "abc123");

        // One without the exact request still can't be allowed, only denied.
        let effects = update(&mut s, Msg::DecideApproval { approval_id: "a2".to_owned(), approved: true });
        assert!(effects.is_empty());
        assert!(s.last_error.is_some());

        // A payload with no words for it is not trusted on its own.
        s.approvals.clear();
        let mut odd = hub_approval("a3");
        odd.payload = Some(serde_json::json!({ "locked": false }));
        let _ = update(&mut s, Msg::ApprovalsLoaded(vec![odd]));
        assert!(s.approvals[0].payload.is_none());
    }

    #[test]
    fn pending_approvals_come_back_from_the_hub_after_a_reconnect() {
        let mut s = connected();
        s.approvals.clear();
        let _ = update(&mut s, Msg::ApprovalsLoaded(vec![hub_approval("a1")]));
        assert_eq!(s.approvals.len(), 1);
        assert_eq!(s.approvals[0].headline, "Assistant wants to update Front Lock");

        // The hub drops; on reconnect it lists the same approval plus a new one, and one that
        // was answered elsewhere is gone.
        let _ = update(
            &mut s,
            Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
        );
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        let _ = update(
            &mut s,
            Msg::ApprovalsLoaded(vec![hub_approval("a1"), hub_approval("a2")]),
        );
        let ids: Vec<&str> = s.approvals.iter().map(|a| a.ask.approval_id.as_str()).collect();
        assert_eq!(ids, ["a1", "a2"]);
        let _ = update(&mut s, Msg::ApprovalsLoaded(vec![hub_approval("a2")]));
        assert_eq!(s.approvals.len(), 1);

        // Denying sends the hub's own correlation and fingerprint.
        let effects = update(
            &mut s,
            Msg::DecideApproval {
                approval_id: "a2".to_owned(),
                approved: false,
            },
        );
        let [crate::state::Effect::SubmitApproval { body, .. }] = effects.as_slice() else {
            panic!("one decision: {effects:?}")
        };
        assert_eq!(body.correlation_id, "corr-a2");
        assert!(!body.approved);
    }

    #[test]
    fn the_home_approval_banner_denies_and_says_so() {
        let mut rt = make_runtime(true);
        let id = rt.state.approvals[0].ask.approval_id.clone();
        assert!(rt.find(&format!("home-req-deny-{id}")).is_some());
        let before = rt.state.approvals.len();
        let (x, y) = rt.find(&format!("home-req-deny-{id}")).unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.approvals.len(), before - 1);
        assert!(!rt.state.resolved_approvals[0].approved, "Deny denies the request");
    }

    #[test]
    fn the_appearance_is_a_saved_setting() {
        let mut s = State::default();
        assert_eq!(s.color_scheme, ColorScheme::Dark);
        let effects = update(&mut s, Msg::ToggleColorScheme);
        let [crate::state::Effect::SavePreferences(prefs)] = effects.as_slice() else {
            panic!("the choice is saved: {effects:?}")
        };
        assert!(prefs.light());
        let mut next = State::default();
        next.apply_preferences(&crate::connection::Preferences::from_file_text(&prefs.to_file_text()));
        assert_eq!(next.color_scheme, ColorScheme::Light, "the next launch opens light");
    }

    #[test]
    fn the_temperature_unit_is_a_saved_setting() {
        use crate::devices::format::TempUnit;
        let mut s = State::default();
        assert_eq!(s.devices.unit, TempUnit::Fahrenheit);
        let effects = update(&mut s, Msg::SetTempUnit(TempUnit::Celsius));
        assert_eq!(s.devices.unit, TempUnit::Celsius);
        let [crate::state::Effect::SavePreferences(prefs)] = effects.as_slice() else {
            panic!("the choice is saved: {effects:?}")
        };
        assert_eq!(prefs.temperature_unit.as_deref(), Some("celsius"));

        let text = prefs.to_file_text();
        let mut fresh = State::new(None, None);
        fresh.apply_preferences(&crate::connection::Preferences::from_file_text(&text));
        assert_eq!(fresh.devices.unit, TempUnit::Celsius, "the next launch keeps it");
        let _ = update(&mut fresh, Msg::ExploreDemo);
        assert_eq!(fresh.devices.unit, TempUnit::Celsius, "the demo home keeps it too");
    }

    #[test]
    fn a_lock_shows_pending_then_its_failure_on_its_own_row() {
        let path = "/home/entry/front-lock";
        let mut s = connected();
        let _ = update(&mut s, Msg::ArmLockConfirm { path: path.to_owned(), locked: false });
        let effects = update(&mut s, Msg::ConfirmLock { path: path.to_owned(), locked: false });
        let [crate::state::Effect::SendRequest { rollback, .. }] = effects.as_slice() else {
            panic!("one request: {effects:?}")
        };
        assert_eq!(s.devices.pending_label(path).as_deref(), Some("Unlocking…"));
        let _ = update(
            &mut s,
            Msg::RequestFailed {
                message: "Couldn't reach the hub.".to_owned(),
                rollback: rollback.clone(),
                approval_id: None,
            },
        );
        assert!(s.devices.pending.is_empty());
        assert_eq!(
            s.devices.failures.get(path).map(String::as_str),
            Some("Couldn't reach the hub. Check the connection and try again.")
        );
        assert_eq!(s.last_error, None, "the row says it; the banner stays quiet");
        assert_eq!(
            s.latest_value(path, "lock@1").and_then(|v| v.get("locked")).cloned(),
            Some(serde_json::json!(true)),
            "the lock still shows what it last reported"
        );
    }

    #[test]
    fn a_garage_door_shows_its_move_in_flight() {
        let path = "/home/garage/main-door";
        let mut s = connected();
        let _ = update(&mut s, Msg::ArmCoverConfirm { path: path.to_owned(), position: 1.0 });
        let effects = update(&mut s, Msg::ConfirmCover { path: path.to_owned(), position: 1.0 });
        assert_eq!(effects.len(), 1);
        assert_eq!(s.devices.pending_label(path).as_deref(), Some("Opening…"));
    }

    #[test]
    fn offline_rows_keep_their_state_but_their_controls_take_no_input() {
        let mut s = State {
            connection: crate::state::SessionState::connecting(),
            selected_room: Some("kitchen".to_owned()),
            ..State::default()
        };
        s.approvals.clear();
        let _ = update(
            &mut s,
            Msg::TransportOffline(crate::hub_error::HubError::Unreachable),
        );
        assert!(s.showing_stale_state());
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let before = rt.state.latest_value("/home/kitchen/counter", "switch@1").cloned();
        let (x, y) = rt.find("switch-/home/kitchen/counter").expect("the control still shows");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.latest_value("/home/kitchen/counter", "switch@1").cloned(), before);
        assert!(rt.state.devices.failures.is_empty(), "the press never reached the control");
    }

    #[test]
    fn a_narrow_window_has_section_tabs_and_a_room_sheet() {
        let s = State::default();
        let mut rt = Runtime::new(s, view::view, (390.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("left-rail").is_none());
        assert!(rt.find("demo-tag").is_some(), "the Demo tag stays in the header");
        let (x, y) = rt.find("bottom-nav-timeline").expect("section bar");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.section, crate::state::Section::Timeline);
        rt.invalidate();
        rt.frame(1.0 / 60.0);

        let (x, y) = rt.find("room-picker-btn").expect("the title opens the rooms");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.room_picker_open);
        let (x, y) = rt.find("picker-room-Kitchen").expect("rooms are listed");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.selected_room.as_deref(), Some("kitchen"));
        assert!(!rt.state.room_picker_open, "choosing a room closes the sheet");
    }

    #[test]
    fn two_cameras_each_have_a_row_and_the_one_not_answering_says_so() {
        for (name, size) in [("home-two-cameras-dark", (1280.0, 800.0)), ("narrow-home-two-cameras-dark", (390.0, 844.0))] {
            let (_, setup) = SCENES.iter().find(|(n, _)| *n == name).expect("the scene");
            let mut s = State::default();
            setup(&mut s);
            let mut rt = Runtime::new(s, view::view, size, Env::new(true, 2.0));
            rt.frame(0.0);
            for path in [crate::fixtures::PORCH_CAMERA, crate::fixtures::GARDEN_CAMERA] {
                assert!(rt.find(&format!("device-row-{path}")).is_some(), "{name}: {path} has a row");
            }
            let nodes: Vec<serde_json::Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
            assert!(
                nodes.iter().any(|n| n["t"] == "Cameras: 1 of 2 devices is not answering. Open integrations"),
                "{name}: Home says one camera is not answering"
            );
            assert!(nodes.iter().any(|n| n["t"] == "Unavailable"), "{name}: the garden camera says it is unavailable");
        }
    }

    #[test]
    fn a_token_the_hub_refuses_routines_to_is_offered_nothing_it_cannot_do() {
        // A guest: the hub refuses to list routines and scenes. Routines says why, once, and
        // offers no new routine or scene, no "loading", and no "none yet" it can't know.
        let guest = || {
            let mut s = State::new(Some(ConnectionConfig::default()), None);
            let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
            s.flows.clear();
            s.scenes.clear();
            s.section = crate::state::Section::Routines;
            let _ = update(
                &mut s,
                Msg::RequestRefused {
                    path: crate::protocol::FLOW_MANAGEMENT_PATH.to_owned(),
                    message: "Your access does not allow that.".to_owned(),
                },
            );
            s
        };
        for tab in [crate::state::RoutinesTab::Routines, crate::state::RoutinesTab::Scenes] {
            let mut s = guest();
            s.routines_tab = tab;
            let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
            rt.frame(0.0);
            let nodes: Vec<serde_json::Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
            let says = |t: &str| nodes.iter().any(|n| n["t"] == t);
            assert!(says("This access token can't see or change routines. Ask the person who runs the hub."), "{tab:?}");
            for absent in ["New routine", "New scene", "No routines yet", "No scenes yet", "Loading from your hub"] {
                assert!(!says(absent), "{tab:?}: a guest is shown {absent:?}");
            }
        }
        let mut s = guest();
        let _ = update(&mut s, Msg::OpenNewRoutine);
        assert!(!s.routine_builder.open, "the routine builder opens for a token that can't save");
    }

    #[test]
    fn a_token_that_cannot_read_integrations_is_not_told_there_are_none() {
        // A guest: the hub keeps its integrations to the hub's own token, so an empty list says
        // nothing about the hub; the reason Add is unavailable is all the page says.
        let mut s = State::new(Some(ConnectionConfig::default()), None);
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(empty_snapshot())));
        s.values.clear();
        s.section = crate::state::Section::System;
        s.manage.unavailable = Some(crate::manage::ROOT_ONLY.to_owned());
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let nodes: Vec<serde_json::Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
        let says = |t: &str| nodes.iter().any(|n| n["t"] == t);
        assert!(says(crate::manage::ROOT_ONLY));
        assert!(!says("No integrations yet") && !says("Add one to bring in lights, locks and sensors."));
    }

    #[test]
    fn a_routine_row_tells_a_screen_reader_what_it_does_and_which_routine_runs() {
        // The summary under a routine's name was drawn but not read out, and every row's Run
        // now was the same "Run now".
        let (_, setup) = all_scenes().iter().find(|(n, _)| *n == "routines-list-dark").expect("scene");
        let mut s = State::default();
        setup(&mut s);
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let nodes: Vec<serde_json::Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
        let edit = nodes
            .iter()
            .find(|n| n["k"] == "button" && n["t"] == "Edit Patio lights at sunset")
            .expect("the routine's Edit button");
        let described = edit.get("d").and_then(|d| d.as_str()).unwrap_or_default();
        assert!(described.to_lowercase().contains("sunset"), "{edit}");
        let runs: Vec<&str> = nodes.iter().filter_map(|n| n["t"].as_str()).filter(|t| t.starts_with("Run ")).collect();
        assert!(runs.contains(&"Run Patio lights at sunset now"), "{runs:?}");
        assert!(!runs.contains(&"Run now"), "{runs:?}");
    }

    #[test]
    fn keyboard_enter_and_space_press_and_escape_closes_sheets_and_confirms() {
        use rune::{Key, KeyEvent, Mods};
        let press = |rt: &mut Runtime<State>, key: Key| {
            rt.key(KeyEvent { key, mods: Mods::default() });
            rt.frame(1.0 / 60.0);
        };
        let focus_on = |rt: &mut Runtime<State>, key: &str| {
            for _ in 0..200 {
                if rt.presented_focus_key() == Some(key) {
                    return;
                }
                rt.key(KeyEvent { key: Key::Tab, mods: Mods::default() });
                rt.frame(1.0 / 60.0);
            }
            panic!("Tab never reaches {key}");
        };
        let mut rt = make_runtime(true);
        // Enter on a rail tab opens its section; Space on another does too.
        focus_on(&mut rt, "nav-routines");
        press(&mut rt, Key::Enter);
        assert_eq!(rt.state.section, crate::state::Section::Routines, "Enter on Routines");
        focus_on(&mut rt, "nav-home");
        press(&mut rt, Key::Text(" ".into()));
        assert_eq!(rt.state.section, crate::state::Section::Home, "Space on Home");

        // Escape closes the routine builder.
        rt.state.section = crate::state::Section::Routines;
        let _ = update(&mut rt.state, Msg::OpenNewRoutine);
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        assert!(rt.state.routine_builder.open);
        press(&mut rt, Key::Escape);
        assert!(!rt.state.routine_builder.open, "Escape leaves the routine builder open");

        // Escape takes back a room's first Remove press.
        rt.state.section = crate::state::Section::System;
        rt.state.system_tab = crate::state::SystemTab::Rooms;
        rt.state.rooms.layout.home.rooms.push(wrath_routines::rooms::LayoutRoom { id: "den".into(), name: "Den".into() });
        rt.state.rooms.layout.hub_rooms = true;
        rt.state.refresh_room_index();
        let _ = update(&mut rt.state, Msg::Rooms(crate::rooms::RoomsMsg::ArmRemove("den".into())));
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        assert!(rt.state.rooms.settings.operation.remove_target().is_some());
        press(&mut rt, Key::Escape);
        assert!(rt.state.rooms.settings.operation.remove_target().is_none(), "Escape leaves a room's remove confirm open");

        // Escape leaves a room's new name unsaved.
        let _ = update(&mut rt.state, Msg::Rooms(crate::rooms::RoomsMsg::StartRenameRoom("den".into())));
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        assert!(rt.state.rooms.settings.operation.editing().is_some());
        press(&mut rt, Key::Escape);
        assert!(rt.state.rooms.settings.operation.editing().is_none(), "Escape leaves a room's rename open");

        // Escape sends nothing from a lock's confirm.
        rt.state.section = crate::state::Section::Home;
        rt.state.selected_room = None;
        let lock = rt
            .state
            .things
            .iter()
            .find(|t| t.schemas_accepted.iter().any(|s| s.starts_with("lock")))
            .map(|t| t.primary_path.clone())
            .expect("the demo home has a lock");
        let _ = update(&mut rt.state, Msg::ArmLockConfirm { path: lock.clone(), locked: false });
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        assert!(rt.state.lock_confirm.is_some(), "the lock's confirm opens");
        press(&mut rt, Key::Escape);
        assert!(rt.state.lock_confirm.is_none(), "Escape leaves a lock's confirm open");
    }

    #[test]
    fn a_routine_can_be_opened_from_the_accessibility_tree() {
        // The row was a button holding Run now and its switch, and a button inside a button is
        // left out, so a screen reader (and the web check) could not open a routine to edit it.
        let (_, setup) = all_scenes().iter().find(|(n, _)| *n == "routines-list-dark").expect("scene");
        let mut s = State::default();
        setup(&mut s);
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let nodes: Vec<serde_json::Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
        let edit = nodes
            .iter()
            .find(|n| n["k"] == "button" && n["t"] == "Edit Patio lights at sunset")
            .expect("the routine's Edit button is in the accessibility tree");
        let [x, y, w, h] = serde_json::from_value::<[f32; 4]>(edit["r"].clone()).expect("its place");
        rt.pointer_down(x + w / 2.0, y + h / 2.0);
        rt.pointer_up(x + w / 2.0, y + h / 2.0);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.routine_builder.editing_id.as_deref(), Some("flow-patio-sunset"));
    }

    #[test]
    fn disarm_cant_be_pressed_again_while_its_confirm_is_open() {
        use crate::devices::command::{ArmMode, DeviceAction};
        use crate::devices::ui::DeviceMsg;
        const ALARM: &str = "/home/hallway/alarm";
        let mut s = State::default();
        let _ = update(&mut s, Msg::Device(DeviceMsg::Run { path: ALARM.to_owned(), action: DeviceAction::AlarmArm(ArmMode::Away) }));
        let mut rt = Runtime::new(s, view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let key = format!("alarm-disarm-{ALARM}");
        // The accessibility tree, which says whether a button can be pressed.
        let disabled = |rt: &Runtime<State>| {
            let nodes: Vec<serde_json::Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
            let button = nodes
                .iter()
                .find(|n| n["k"] == "button" && n["t"] == "Disarm")
                .expect("the Disarm button");
            button.get("dis") == Some(&serde_json::Value::Bool(true))
        };
        assert!(!disabled(&rt), "Disarm can be pressed");
        let (x, y) = rt.find(&key).expect("Disarm shows while armed");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.devices.confirm.is_some(), "the first press opens the confirm");
        assert!(disabled(&rt), "Disarm waits for the confirm's answer");
    }

    #[test]
    fn valve_control_requires_two_step_confirm_and_escape_cancels() {
        use rune::{Key, KeyEvent, Mods};
        const VALVE: &str = "/home/garden/front-lawn";
        let s = State::default();
        let mut rt = Runtime::new(s, view::view, (1280.0, 900.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let run_key = format!("valve-run-{VALVE}");
        let (x, y) = rt.find(&run_key).expect("valve run button renders");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.devices.confirm.is_some(), "first press opens the confirm strip");
        assert!(rt.find(&format!("device-confirm-{VALVE}")).is_some(), "confirm strip renders");
        assert_eq!(
            rt.state.latest_value(VALVE, "valve@1").unwrap()["active"],
            serde_json::json!(false),
            "nothing sent before confirm"
        );

        // Escape cancels without sending.
        rt.key(KeyEvent { key: Key::Escape, mods: Mods::default() });
        rt.frame(2.0 / 60.0);
        assert!(rt.state.devices.confirm.is_none(), "Escape closes valve confirm");
        assert_eq!(
            rt.state.latest_value(VALVE, "valve@1").unwrap()["active"],
            serde_json::json!(false)
        );

        // Press again and confirm: now the valve runs.
        let (x, y) = rt.find(&run_key).expect("valve run button active again");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(2.0 / 60.0);
        let (cx, cy) = rt
            .find(&format!("device-confirm-yes-{VALVE}"))
            .expect("confirm yes button renders");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(3.0 / 60.0);
        assert_eq!(
            rt.state.latest_value(VALVE, "valve@1").unwrap()["active"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn standalone_number_and_select_traits_render_polished_controls_on_home() {
        use crate::protocol::{ThingId, ThingRecord};
        let mut s = State::default();
        s.things.push(ThingRecord {
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-00000000bbb1".to_owned(),
                generation: 1,
            },
            primary_path: "/esphome/floor-target".to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["number@1".to_owned()],
            schemas_accepted: vec!["number@1".to_owned()],
            owner: Some("/adapters/esphome".to_owned()),
            created_at: "2026-12-07T12:00:00Z".to_owned(),
            mount_timestamps: std::collections::BTreeMap::new(),
        });
        s.values.insert(
            ("/esphome/floor-target".to_owned(), "number@1".to_owned()),
            serde_json::json!({ "value": 21.5, "min": 5.0, "max": 30.0, "step": 0.5, "unit": "°C" }),
        );
        s.things.push(ThingRecord {
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-00000000bbb2".to_owned(),
                generation: 1,
            },
            primary_path: "/esphome/lamp-preset".to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["select@1".to_owned()],
            schemas_accepted: vec!["select@1".to_owned()],
            owner: Some("/adapters/esphome".to_owned()),
            created_at: "2026-12-07T12:00:00Z".to_owned(),
            mount_timestamps: std::collections::BTreeMap::new(),
        });
        s.values.insert(
            ("/esphome/lamp-preset".to_owned(), "select@1".to_owned()),
            serde_json::json!({ "option": "eco", "options": ["eco", "comfort", "boost"] }),
        );
        s.refresh_room_index();
        let mut rt = Runtime::new(s, view::view, (1280.0, 900.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("number-/esphome/floor-target").is_some(), "number@1 stepper renders");
        assert!(rt.find("choice-/esphome/lamp-preset").is_some(), "select@1 segmented control renders");
    }

    #[test]
    fn the_room_sheet_closes_when_the_window_widens_and_stays_closed_when_it_narrows() {
        let s = State::default();
        let mut rt = Runtime::new(s, view::view, (390.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let (x, y) = rt.find("room-picker-btn").expect("the title opens the rooms");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.find("picker-room-Kitchen").is_some(), "the sheet is open");

        rt.set_viewport((1280.0, 800.0), 2.0);
        rt.frame(2.0 / 60.0);
        rt.frame(3.0 / 60.0);
        assert!(!rt.state.room_picker_open, "a wide window has the rail, not the sheet");

        rt.set_viewport((390.0, 800.0), 2.0);
        rt.frame(4.0 / 60.0);
        rt.frame(5.0 / 60.0);
        assert!(rt.find("picker-room-Kitchen").is_none(), "the sheet doesn't come back by itself");
    }
}
