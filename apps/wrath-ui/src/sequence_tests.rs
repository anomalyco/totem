//! Sequences a person does on the demo home, driven through the same messages a press sends:
//! two device details at once, searching while a picker is open, an empty name, a move while
//! the hub is offline, switching rooms while a move is pending, a narrow window with a sheet
//! open.

use rune::TextEdit;

use crate::devices::demo::paths;
use crate::devices::ui::DeviceMsg;
use crate::rooms::RoomsMsg;
use crate::state::{Msg, Section, State, update};

fn demo() -> State {
    let mut s = State::default();
    s.approvals.clear();
    s.section = Section::Home;
    s
}

fn rooms(s: &mut State, msg: RoomsMsg) -> Vec<crate::state::Effect> {
    update(s, Msg::Rooms(msg))
}

fn expand(s: &mut State, path: &str) {
    let _ = update(s, Msg::Device(DeviceMsg::ToggleExpanded(path.to_owned())));
}

fn offline() -> State {
    let mut s = State { connection: crate::state::SessionState::connecting(), ..demo() };
    let _ = update(&mut s, Msg::TransportOffline(crate::hub_error::HubError::Unreachable));
    s
}

#[test]
fn moving_or_renaming_a_device_while_the_hub_is_offline_is_refused_on_its_row() {
    let mut s = offline();
    let before = s.room_label_of(paths::FLOOR_LAMP);
    let effects = rooms(
        &mut s,
        RoomsMsg::Move { path: paths::FLOOR_LAMP.to_owned(), room: Some("bedroom".to_owned()) },
    );
    assert!(effects.is_empty(), "nothing is sent to a hub that can't be reached: {effects:?}");
    assert!(s.rooms.pending.is_empty(), "the row never shows a move that can't happen");
    assert_eq!(s.room_label_of(paths::FLOOR_LAMP), before);
    let said = s.devices.failures.get(paths::FLOOR_LAMP).cloned().unwrap_or_default();
    assert!(said.contains("offline"), "the row says why: {said:?}");

    rooms(&mut s, RoomsMsg::StartRenameDevice(paths::FLOOR_LAMP.to_owned()));
    s.rooms.rename_text = TextEdit::new("Reading lamp");
    let effects = rooms(&mut s, RoomsMsg::SubmitRenameDevice);
    assert!(effects.is_empty(), "{effects:?}");
    assert!(
        s.rooms.rename.as_ref().is_none_or(|r| !r.saving()),
        "a field waiting on a hub that can't answer could never be left"
    );
    assert_eq!(s.device_name(paths::FLOOR_LAMP), "Floor Lamp");
    let said = s.devices.failures.get(paths::FLOOR_LAMP).cloned().unwrap_or_default();
    assert!(said.contains("kept its name") && said.contains("offline"), "{said:?}");
}

#[test]
fn closing_a_device_closes_its_room_picker_and_name_field() {
    let mut s = demo();
    expand(&mut s, paths::FLOOR_LAMP);
    expand(&mut s, paths::TV);
    rooms(&mut s, RoomsMsg::TogglePicker(paths::FLOOR_LAMP.to_owned()));
    rooms(&mut s, RoomsMsg::StartRenameDevice(paths::TV.to_owned()));
    // Closing the other device leaves this one's picker alone.
    expand(&mut s, paths::TV);
    assert!(s.rooms.rename.is_none(), "the closed device's name field closes with it");
    assert_eq!(s.rooms.picker.as_ref().map(|p| p.path.as_str()), Some(paths::FLOOR_LAMP));
    expand(&mut s, paths::FLOOR_LAMP);
    assert!(s.rooms.picker.is_none(), "opening the lamp again starts closed, not mid-choice");
}

/// Renders the snapshot scene `name` at the size `wrath-ui-snap` uses.
fn render_scene(name: &str) -> rune::Runtime<State> {
    let (_, dark, (w, h)) = crate::snapshot_plan().into_iter().find(|(n, ..)| *n == name).expect("a scene");
    let (_, setup) = crate::all_scenes().iter().find(|(n, _)| *n == name).expect("its setup");
    let mut s = State::default();
    setup(&mut s);
    let mut rt = rune::Runtime::new(s, crate::view::view, (w as f32, h as f32), rune::Env::new(dark, 2.0));
    rt.frame(0.0);
    rt.invalidate();
    rt.frame(1.0 / 60.0);
    rt
}

#[test]
fn home_thermostat_only_offers_controls_for_reported_setpoints() {
    let mut rt = render_scene("devices-living-thermostat-dark");
    let path = "/home/living/thermostat";
    let target = format!("thermo-target-{path}-inc");
    assert!(rt.find(&target).is_some());
    for (report, range) in [
        (serde_json::json!({"target_mode": 0, "target_temp": 20.0}), false),
        (serde_json::json!({"mode": "off", "target_celsius": 20.0}), false),
        (serde_json::json!({"mode": "auto", "heat_celsius": 19.0, "cool_celsius": 24.0}), true),
        (serde_json::json!({"heat_celsius": 19.0, "cool_celsius": 24.0}), true),
    ] {
        rt.state.values.insert((path.into(), "thermostat@1".into()), report.clone());
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        assert!(rt.find(&target).is_none(), "{report}");
        assert!(rt.presented(&format!("thermo-readout-{path}")).is_some(), "{report}");
        for side in ["heat", "cool"] {
            assert_eq!(rt.find(&format!("thermo-{side}-{path}-inc")).is_some(), range, "{report}");
        }
    }
}

#[test]
fn a_phone_can_switch_homes_from_settings() {
    let mut rt = render_scene("narrow-home-dark");
    let (sx, sy) = rt.find("bottom-nav-settings").expect("settings tab");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(1.0 / 60.0);
    let (x, y) = rt.find("home-switcher-btn").expect("switch home in Settings");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.home_switcher_open);
    for key in ["home-switcher-body", "home-switcher-add-btn", "home-switcher-connect"] {
        let [x, _, width, _] = rt.presented(key).unwrap_or_else(|| panic!("missing {key}")).0;
        assert!(width > 0.0 && x >= 16.0 && x + width <= 374.0, "{key}: x={x}, width={width}");
    }
}

#[test]
fn phone_grid_keeps_the_summary_on_one_line_and_the_thermostat_name_visible() {
    let mut rt = render_scene("devices-narrow-grid-dark");
    for width in [360.0, 390.0] {
        rt.set_viewport((width, 844.0), 2.0);
        rt.frame(2.0 / 60.0);
        rt.settle_all();
        rt.frame(3.0 / 60.0);
        let summary = rt.presented("home-summary-lights").unwrap().0;
        let notice = rt.presented("home-integration-notice").unwrap().0;
        assert_eq!(summary[1], notice[1], "summary wrapped at {width}");
        let name = rt.state.device_name(paths::UPSTAIRS);
        let elements = rt.elements();
        let title = elements.iter().find(|e| e.text.as_deref() == Some(&name)).unwrap();
        assert!(!title.text_cut, "thermostat title truncated at {width}");
    }
}

#[test]
fn expanded_phone_controls_share_one_column() {
    for (scene, controls) in [
        ("devices-narrow-den-light", vec![
            ("dimmer", paths::FLOOR_LAMP),
            ("light-white", paths::FLOOR_LAMP),
            ("media-transport", paths::TV),
            ("media-volume", paths::TV),
        ]),
        ("devices-narrow-bedroom-dark", vec![
            ("thermo-mode", paths::UPSTAIRS),
            ("thermo-heat", paths::UPSTAIRS),
            ("thermo-cool", paths::UPSTAIRS),
            ("history-range", paths::UPSTAIRS),
        ]),
    ] {
        let mut rt = render_scene(scene);
        for width in [360.0, 390.0, 430.0] {
            rt.set_viewport((width, 844.0), 2.0);
            rt.frame(2.0 / 60.0);
            rt.settle_all();
            rt.frame(3.0 / 60.0);
            for (kind, path) in &controls {
                let key = format!("{kind}-{path}");
                let [x, _, w, h] = rt.presented(&key).unwrap_or_else(|| panic!("missing {key}")).0;
                assert_eq!((x, x + w, h), (108.0, width - 30.0, 44.0), "{key} at {width}");
            }
        }
    }
}

#[test]
fn dimmer_knob_tracks_the_level_between_its_end_stops() {
    let mut rt = render_scene("devices-narrow-den-light");
    let path = paths::FLOOR_LAMP;
    for level in [0.0_f32, 0.6, 1.0] {
        rt.state.values.insert((path.into(), "brightness@1".into()), serde_json::json!({ "level": level }));
        rt.invalidate();
        rt.frame(2.0 / 60.0);
        rt.settle_all();
        rt.frame(3.0 / 60.0);
        let [x, _, width, _] = rt.presented(&format!("dimmer-{path}")).unwrap().0;
        let [left, _, w, h] = rt.presented(&format!("dimmer-handle-{path}")).unwrap().0;
        assert_eq!((w, h), (18.0, 24.0));
        let centre = left + w / 2.0 - x;
        assert!((centre - (width * level).clamp(12.0, width - 12.0)).abs() <= 0.5, "{level}: {centre} of {width}");
    }
}

#[test]
fn phone_controls_have_room_for_a_finger() {
    for (scene, keys) in [
        ("narrow-connect-light", &["connect-command-copy", "connect-address", "connect-token", "connect-submit", "connect-demo"][..]),
        ("devices-narrow-den-light", &[
            "device-more-/home/den/floor-lamp",
            "light-white-/home/den/floor-lamp-daylight",
            "light-color-wheel-/home/den/floor-lamp",
        ][..]),
        ("devices-narrow-bedroom-dark", &["fan-speed-/home/bedroom/ceiling-fan-off"]),
        ("routine-sunrise-thermostat-dark", &["builder-trigger-Sunrise", "routine-sunset-steps-inc"]),
        ("scenes-update-confirm-dark", &["scene-entry-toggle-0"]),
    ] {
        let mut rt = render_scene(scene);
        if scene == "devices-narrow-bedroom-dark" {
            rt.state.devices.expanded.insert("/home/bedroom/ceiling-fan".to_owned());
            rt.invalidate();
        }
        rt.set_viewport((390.0, 844.0), 2.0);
        rt.frame(2.0 / 60.0);
        rt.frame(3.0 / 60.0);
        for key in keys {
            let [x, _, w, h] = rt.presented(key).unwrap_or_else(|| panic!("missing {key}")).0;
            assert!(w >= 44.0 && h >= 44.0 && x >= 14.0 && x + w <= 376.0, "{key}: x={x}, size={w}x{h}");
        }
    }
}

#[test]
fn phone_activity_replaces_the_list_and_close_returns_to_it() {
    for width in [360.0, 390.0] {
        let mut rt = render_scene("narrow-activity-dark");
        rt.set_viewport((width, 844.0), 2.0);
        rt.frame(2.0 / 60.0);
        let id = rt.state.filtered_events()[0].id.clone();
        let (x, y) = rt.find(&format!("tl-row-{id}")).expect("first event");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(3.0 / 60.0);
        assert!(rt.find("timeline-list").is_none());
        let [x, _, w, _] = rt.presented("trace-inspector").expect("event details").0;
        assert_eq!((x, w), (0.0, width));
        let [x, y, w, h] = rt.presented("why-close").expect("close button").0;
        assert!(x >= 0.0 && x + w <= width && w >= 44.0 && h >= 44.0);
        rt.pointer_down(x + w / 2.0, y + h / 2.0);
        rt.pointer_up(x + w / 2.0, y + h / 2.0);
        rt.frame(4.0 / 60.0);
        assert!(rt.state.selected_event_id.is_none());
        assert!(rt.find("timeline-list").is_some());
    }
}

#[test]
fn phone_filters_and_settings_fit_the_minimum_window() {
    use crate::devices::format::TempUnit;
    use crate::state::EventFilter;

    let check = |scene: &str, keys: Vec<String>| {
        let mut rt = render_scene(scene);
        rt.set_viewport((360.0, 844.0), 2.0);
        rt.frame(2.0 / 60.0);
        for key in keys {
            let [x, _, w, h] = rt.presented(&key).unwrap_or_else(|| panic!("missing {key}")).0;
            assert!(x >= 0.0 && x + w <= 360.0 && w >= 44.0 && h >= 44.0, "{key}: x={x}, size={w}x{h}");
        }
    };
    check("narrow-activity-dark", EventFilter::ALL.into_iter()
        .map(|f| format!("tl-filter-{}", f.label())).collect());
    check("narrow-settings-dark", TempUnit::ALL.into_iter()
        .map(|unit| format!("temp-unit-{}", unit.key()))
        .chain(["theme-toggle-dark".into(), "theme-toggle-light".into(), "home-switcher-btn".into()]).collect());
    check("narrow-integrations-picker-dark", vec!["picker-back".into()]);
}

#[test]
fn connect_reserves_scroll_space_only_for_the_covered_part_of_the_window() {
    let mut rt = render_scene("narrow-connect-light");
    rt.state.connect.visible_height = Some(440.0);
    rt.invalidate();
    for height in [844.0, 440.0] {
        rt.set_viewport((390.0, height), 2.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
        let [_, top, _, _] = rt.presented("connect-scroll").unwrap().0;
        assert!(rt.presented("connect-form").unwrap().0[1] >= top);
        let inset = rt.presented("connect-bottom-inset").unwrap().0;
        assert_eq!(inset[3], height - 440.0 + 48.0);
        let demo = rt.presented("connect-demo").unwrap().0;
        assert!(demo[1] + demo[3] <= inset[1] + 0.5);
    }
}

#[test]
fn phone_developer_rows_leave_room_for_identifiers() {
    use crate::state::{DevPanel, SystemTab};

    for (panel, fields) in [
        (DevPanel::Parts, &["/adapters/homekit-controller", "Local network only"][..]),
        (DevPanel::Paths, &[
            paths::ALARM,
            "security_system@1, alarm.event@1, security_system.request@1, alarm.control@1",
            "/adapters/alarm",
        ]),
        (DevPanel::Grants, &["/principals/home-agent", "/home/entry/front-lock"]),
    ] {
        let mut s = demo();
        s.section = Section::System;
        s.system_tab = SystemTab::Developer;
        let _ = update(&mut s, Msg::ToggleDevPanel(panel));
        let mut rt = rune::Runtime::new(s, crate::view::view, (390.0, 844.0), rune::Env::new(true, 2.0));
        rt.frame(0.0);
        let elements = rt.elements();
        let value = |label: &str| {
            let rect = elements.iter().find(|e| e.text.as_deref() == Some(label))
                .unwrap_or_else(|| panic!("missing {label}")).rect;
            assert!(rect[2] >= 180.0 && rect[0] + rect[2] <= 376.0, "{label}: {rect:?}");
            rect
        };
        for pair in fields.windows(2) {
            let first = value(pair[0]);
            assert!(value(pair[1])[1] >= first[1] + first[3], "{} should follow {}", pair[1], pair[0]);
        }
    }
}

#[test]
fn the_lock_confirm_scene_shows_the_confirm_on_screen() {
    // home-lock-confirm-dark showed Home with the lock's confirm below the fold.
    let rt = render_scene("home-lock-confirm-dark");
    let (_, y) = rt.find("lock-confirm-yes-/home/entry/front-lock").expect("the confirm renders");
    assert!(y < 800.0, "the confirm is in the window, at y = {y}");
}

#[test]
fn every_narrow_page_lines_up_with_its_header() {
    // narrow-settings-dark, narrow-routines-light and narrow-approvals-light set their content
    // 28 points in under a header 14 points in; narrow-activity-dark 12.
    let mut wrong = Vec::new();
    for name in [
        "narrow-home-dark",
        "narrow-settings-dark",
        "narrow-integrations-list-dark",
        "narrow-routines-light",
        "narrow-approvals-light",
        "narrow-activity-dark",
    ] {
        let rt = render_scene(name);
        let elements = rt.elements();
        let rect = |key: &str| elements.iter().find(|e| e.key.as_deref() == Some(key)).map(|e| e.rect);
        let header = rect("workspace-header").expect("a header");
        let nav = rect("bottom-nav").map_or(f32::MAX, |r| r[1]);
        let window_w = 390.0;
        let left = elements
            .iter()
            // Home's integration notice reaches 10 points left so its hover background frames
            // the icon, which lines up with everything else.
            .filter(|e| e.key.as_deref() != Some("home-integration-notice"))
            .filter(|e| e.rect[2] > 0.0 && e.rect[2] < window_w - 1.0)
            .filter(|e| e.rect[1] >= header[1] + header[3] && e.rect[1] < nav)
            .map(|e| e.rect[0])
            .fold(f32::MAX, f32::min);
        if (left - 14.0).abs() > 0.5 {
            wrong.push(format!("{name}: content starts at {left}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn only_a_current_empty_routine_list_invites_setup() {
    let mut rt = render_scene("routines-list-dark");
    rt.state.flows.clear();
    rt.state.routines_status = None;
    rt.state.routines_live = false;
    rt.invalidate();
    rt.frame(2.0 / 60.0);
    assert!(rt.find("routines-empty").is_none());
    assert!(rt.elements().iter().any(|e| e.text.as_deref() == Some("Loading from your hub")));

    rt.state.routines_live = true;
    rt.invalidate();
    rt.frame(3.0 / 60.0);
    assert!(rt.find("routines-empty").is_some());

    rt.state.connection = offline().connection;
    rt.invalidate();
    rt.frame(4.0 / 60.0);
    assert!(rt.find("routines-empty").is_none());
    assert!(rt.elements().iter().any(|e| {
        e.text.as_deref() == Some("Routines will load when the hub is back online.")
    }));
}

#[test]
fn live_routines_show_feedback_without_a_source_heading_or_a_test_tab() {
    for name in ["routines-list-dark", "scenes-activate-confirm-dark"] {
        let rt = render_scene(name);
        assert!(rt.find("routines-status-text").is_some());
        assert!(rt.find("routines-live-affordance").is_none());
        assert!(rt.find("routines-tab-routines").is_some());
        assert!(rt.find("routines-tab-scenes").is_some());
        assert!(rt.find("routines-tab-dryrun").is_none());
        assert!(rt.find("dryrun-run-btn").is_none());
    }
    for name in ["test-report-dark", "test-empty-light"] {
        let rt = render_scene(name);
        assert!(rt.find("routine-builder-card").is_some());
        assert!(rt.find("dryrun-report").is_some());
        assert!(rt.find("dryrun-clear-btn").is_some());
    }
}

/// Words the app never shows a person; the hub's own names for what a person calls an
/// integration, an approval, a device or the hub.
fn internal_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '/' && c != '@' && c != '.' && c != '-' && c != '_')
        .filter(|word| !word.contains(['/', '@']) && !word.trim_matches('.').contains('.'))
        .map(|word| word.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|word| {
            let lower = word.to_ascii_lowercase();
            matches!(lower.as_str(), "adapter" | "adapters" | "grant" | "grants" | "bus")
                || matches!(*word, "Thing" | "Things")
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn no_scene_shows_the_hubs_internal_words() {
    let mut found = Vec::new();
    for (name, ..) in crate::snapshot_plan() {
        let rt = render_scene(name);
        for e in rt.elements() {
            for text in [e.text.as_deref(), e.label.as_deref()].into_iter().flatten() {
                let words = internal_words(text);
                if !words.is_empty() {
                    found.push(format!("{name}: {words:?} in {text:?}"));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn phone_scene_actions_fit_below_their_descriptions() {
    let rt = render_scene("narrow-scenes-dark");
    assert_eq!(rt.state.scene_activate_armed.as_deref(), Some("scene-away"));
    let rect = |key: &str| rt.presented(key).unwrap_or_else(|| panic!("missing {key}")).0;
    let nav = rect("bottom-nav");
    for (info, action) in [
        ("scene-row-text-scene-movie-night", "scene-activate-scene-movie-night"),
        ("scene-row-text-scene-away", "scene-activate-scene-away"),
        ("integration-scene-name-/home/living/scenes/reading", "integration-activate-/home/living/scenes/reading"),
    ] {
        let description = rect(info);
        let [x, y, w, h] = rect(action);
        assert!(y >= description[1] + description[3], "{action} must follow {info}");
        assert!(x >= 14.0 && x + w <= 376.0 && y + h <= nav[1] && h >= 36.0, "{action}: {:?}", rect(action));
    }
}

#[test]
fn every_scene_row_can_be_opened_and_activated_by_name_from_the_accessibility_tree() {
    // A scene row was a button holding its Activate button, and a button inside a button is
    // left out of the accessibility tree; every Activate was the same "Activate".
    let rt = render_scene("scenes-activate-confirm-dark");
    let nodes: Vec<serde_json::Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
    let buttons: Vec<&str> = nodes.iter().filter(|n| n["k"] == "button").filter_map(|n| n["t"].as_str()).collect();
    assert!(!rt.state.scenes.is_empty());
    for scene in &rt.state.scenes {
        assert!(buttons.contains(&format!("Open {}", scene.name).as_str()), "{}: {buttons:?}", scene.name);
        assert!(
            buttons.iter().any(|b| b.starts_with(['A', 'P']) && b.ends_with(&format!(" {}", scene.name))),
            "no Activate for {}: {buttons:?}",
            scene.name
        );
    }
    assert!(!buttons.contains(&"Activate"), "{buttons:?}");
}

#[test]
fn live_device_details_load_history_and_camera_only_on_open() {
    use crate::state::Effect;
    let mut s = State { connection: crate::state::SessionState::connecting(), ..demo() };
    let mut toggle = |path: &str| update(&mut s, Msg::Device(DeviceMsg::ToggleExpanded(path.to_owned())));
    assert!(matches!(toggle(paths::UPSTAIRS).as_slice(), [Effect::LoadStatistics { bucket: "1h", .. }]));
    assert!(toggle(paths::UPSTAIRS).is_empty());
    assert!(matches!(toggle(paths::DRIVEWAY).as_slice(), [Effect::LoadCameraSnapshot { .. }]));
    assert!(toggle(paths::DRIVEWAY).is_empty());
}

#[test]
fn maintenance_filters_the_home_and_disappears_when_healthy() {
    let mut s = demo();
    assert!(crate::devices::maintenance(&s).low > 0);
    let mut rt = rune::Runtime::new(demo(), crate::view::view, (390.0, 844.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    let (x, y) = rt.find("home-maintenance").expect("a phone offers a maintenance filter");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.maintenance_only);
    update(&mut s, Msg::ToggleMaintenance);
    assert!(s.grouped_things().iter().flat_map(|(_, things)| things).any(|t| t.primary_path == paths::SINK_LEAK));
    assert!(!s.grouped_things().iter().flat_map(|(_, things)| things).any(|t| t.primary_path == paths::TV));
    update(&mut s, Msg::ToggleMaintenance);
    s.things.retain(|t| t.primary_path == paths::SINK_LEAK);
    let battery = (paths::SINK_LEAK.to_owned(), "battery@1".to_owned());
    s.values.insert(battery.clone(), serde_json::json!({"level":20,"low":false}));
    assert_eq!(crate::devices::maintenance(&s).low, 1);
    s.values.insert(battery, serde_json::json!({"level":21}));
    assert!(crate::devices::maintenance(&s).names.is_empty());
    s.values.insert((paths::SINK_LEAK.to_owned(), "availability@1".to_owned()), serde_json::json!({"available":false}));
    assert_eq!(crate::devices::maintenance(&s).unavailable, 1);
}

#[test]
fn a_failed_camera_request_leaves_refresh_available() {
    let mut s = demo();
    crate::connected_demo_scene(&mut s, rune::ColorScheme::Dark);
    let path = paths::DRIVEWAY.to_owned();
    s.thing_search = TextEdit::new("Driveway");
    expand(&mut s, &path);
    let generation = s.snapshots[&path].generation;
    update(&mut s, Msg::CameraSnapshotLoaded { path: path.clone(), generation, image: None });
    let mut rt = rune::Runtime::new(s, crate::view::view, (390.0, 844.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    assert!(rt.elements().iter().any(|e| e.text.as_deref() == Some("Couldn't load the snapshot.")));
    let (x, y) = rt.find(&format!("camera-refresh-{path}")).expect("refresh");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.snapshots[&path].loading);
}

#[test]
fn newer_detail_requests_win_and_closing_drops_frames() {
    use crate::state::Effect;
    let mut s = State { connection: crate::state::SessionState::connecting(), ..demo() };
    let path = paths::DRIVEWAY.to_owned();
    expand(&mut s, &path);
    let effects = update(&mut s, Msg::RefreshCamera(path.clone()));
    let [Effect::LoadCameraSnapshot { generation, .. }] = effects.as_slice() else { panic!("refresh"); };
    let image = rune::ImageCache::new(std::sync::Arc::new(|| {})).rgba(1, 1, vec![255; 4]);
    image.wait().unwrap();
    update(&mut s, Msg::CameraSnapshotLoaded { path: path.clone(), generation: generation - 1, image: Some(image.clone()) });
    assert!(s.snapshots[&path].image.is_none());
    update(&mut s, Msg::CameraSnapshotLoaded { path: path.clone(), generation: *generation, image: Some(image) });
    s.thing_search = TextEdit::new("Driveway");
    s.connection = crate::state::SessionState::Demo;
    let mut rt = rune::Runtime::new(s, crate::view::view, (390.0, 844.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    assert!(rt.presented(&format!("camera-frame-{path}")).is_some());
    let loaded = format!("Loaded at {}", rt.state.clock_at_home_ms(rt.state.clock_ms));
    assert!(rt.elements().iter().any(|e| e.text.as_deref() == Some(loaded.as_str())));
    assert!(rt.presented(&format!("camera-refresh-{path}")).is_some());
    expand(&mut rt.state, &path);
    assert!(!rt.state.snapshots.contains_key(&path));
}

#[test]
fn history_switches_windows_discards_stale_answers_and_draws_counter_gaps() {
    use crate::state::Effect;
    let mut s = demo();
    crate::connected_demo_scene(&mut s, rune::ColorScheme::Dark);
    let path = paths::WASHER.to_owned();
    s.thing_search = TextEdit::new("Washer");
    expand(&mut s, &path);
    let effects = update(&mut s, Msg::SelectHistory { path: path.clone(), bucket: "1d" });
    let [Effect::LoadStatistics { generation, metric: Some("kwh"), .. }] = effects.as_slice() else { panic!("history") };
    update(&mut s, Msg::StatisticsFailed { path: path.clone(), generation: generation - 1 });
    let history = &s.statistics[&path];
    assert!(history.loading);
    let result = serde_json::from_value(serde_json::json!({
        "path":path, "device_id":history.device_id, "bucket":"1d","from":"2026-10-01T00:00:00Z",
        "series":[{"schema_name":"energy@1","metric":"kwh","buckets":[
            {"start":"2026-10-01T00:00:00Z","mean":101,"min":100,"max":102,"delta":2},
            {"start":"2026-10-03T00:00:00Z","mean":104,"min":102,"max":106,"delta":4}
        ]}]
    })).unwrap();
    update(&mut s, Msg::StatisticsLoaded { result, generation: *generation });
    let chart = s.statistics[&path].chart.as_ref().unwrap();
    assert_eq!(&chart.values[..3], &[Some(2.0), None, Some(4.0)]);
    assert_eq!(chart.total, Some(6.0));
    let effects = update(&mut s, Msg::SelectHistory { path: path.clone(), bucket: "1h" });
    let [Effect::LoadStatistics { generation, .. }] = effects.as_slice() else { panic!("refresh") };
    update(&mut s, Msg::StatisticsFailed { path: path.clone(), generation: *generation });
    assert_eq!(s.statistics[&path].chart.as_ref().unwrap().bucket, "1d");
    assert!(s.statistics[&path].failed);
    let mut rt = rune::Runtime::new(s, crate::view::view, (390.0, 844.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    for key in ["history-range-/home/laundry/washer-24h", "history-range-/home/laundry/washer-7d",
        "history-error-/home/laundry/washer", "history-retry-/home/laundry/washer",
        "history-chart-/home/laundry/washer"] {
        let [x, _, width, _] = rt.presented(key).unwrap_or_else(|| panic!("missing {key}")).0;
        assert!(x >= 0.0 && width > 0.0 && x + width <= 390.0);
    }
    let (x, y) = rt.find(&format!("history-retry-{path}")).expect("retry");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    let retry = &rt.state.statistics[&path];
    assert!(retry.loading && !retry.failed);
    assert_eq!(retry.bucket, "1h");
}

#[test]
fn optional_controls_follow_the_reported_capabilities() {
    let phone = |mut s: State, path: &str| {
        s.thing_search = TextEdit::new(s.device_name(path));
        expand(&mut s, path);
        let mut rt = rune::Runtime::new(s, crate::view::view, (390.0, 844.0), rune::Env::new(false, 2.0));
        rt.frame(0.0);
        rt
    };
    let t = paths::UPSTAIRS;
    let mut s = demo();
    let before = phone(demo(), t);
    assert!(before.presented(&format!("thermo-eco-{t}")).is_none());
    let report = s.values.get_mut(&(t.to_owned(), "thermostat@1".to_owned())).unwrap();
    report["eco"] = serde_json::json!(false);
    report["fan_timer_mode"] = serde_json::json!("off");
    let after = phone(s, t);
    for key in ["thermo-eco", "thermo-fan"] {
        assert!(after.presented(&format!("{key}-{t}")).is_some(), "{key}");
    }
    let player = phone(demo(), paths::SPEAKER);
    assert!(player.presented(&format!("media-mute-{}", paths::SPEAKER)).is_some());
}

#[test]
fn carbon_dioxide_history_selects_the_canonical_level() {
    let mut s = State { connection: crate::state::SessionState::connecting(), ..demo() };
    let path = paths::HALL_SENSOR.to_owned();
    s.values.retain(|(p, _), _| p != &path);
    s.values.insert((path.clone(), "co2@1".into()), serde_json::json!({"level": 800}));
    let effects = update(&mut s, Msg::Device(DeviceMsg::ToggleExpanded(path)));
    assert!(matches!(effects.as_slice(), [crate::state::Effect::LoadStatistics {metric: Some("level"), ..}]));
}

#[test]
fn sensor_history_keeps_means_and_extrema_and_drops_late_replies() {
    use crate::state::Effect;
    let mut s = State { connection: crate::state::SessionState::connecting(), ..demo() };
    let path = paths::HALL_SENSOR.to_owned();
    let effects = update(&mut s, Msg::Device(DeviceMsg::ToggleExpanded(path.clone())));
    let [Effect::LoadStatistics { generation, metric: Some("celsius"), .. }] = effects.as_slice() else { panic!("temperature") };
    let result = serde_json::from_value(serde_json::json!({
        "path":path, "device_id":s.statistics[&path].device_id, "bucket":"1h", "from":"2026-01-01T00:00:00Z",
        "series":[{"schema_name":"temperature@1","metric":"celsius","buckets":[
            {"start":"2026-01-01T03:00:00Z","mean":19.5,"min":18,"max":21}
        ]}]
    })).unwrap();
    let reply = Msg::StatisticsLoaded { generation: *generation, result };
    update(&mut s, reply.clone());
    let chart = s.statistics[&path].chart.as_ref().unwrap();
    assert_eq!(chart.values.len(), 24);
    assert_eq!(chart.values[3], Some(19.5));
    assert_eq!((chart.low, chart.high, chart.total), (18.0, 21.0, None));
    expand(&mut s, &path);
    update(&mut s, reply);
    assert!(!s.statistics.contains_key(&path));
}
