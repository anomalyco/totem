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
    let mut s = State { preview_mode: false, ..demo() };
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
        s.rooms.rename.as_ref().is_none_or(|r| !r.busy),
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

/// Renders the snapshot scene `name` at the size `totem-ui-snap` uses.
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
fn what_just_happened_on_routines_is_its_own_line_not_part_of_where_the_list_is_from() {
    // routines-list-dark read "From your hub  Warm the living room at 6:30 AM is off. ..." as
    // one run-on line; scenes-activate-confirm-dark the same.
    for name in ["routines-list-dark", "scenes-activate-confirm-dark"] {
        let rt = render_scene(name);
        let elements = rt.elements();
        let rect = |key: &str| elements.iter().find(|e| e.key.as_deref() == Some(key)).map(|e| e.rect);
        let source = rect("routines-live-affordance").expect("where the list is from");
        let status = rect("routines-status-text").expect("what just happened");
        assert!(
            status[1] >= source[1] + source[3] - 0.5,
            "{name}: the status {status:?} shares a line with {source:?}"
        );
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
            buttons.iter().any(|b| b.starts_with(|c: char| c == 'A' || c == 'P') && b.ends_with(&format!(" {}", scene.name))),
            "no Activate for {}: {buttons:?}",
            scene.name
        );
    }
    assert!(!buttons.contains(&"Activate"), "{buttons:?}");
}
