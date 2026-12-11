//! Headless snapshot scenes for rooms: the Room control on a device row, the picker, a new
//! room being typed, a refused move, Settings > Rooms, and the line Home shows while every
//! device is in no room.
//!
//! Each scene starts from the demo home, where rooms change in memory, and drives it only
//! through the messages a press sends. A refusal is played by feeding the hub's documented
//! error answer through the same message the transport delivers.

use rune::{ColorScheme, TextEdit};

use super::{RoomOp, RoomsMsg};
use crate::devices::demo::paths;
use crate::devices::ui::DeviceMsg;
use crate::manage::wire::failure_from;
use crate::state::{HomeLayout, Msg, Section, State, SystemTab, update};

/// Scene name, dark, window size and setup, like `devices::scenes::DeviceScene`.
pub type RoomScene = (&'static str, bool, (u32, u32), fn(&mut State));

const WIDE: (u32, u32) = (1280, 800);
const PHONE: (u32, u32) = (390, 844);

fn rooms(s: &mut State, msg: RoomsMsg) {
    let _ = update(s, Msg::Rooms(msg));
}

fn demo(s: &mut State, dark: bool) {
    *s = State::default();
    s.color_scheme = if dark { ColorScheme::Dark } else { ColorScheme::Light };
    s.approvals.clear();
}

fn home(s: &mut State, dark: bool, room: Option<&str>) {
    demo(s, dark);
    s.section = Section::Home;
    s.home_layout = HomeLayout::List;
    s.selected_room = room.and_then(|r| s.room_key_for(r));
}

fn settings(s: &mut State, dark: bool) {
    demo(s, dark);
    // An empty room the person made, shown like any other.
    s.rooms.settings.add = TextEdit::new("Attic");
    rooms(s, RoomsMsg::SubmitAdd);
    rooms(s, RoomsMsg::ToggleOpen("den".to_owned()));
    s.section = Section::System;
    s.system_tab = SystemTab::Rooms;
}

/// The Den with the floor lamp's details open: its Room and Name lines.
fn row_open(s: &mut State, dark: bool) {
    home(s, dark, Some("Den"));
    let _ = update(s, Msg::Device(DeviceMsg::ToggleExpanded(paths::FLOOR_LAMP.to_owned())));
}

fn picker(s: &mut State, dark: bool) {
    row_open(s, dark);
    rooms(s, RoomsMsg::TogglePicker(paths::FLOOR_LAMP.to_owned()));
}

fn typing(s: &mut State, dark: bool) {
    picker(s, dark);
    rooms(s, RoomsMsg::StartNewRoom);
    s.rooms.new_room = TextEdit::new("Reading nook");
}

/// A device in no room, in the No room section, with its picker open.
fn no_room_picker(s: &mut State, dark: bool) {
    home(s, dark, Some("No room"));
    let _ = update(s, Msg::Device(DeviceMsg::ToggleExpanded(paths::PORCH_PLUG.to_owned())));
    rooms(s, RoomsMsg::TogglePicker(paths::PORCH_PLUG.to_owned()));
}

/// The hub turned the move down: the lamp is back in the Den with the reason on its row.
fn refused(s: &mut State, dark: bool) {
    row_open(s, dark);
    s.rooms.pending.insert(paths::FLOOR_LAMP.to_owned(), Some("bedroom".to_owned()));
    let failure = failure_from(
        500,
        r#"{"error":{"code":"internal","message":"The hub could not save the change."}}"#,
        String::new,
    );
    rooms(s, RoomsMsg::Answer { serial: 0, op: RoomOp::Move(paths::FLOOR_LAMP.to_owned()), result: Err(failure) });
}

/// A guest's access token: the hub refuses room changes, so the controls are not offered.
fn not_allowed(s: &mut State, dark: bool) {
    row_open(s, dark);
    s.rooms.pending.insert(paths::FLOOR_LAMP.to_owned(), Some("bedroom".to_owned()));
    let failure = failure_from(
        403,
        r#"{"error":{"code":"not_allowed","message":"Guests can't change rooms."}}"#,
        String::new,
    );
    rooms(s, RoomsMsg::Answer { serial: 0, op: RoomOp::Move(paths::FLOOR_LAMP.to_owned()), result: Err(failure) });
}

fn renaming(s: &mut State, dark: bool) {
    row_open(s, dark);
    rooms(s, RoomsMsg::StartRenameDevice(paths::FLOOR_LAMP.to_owned()));
    s.rooms.rename_text = TextEdit::new("Reading lamp");
}

fn renamed(s: &mut State, dark: bool) {
    renaming(s, dark);
    rooms(s, RoomsMsg::SubmitRenameDevice);
}

fn settings_rename(s: &mut State, dark: bool) {
    settings(s, dark);
    rooms(s, RoomsMsg::StartRenameRoom("living".to_owned()));
    s.rooms.settings.edit = TextEdit::new("Living room");
}

fn settings_rename_error(s: &mut State, dark: bool) {
    settings(s, dark);
    rooms(s, RoomsMsg::StartRenameRoom("living".to_owned()));
    s.rooms.settings.edit = TextEdit::new("Kitchen");
    rooms(s, RoomsMsg::SubmitRenameRoom);
}

fn settings_remove(s: &mut State, dark: bool) {
    settings(s, dark);
    rooms(s, RoomsMsg::ArmRemove("den".to_owned()));
}

/// Every device in no room: Home leads into Settings > Rooms with one line.
fn all_unplaced(s: &mut State, dark: bool) {
    demo(s, dark);
    s.section = Section::Home;
    s.home_layout = HomeLayout::Grid;
    let paths: Vec<String> = s.things.iter().map(|t| t.primary_path.clone()).collect();
    for path in paths {
        s.rooms.layout.home.device_rooms.insert(path, None);
    }
    s.refresh_room_index();
}

/// A room the person made, holding one device whose details are open, beside a device in no
/// room, on the grid: every card the same width.
fn one_room_grid(s: &mut State, dark: bool) {
    demo(s, dark);
    s.section = Section::Home;
    s.home_layout = HomeLayout::Grid;
    s.rooms.settings.add = TextEdit::new("Study");
    rooms(s, RoomsMsg::SubmitAdd);
    let study = s.rooms.layout.home.rooms.iter().find(|r| r.name == "Study").map(|r| r.id.clone());
    let paths: Vec<String> = s.things.iter().map(|t| t.primary_path.clone()).collect();
    for path in paths {
        let room = (path == paths::GUEST_MODE).then(|| study.clone()).flatten();
        s.rooms.layout.home.device_rooms.insert(path, room);
    }
    s.refresh_room_index();
    let _ = update(s, Msg::Device(DeviceMsg::ToggleExpanded(paths::GUEST_MODE.to_owned())));
}

/// Every rooms scene.
/// Rooms and devices named in many languages, the way people name them: Arabic (written right
/// to left, and still at the left of its row), Chinese, accents, an apostrophe, an emoji, a
/// 40-character name, and two devices called Lamp in different rooms.
fn every_language(s: &mut State, dark: bool) {
    demo(s, dark);
    s.home_layout = HomeLayout::Grid;
    for (id, name) in [("living", "غرفة المعيشة"), ("kitchen", "客厅"), ("den", "Salle à manger"), ("porch", "🎮 Game room")] {
        rooms(s, RoomsMsg::StartRenameRoom(id.to_owned()));
        s.rooms.settings.edit = TextEdit::new(name);
        rooms(s, RoomsMsg::SubmitRenameRoom);
    }
    for (path, name) in [
        (paths::FLOOR_LAMP, "Jo's lamp"),
        (paths::TV, "Télé du salon"),
        (paths::FAN, "Lamp"),
        (paths::PATIO_LIGHTS, "Lamp"),
        (paths::DRYER, "Reading lamp by the big window upstairs!"),
        (paths::PORCH_PLUG, "Night light 🌙"),
    ] {
        rooms(s, RoomsMsg::StartRenameDevice(path.to_owned()));
        s.rooms.rename_text = TextEdit::new(name);
        rooms(s, RoomsMsg::SubmitRenameDevice);
    }
}

pub const SCENES: &[RoomScene] = &[
    ("rooms-every-language-grid-dark", true, WIDE, |s| every_language(s, true)),
    ("rooms-every-language-settings-light", false, WIDE, |s| {
        every_language(s, false);
        s.section = Section::System;
        s.system_tab = SystemTab::Rooms;
    }),
    ("rooms-narrow-every-language-dark", true, PHONE, |s| every_language(s, true)),
    ("rooms-one-room-grid-open-dark", true, WIDE, |s| one_room_grid(s, true)),
    ("rooms-home-grid-dark", true, WIDE, |s| {
        demo(s, true);
        s.home_layout = HomeLayout::Grid;
    }),
    ("rooms-row-open-dark", true, WIDE, |s| row_open(s, true)),
    ("rooms-picker-dark", true, WIDE, |s| picker(s, true)),
    ("rooms-picker-light", false, WIDE, |s| picker(s, false)),
    ("rooms-new-room-typing-dark", true, WIDE, |s| typing(s, true)),
    ("rooms-new-room-taken-dark", true, WIDE, |s| {
        typing(s, true);
        s.rooms.new_room = TextEdit::new("bedroom");
        rooms(s, RoomsMsg::SubmitNewRoom);
    }),
    ("rooms-no-room-picker-dark", true, WIDE, |s| no_room_picker(s, true)),
    ("rooms-move-refused-dark", true, WIDE, |s| refused(s, true)),
    ("rooms-not-allowed-dark", true, WIDE, |s| not_allowed(s, true)),
    ("rooms-device-renaming-dark", true, WIDE, |s| renaming(s, true)),
    ("rooms-device-renamed-dark", true, WIDE, |s| renamed(s, true)),
    ("rooms-all-unplaced-dark", true, WIDE, |s| all_unplaced(s, true)),
    ("rooms-all-unplaced-light", false, WIDE, |s| all_unplaced(s, false)),
    ("rooms-settings-dark", true, WIDE, |s| settings(s, true)),
    ("rooms-settings-light", false, WIDE, |s| settings(s, false)),
    ("rooms-settings-rename-dark", true, WIDE, |s| settings_rename(s, true)),
    ("rooms-settings-rename-error-dark", true, WIDE, |s| settings_rename_error(s, true)),
    ("rooms-settings-remove-dark", true, WIDE, |s| settings_remove(s, true)),
    ("rooms-settings-not-allowed-dark", true, WIDE, |s| {
        not_allowed(s, true);
        s.section = Section::System;
        s.system_tab = SystemTab::Rooms;
    }),
    ("rooms-narrow-picker-dark", true, PHONE, |s| picker(s, true)),
    ("rooms-narrow-typing-light", false, PHONE, |s| typing(s, false)),
    ("rooms-narrow-sheet-dark", true, PHONE, |s| {
        demo(s, true);
        s.room_picker_open = true;
    }),
    ("rooms-narrow-settings-dark", true, PHONE, |s| settings(s, true)),
    ("rooms-narrow-remove-light", false, PHONE, |s| settings_remove(s, false)),
];

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn every_scene_sets_up_and_names_are_unique() {
        let mut names = std::collections::BTreeSet::new();
        for (name, dark, _, setup) in SCENES {
            assert!(names.insert(*name), "duplicate scene {name}");
            let mut s = State::default();
            setup(&mut s);
            assert_eq!(s.color_scheme == ColorScheme::Dark, *dark, "{name}");
        }
    }

    fn render(name: &str) -> Runtime<State> {
        let (_, dark, (w, h), setup) = SCENES.iter().find(|(n, ..)| *n == name).copied().unwrap();
        let mut s = State::default();
        setup(&mut s);
        let mut rt = Runtime::new(s, crate::view::view, (w as f32, h as f32), Env::new(dark, 2.0));
        rt.frame(0.0);
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        rt
    }

    /// The widths of every room's card on Home, by key.
    fn card_widths(rt: &Runtime<State>) -> Vec<(String, f32)> {
        rt.elements()
            .iter()
            .filter_map(|e| {
                let key = e.key.as_deref()?;
                key.starts_with("room-card-").then(|| (key.to_owned(), e.rect[2]))
            })
            .collect()
    }

    #[test]
    fn every_room_card_on_the_grid_is_the_same_width() {
        for name in ["rooms-one-room-grid-open-dark", "rooms-home-grid-dark"] {
            let rt = render(name);
            let widths = card_widths(&rt);
            assert!(widths.len() >= 2, "{name}: {widths:?}");
            let first = widths[0].1;
            for (key, w) in &widths {
                assert!((w - first).abs() < 0.5, "{name}: {key} is {w} wide, not {first}: {widths:?}");
            }
        }
    }

    #[test]
    fn the_picker_lists_rooms_no_room_and_new_room() {
        let rt = render("rooms-picker-dark");
        let lamp = paths::FLOOR_LAMP;
        for key in [
            format!("room-choice-den-{lamp}"),
            format!("room-choice-bedroom-{lamp}"),
            format!("room-choice-none-{lamp}"),
            format!("room-new-{lamp}"),
        ] {
            assert!(rt.find(&key).is_some(), "{key} should show");
        }
    }

    #[test]
    fn pressing_a_room_in_the_picker_moves_the_row() {
        let mut rt = render("rooms-picker-dark");
        let key = format!("room-choice-bedroom-{}", paths::FLOOR_LAMP);
        let (x, y) = rt.find(&key).expect("Bedroom in the picker");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.room_label_of(paths::FLOOR_LAMP), "Bedroom");
        assert!(rt.state.rooms.picker.is_none(), "the picker closes");
    }

    #[test]
    fn refused_controls_are_not_offered() {
        let rt = render("rooms-not-allowed-dark");
        assert!(rt.find(&format!("room-button-{}", paths::FLOOR_LAMP)).is_none());
        assert!(rt.find(&format!("rooms-locked-{}", paths::FLOOR_LAMP)).is_some());
        let rt = render("rooms-settings-not-allowed-dark");
        assert!(rt.find("rooms-add-input").is_none());
        assert!(rt.find("rooms-locked").is_some());
    }

    #[test]
    fn home_leads_to_settings_rooms_while_every_device_is_in_no_room() {
        let mut rt = render("rooms-all-unplaced-dark");
        let (x, y) = rt.find("home-rooms-notice").expect("the notice");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.system_tab, SystemTab::Rooms);
        assert!(render("rooms-home-grid-dark").find("home-rooms-notice").is_none());
        // A hub that can't change rooms gets no line leading nowhere.
        let (_, dark, (w, h), setup) = SCENES.iter().find(|(n, ..)| *n == "rooms-all-unplaced-dark").copied().unwrap();
        let mut s = State::default();
        setup(&mut s);
        s.rooms.access = crate::rooms::Access::NotAvailable;
        let mut rt = Runtime::new(s, crate::view::view, (w as f32, h as f32), Env::new(dark, 2.0));
        rt.frame(0.0);
        assert!(rt.find("home-rooms-notice").is_none());
    }

    #[test]
    fn settings_shows_the_empty_room_and_the_remove_count() {
        let rt = render("rooms-settings-dark");
        assert!(rt.find("room-row-attic").is_some(), "the empty room shows");
        let rt = render("rooms-settings-remove-dark");
        assert!(rt.find("room-remove-den").is_some());
    }
}
