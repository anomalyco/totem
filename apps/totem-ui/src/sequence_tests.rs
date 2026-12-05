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
