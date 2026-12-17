//! Rooms in the views: the Room and Name controls in a device row's details, the compact room
//! picker, Settings > Rooms, and the one line Home shows while every device is in no room.

use rune::{Color, El, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, TextInput};
use rune_theme_opencode::icons;

use crate::protocol::ThingRecord;
use crate::rooms::{NO_ROOM, PickerStep, RoomEdit, RoomsMsg};
use crate::state::{Msg, State, dispatch};
use crate::view::controls::pill_action_button_compact;
use crate::view::controls_devices::{labeled, strip};
use crate::view::system::{card, hairline, section_heading};
use crate::view::{Kit, signal_danger};

fn send(msg: RoomsMsg) -> impl Fn(&mut State, &mut Tx) + 'static {
    move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::Rooms(msg.clone()), tx)
}

fn error_line(k: &Kit, key: String, message: &str) -> El {
    text(message)
        .key(key)
        .role("alert")
        .font(k.ty.text_xsmall)
        .color(signal_danger(k))
        .w_full()
        .wrap()
}

fn muted_line(k: &Kit, key: String, message: &str) -> El {
    text(message)
        .key(key)
        .font(k.ty.text_xsmall)
        .color(k.c.text_muted)
        .w_full()
        .wrap()
}

/// "3 devices", "1 device", "No devices".
pub(super) fn device_count(n: usize) -> String {
    match n {
        0 => "No devices".to_owned(),
        1 => "1 device".to_owned(),
        n => format!("{n} devices"),
    }
}

/// One choice in the room picker, in the shape of the segmented controls beside it.
fn chip(k: &Kit, key: String, label: &str, active: bool, on_press: impl Fn(&mut State, &mut Tx) + 'static) -> El {
    let mut c = el()
        .key(key)
        .role("radio")
        .label(label)
        .checked(active)
        .focusable(true)
        .h(k.target_size(24.0))
        .px(10.0)
        .center()
        .radius(12.0)
        .fill(if active { k.c.layer_03 } else { Color::TRANSPARENT })
        .border(1.0, if active { k.c.border_base } else { k.c.border_muted })
        .hover(if active { Color::TRANSPARENT } else { k.c.hover })
        .press(k.c.pressed)
        .child(
            text(label)
                .font(k.ty.text_xsmall)
                .color(if active { k.c.text_base } else { k.c.text_muted })
                .nowrap()
                .a11y_hidden(),
        );
    if !active {
        c = c.on_press_tx(on_press);
    }
    c
}

/// A small text button for the secondary actions beside a value (Rename, Restore).
fn text_button(k: &Kit, key: String, label: &str, a11y: String, on_press: impl Fn(&mut State, &mut Tx) + 'static) -> El {
    el().key(key)
        .role("button")
        .label(a11y)
        .focusable(true)
        .h(k.target_size(24.0))
        .px(8.0)
        .center()
        .radius(12.0)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(on_press)
        .child(
            text(label)
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted)
                .nowrap()
                .a11y_hidden(),
        )
}

/// The Room and Name lines in a device row's details.
pub(super) fn device_strip(s: &State, k: &Kit, dark: bool, thing: &ThingRecord) -> El {
    let path = thing.primary_path.as_str();
    let name = s.device_name(path);
    let room_id = s.room_id_for(thing);
    let room_label = room_id.as_deref().map_or_else(|| NO_ROOM.to_owned(), |id| s.room_name(id));
    let editable = s.rooms_editable();
    let picker = s.rooms.picker.as_ref().filter(|p| p.path == path);

    let mut body = strip(format!("device-room-{path}"), &format!("Room and name for {name}"));

    // Room: the current room, opening the picker.
    let room_control = if editable {
        let open = picker.is_some();
        row()
            .key(format!("room-button-{path}"))
            .role("button")
            .label(format!("Move to room, now in {room_label}"))
            .checked(open)
            .focusable(true)
            .h(k.target_size(24.0))
            .pl(10.0)
            .pr(8.0)
            .center_y()
            .gap(6.0)
            .radius(12.0)
            .fill(if open { k.c.layer_03 } else { k.c.layer_01 })
            .border(1.0, k.c.border_muted)
            .hover(k.c.hover)
            .press(k.c.pressed)
            .on_press_tx(send(RoomsMsg::TogglePicker(path.to_owned())))
            .child(
                text(&room_label)
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_base)
                    .nowrap()
                    .a11y_hidden(),
            )
            .child(
                icon(&icons::CHEVRON_DOWN, 10.0)
                    .color(k.c.icon_muted)
                    .a11y_hidden(),
            )
    } else {
        text(&room_label)
            .key(format!("room-value-{path}"))
            .font(k.ty.text_xsmall)
            .color(k.c.text_base)
            .nowrap()
    };
    body = body.child(labeled(k, "Room", room_control));

    if let Some(picker) = picker {
        body = body.child(picker_view(s, k, dark, path, room_id.as_deref(), picker));
    }

    // Name: the name it shows, renamed here, with a way back to its own.
    let renaming = s.rooms.rename.as_ref().filter(|r| r.path == path);
    let name_control = match renaming {
        Some(r) if editable => {
            let input = TextInput::new(&s.rooms.rename_text)
                .label(format!("New name for {name}"))
                .placeholder("Name")
                .width(Some(200.0))
                .invalid(r.error().is_some())
                .on_edit(|s: &mut State| &mut s.rooms.rename_text)
                .on_change(send(RoomsMsg::Edited))
                .on_submit(send(RoomsMsg::SubmitRenameDevice))
                .build(k)
                .min_h(k.min_target())
                .key(format!("rename-input-{path}"))
                .on_escape(send(RoomsMsg::CancelRenameDevice));
            row()
                .center_y()
                .gap(8.0)
                .flex_wrap()
                .child(input)
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("rename-save-{path}"),
                    if r.saving() { "Saving" } else { "Save" },
                    None,
                    true,
                    r.saving(),
                    send(RoomsMsg::SubmitRenameDevice),
                ))
                .child(text_button(k, format!("rename-cancel-{path}"), "Cancel", "Cancel renaming".to_owned(), send(RoomsMsg::CancelRenameDevice)))
        }
        _ => {
            let mut line = row().center_y().gap(4.0).min_w(0.0).child(
                text(&name)
                    .key(format!("name-value-{path}"))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .pr(4.0),
            );
            if editable {
                line = line.child(text_button(
                    k,
                    format!("rename-{path}"),
                    "Rename",
                    format!("Rename {name}"),
                    move_focus(send(RoomsMsg::StartRenameDevice(path.to_owned())), format!("rename-input-{path}")),
                ));
                if s.device_renamed(path) {
                    let own = s.own_device_name(path);
                    line = line.child(text_button(
                        k,
                        format!("restore-name-{path}"),
                        &format!("Use {own}"),
                        format!("Restore its own name, {own}"),
                        send(RoomsMsg::RestoreName(path.to_owned())),
                    ));
                }
            }
            line
        }
    };
    body = body.child(labeled(k, "Name", name_control));
    if let Some(error) = renaming.and_then(|r| r.error()) {
        body = body.child(indented(error_line(k, format!("rename-error-{path}"), error)));
    }
    if let Some(reason) = s.rooms.access.reason() {
        body = body.child(indented(muted_line(k, format!("rooms-locked-{path}"), reason)));
    }
    body
}

/// Lines up a line under the controls of a labeled row (past its 64 pt label and gap).
fn indented(child: El) -> El {
    row().w_full().pl(74.0).child(child)
}

/// Runs `press`, then moves the keyboard to `key` once it shows.
fn move_focus(press: impl Fn(&mut State, &mut Tx) + 'static, key: String) -> impl Fn(&mut State, &mut Tx) + 'static {
    move |s: &mut State, tx: &mut Tx| {
        press(s, tx);
        tx.focus_when_shown(key.clone(), false);
    }
}

/// The compact picker under the Room line: every room, "No room", and "New room...".
fn picker_view(s: &State, k: &Kit, dark: bool, path: &str, current: Option<&str>, picker: &crate::rooms::Picker) -> El {
    let mut chips = row()
        .key(format!("room-picker-{path}"))
        .role("radiogroup")
        .label("Move to room")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for room in s.room_list() {
        let target = room.id.clone();
        chips = chips.child(chip(
            k,
            format!("room-choice-{}-{path}", room.id),
            &room.name,
            current == Some(room.id.as_str()),
            send(RoomsMsg::Move { path: path.to_owned(), room: Some(target) }),
        ));
    }
    chips = chips.child(chip(
        k,
        format!("room-choice-none-{path}"),
        NO_ROOM,
        current.is_none(),
        send(RoomsMsg::Move { path: path.to_owned(), room: None }),
    ));
    if picker.step == PickerStep::Choose {
        chips = chips.child(
            el().key(format!("room-new-{path}"))
                .role("button")
                .label("New room")
                .focusable(true)
                .h(k.target_size(24.0))
                .px(10.0)
                .center()
                .radius(12.0)
                .border(1.0, k.c.border_muted)
                .hover(k.c.hover)
                .press(k.c.pressed)
                .on_press_tx(move_focus(send(RoomsMsg::StartNewRoom), format!("room-new-input-{path}")))
                .child(
                    text("New room…")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .nowrap()
                        .a11y_hidden(),
                ),
        );
    }
    let mut column = col().w_full().pl(74.0).gap(8.0).child(chips);
    if picker.step != PickerStep::Choose {
        let input = TextInput::new(&s.rooms.new_room)
            .label("New room name")
            .placeholder("Room name")
            .width(Some(200.0))
            .invalid(picker.error().is_some())
            .on_edit(|s: &mut State| &mut s.rooms.new_room)
            .on_change(send(RoomsMsg::Edited))
            .on_submit(send(RoomsMsg::SubmitNewRoom))
            .build(k)
            .min_h(k.min_target())
            .key(format!("room-new-input-{path}"));
        column = column.child(
            row()
                .center_y()
                .gap(8.0)
                .flex_wrap()
                .child(input)
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("room-new-add-{path}"),
                    if picker.step == PickerStep::Creating { "Adding" } else { "Add and move" },
                    None,
                    true,
                    picker.step == PickerStep::Creating || s.rooms.new_room.text.trim().is_empty(),
                    send(RoomsMsg::SubmitNewRoom),
                ))
                .child(text_button(k, format!("room-new-cancel-{path}"), "Cancel", "Cancel new room".to_owned(), send(RoomsMsg::CancelNewRoom))),
        );
        if let Some(error) = picker.error() {
            column = column.child(error_line(k, format!("room-new-error-{path}"), error));
        }
    }
    column
}

/// The one quiet line Home shows while the home has devices and every one is in no room.
pub(super) fn unplaced_notice(s: &State, k: &Kit) -> Option<El> {
    // Only where rooms can be set up: on a hub that refuses them the line would lead nowhere.
    if !s.every_device_in_no_room() || s.selected_room.is_some() || !s.rooms_editable() {
        return None;
    }
    let message = "None of your devices are in a room yet.";
    Some(
        row()
            .key("home-rooms-notice")
            .role("button")
            .label(format!("{message} Set up rooms"))
            .focusable(true)
            .w_full()
            .min_h(k.target_size(28.0))
            .px(10.0)
            .ml(-10.0)
            .center_y()
            .gap(8.0)
            .radius(k.radius.md)
            .hover(k.c.hover)
            .press(k.c.pressed)
            .on_press_tx(send(RoomsMsg::ShowSettings))
            .child(
                text(message)
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .a11y_hidden(),
            )
            .child(
                text("Set up rooms")
                    .font(k.ty.text_xsmall_medium)
                    .color(k.c.text_base)
                    .nowrap()
                    .a11y_hidden(),
            )
            .child(icon(&icons::CHEVRON_RIGHT, 10.0).color(k.c.icon_faint).a11y_hidden()),
    )
}

/// Settings > Rooms: every room with its devices, adding, renaming in place and removing.
pub(super) fn settings_section(s: &State, k: &Kit, dark: bool) -> El {
    let rooms = s.room_list();
    let ui = &s.rooms.settings;
    let editable = s.rooms_editable();
    let summary = match rooms.len() {
        0 => String::new(),
        1 => "1 room".to_owned(),
        n => format!("{n} rooms"),
    };
    let header = row()
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(section_heading(k, "Rooms"))
        .child(text(summary).key("rooms-summary").font(k.ty.text_xsmall).color(k.c.text_muted));

    let mut section = col().key("rooms-section").w_full().gap(12.0).child(header);
    // A change just refused for the same reason the rooms are locked says it once, as the alert.
    if let Some(reason) = s.rooms.access.reason()
        && ui.notice.as_deref() != Some(reason)
    {
        section = section.child(muted_line(k, "rooms-locked".to_owned(), reason));
    }
    if let Some(notice) = &ui.notice {
        section = section.child(
            row()
                .key("rooms-notice")
                .role("alert")
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    text(notice)
                        .font(k.ty.text_xsmall)
                        .color(signal_danger(k))
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(text_button(k, "rooms-notice-dismiss".to_owned(), "Dismiss", "Dismiss message".to_owned(), send(RoomsMsg::DismissNotice))),
        );
    }

    if editable {
        let input = TextInput::new(&ui.add)
            .label("New room name")
            .placeholder("Room name")
            .width(Some(220.0))
            .invalid(ui.add_error.is_some())
            .on_edit(|s: &mut State| &mut s.rooms.settings.add)
            .on_change(send(RoomsMsg::Edited))
            .on_submit(send(RoomsMsg::SubmitAdd))
            .build(k)
            .min_h(k.min_target())
            .key("rooms-add-input");
        let mut add = col().key("rooms-add").w_full().gap(6.0).child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .flex_wrap()
                .child(input)
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "rooms-add-btn".to_owned(),
                    if ui.operation == RoomEdit::Adding { "Adding" } else { "Add room" },
                    Some(&icons::PLUS),
                    false,
                    ui.operation.busy() || ui.add.text.trim().is_empty(),
                    send(RoomsMsg::SubmitAdd),
                )),
        );
        if let Some(error) = &ui.add_error {
            add = add.child(error_line(k, "rooms-add-error".to_owned(), error));
        }
        section = section.child(add);
    }
    let mut body = card(k, "rooms-card");
    let mut first = true;
    for room in rooms {
        if !first {
            body = body.child(hairline(k, &format!("rooms-sep-{}", room.id)));
        }
        first = false;
        body = body.child(room_block(s, k, dark, Some(&room.id), &room.name, room.device_count, editable));
    }
    let none = s.no_room_count();
    if none > 0 || rooms.is_empty() {
        if !first {
            body = body.child(hairline(k, "rooms-sep-none"));
        }
        body = body.child(room_block(s, k, dark, None, NO_ROOM, none, false));
    }
    section = section.child(body);

    section
}

/// One room in Settings > Rooms (or "No room" when `id` is `None`).
fn room_block(s: &State, k: &Kit, dark: bool, id: Option<&str>, name: &str, count: usize, editable: bool) -> El {
    let ui = &s.rooms.settings;
    let key = id.unwrap_or("none").to_owned();
    let open = ui.open.contains(&key);
    let editing = id.is_some() && ui.operation.editing() == id;
    let armed = id.is_some() && ui.operation.remove_target() == id;

    if armed {
        let narrow = k.narrow;
        let room_id = key.clone();
        let detail = match count {
            0 => "It has no devices.".to_owned(),
            1 => "Its 1 device goes back to No room.".to_owned(),
            n => format!("Its {n} devices go back to No room."),
        };
        return col()
            .key(format!("room-remove-{room_id}"))
            // Escape takes the first press back, as Cancel does.
            .on_escape(send(RoomsMsg::CancelRemove))
            .role("alertdialog")
            .label(format!("Remove {name}?"))
            .w_full()
            .px(18.0)
            .py(12.0)
            .gap(8.0)
            .fill(k.c.danger.bg.alpha(0.08))
            .child(
                // A phone-width window puts the actions under the sentence.
                if narrow { col().gap(10.0) } else { row().center_y().justify_between().gap(12.0) }
                    .w_full()
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(text(format!("Remove {name}?")).font(k.ty.ui_medium).color(k.c.text_base).wrap().w_full())
                            .child(muted_line(k, format!("room-remove-detail-{room_id}"), &detail)),
                    )
                    .child(
                        if narrow { row().w_full() } else { row() }
                            .center_y()
                            .justify_end()
                            .gap(8.0)
                            .child(text_button(k, format!("room-remove-cancel-{room_id}"), "Cancel", "Cancel removing".to_owned(), send(RoomsMsg::CancelRemove)))
                            .child(
                                Button::new(if matches!(ui.operation, RoomEdit::Removing { .. }) { "Removing" } else { "Remove" })
                                    .variant(ButtonVariant::Danger)
                                    .control_size(ControlSize::Small)
                                    .disabled(matches!(ui.operation, RoomEdit::Removing { .. }))
                                    .on_press_tx(send(RoomsMsg::ConfirmRemove))
                                    .build(k)
                                    .min_h(k.min_target())
                                    .key(format!("room-remove-yes-{room_id}")),
                            ),
                    ),
            );
    }

    let title: El = if editing {
        TextInput::new(&ui.edit)
            .label(format!("New name for {name}"))
            .placeholder("Room name")
            .width(Some(200.0))
            .invalid(ui.operation.edit_error().is_some())
            .on_edit(|s: &mut State| &mut s.rooms.settings.edit)
            .on_change(send(RoomsMsg::Edited))
            .on_submit(send(RoomsMsg::SubmitRenameRoom))
            .build(k)
            .min_h(k.min_target())
            .key(format!("room-rename-input-{key}"))
            .on_escape(send(RoomsMsg::CancelRenameRoom))
    } else {
        text(name)
            .key(format!("room-name-{key}"))
            .font(k.ty.ui_medium)
            .color(if id.is_some() { k.c.text_base } else { k.c.text_muted })
            .truncate()
            .shrink()
    };

    let mut trailing = row().center_y().gap(4.0);
    if editing {
        trailing = trailing
            .child(pill_action_button_compact(
                k,
                dark,
                format!("room-rename-save-{key}"),
                if matches!(ui.operation, RoomEdit::Saving { .. }) { "Saving" } else { "Save" },
                None,
                true,
                matches!(ui.operation, RoomEdit::Saving { .. }),
                send(RoomsMsg::SubmitRenameRoom),
            ))
            .child(text_button(k, format!("room-rename-cancel-{key}"), "Cancel", "Cancel renaming".to_owned(), send(RoomsMsg::CancelRenameRoom)));
    } else if editable && let Some(room_id) = id {
        trailing = trailing
            .child(text_button(
                k,
                format!("room-rename-{key}"),
                "Rename",
                format!("Rename {name}"),
                move_focus(send(RoomsMsg::StartRenameRoom(room_id.to_owned())), format!("room-rename-input-{key}")),
            ))
            .child(text_button(k, format!("room-remove-btn-{key}"), "Remove", format!("Remove {name}"), send(RoomsMsg::ArmRemove(room_id.to_owned()))));
    }

    // The count opens the room's device list.
    let toggle_key = key.clone();
    let count_toggle = row()
        .key(format!("room-devices-toggle-{key}"))
        .role("button")
        .label(format!("{name}: {}, {}", device_count(count), if open { "hide them" } else { "show them" }))
        .checked(open)
        .focusable(count > 0)
        .h(k.target_size(24.0))
        .px(8.0)
        .center_y()
        .gap(4.0)
        .radius(12.0)
        .hover(if count > 0 { k.c.hover } else { Color::TRANSPARENT })
        .child(
            text(device_count(count))
                .font(k.ty.text_xsmall.features("'tnum' 1"))
                .color(k.c.text_muted)
                .nowrap()
                .a11y_hidden(),
        )
        .children((count > 0).then(|| {
            icon(if open { &icons::CHEVRON_DOWN } else { &icons::CHEVRON_RIGHT }, 10.0)
                .color(k.c.icon_faint)
                .a11y_hidden()
        }));
    let count_toggle = if count > 0 {
        count_toggle.on_press_tx(send(RoomsMsg::ToggleOpen(toggle_key)))
    } else {
        count_toggle
    };

    let mut block = col().key(format!("room-block-{key}")).w_full().child(
        row()
            .key(format!("room-row-{key}"))
            .w_full()
            .min_h(48.0)
            .pl(18.0)
            .pr(10.0)
            .py(8.0)
            .center_y()
            .gap(12.0)
            .child(row().grow(1.0).min_w(0.0).center_y().gap(8.0).child(title).child(count_toggle))
            .child(trailing),
    );
    if editing && let Some(error) = ui.operation.edit_error() {
        block = block.child(row().w_full().px(18.0).pb(10.0).child(error_line(k, format!("room-rename-error-{key}"), error)));
    }
    if open && count > 0 {
        let mut list = col().key(format!("room-devices-{key}")).w_full().px(18.0).pb(10.0).gap(2.0);
        for thing in s.devices_in_room(id) {
            list = list.child(
                text(s.device_name(&thing.primary_path))
                    .key(format!("room-device-{key}-{}", thing.primary_path))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
            );
        }
        block = block.child(list);
    }
    block
}
