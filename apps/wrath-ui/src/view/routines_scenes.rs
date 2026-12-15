//! Scenes sub-view: save how the home is set right now, then bring it back in one tap.
//!
//! A new scene needs no form: the hub numbers each one, so the button only has to say "save
//! what is true now". Each saved row opens the scene, which lists each device and the setting
//! `Activate` restores, so nothing changes unseen. Opening a row never activates anything.
//! Renaming and replacing a scene's settings are separate, labelled actions: a rename keeps the
//! settings, and replacing them keeps the name.

use rune::{Align, Color, El, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, TextInput};
use rune_theme_opencode::icons;

use crate::routine_edit::RoutineMsg;
use crate::state::{Msg, SceneEntryView, SceneInspector, SceneSummary, State, dispatch};
use crate::view::controls::pill_action_button_compact;
use crate::view::{Kit, ty_device_title, ty_mono_strong, ty_overline, ty_section_title};

/// Scenes body: a short explainer with the capture action, the open inspector, and the list.
pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let mut pane = col()
        .key("scenes-pane")
        .w_full()
        .gap(16.0)
        .child(scenes_header(s, k, dark));

    if s.scene_inspector.is_open() {
        pane = pane.child(scene_inspector_card(s, k, dark, &s.scene_inspector));
    }

    let integrations = integration_scenes(s, k, dark, None);
    if !s.scenes.is_empty() || integrations.is_none() {
        pane = pane.child(scenes_card(s, k, dark));
    }
    pane.children(integrations)
}

/// On a phone the name and metadata have their own line above the action, even when
/// the action grows from "Activate" to "Press again to activate".
fn scene_layout(k: &Kit, gap: f32) -> El {
    if k.narrow {
        col().items_start().gap(8.0)
    } else {
        row().center_y().justify_between().gap(gap)
    }
}

fn scene_text(k: &Kit, line: El) -> El {
    if k.narrow { line.w_full().wrap() } else { line.truncate().shrink() }
}

/// Integration scenes are recalled in place. Only captured scenes have editable settings.
pub(super) fn integration_scenes(s: &State, k: &Kit, dark: bool, room: Option<&str>) -> Option<El> {
    use crate::devices::command::DeviceAction;
    use super::controls_devices;

    let mut scenes = Vec::new();
    for thing in &s.things {
        if !thing.schemas_accepted.iter().any(|schema| schema == "scene@1") {
            continue;
        }
        let room_id = s.room_id_for(thing);
        let label = room_id.as_deref().map(|id| s.room_name(id));
        if let Some(key) = room
            && room_id.as_deref() != Some(key)
            && !label.as_deref().is_some_and(|name| wrath_routines::same_name::same(name, key))
        {
            continue;
        }
        let path = &thing.primary_path;
        let name = s.latest_value(path, "name@1")
            .and_then(|v| v["name"].as_str()).map(str::trim).filter(|name| !name.is_empty())
            .map_or_else(|| s.own_device_name(path), str::to_owned);
        scenes.push((label, name, path));
    }
    if scenes.is_empty() {
        return None;
    }
    scenes.sort_by_cached_key(|(label, name, _)| (label.as_deref().unwrap_or("").to_lowercase(), name.to_lowercase()));
    let mut card = col().key("integration-scenes-card").w_full()
        .fill(k.c.layer_01).radius(14.0).border(1.0, k.c.border_muted);
    for (label, name, path) in scenes {
        let pending = s.devices.pending_label(path);
        let active = s.latest_value(path, "scene@1").is_some_and(|v| v["active"] == true);
        let title = match label.filter(|_| room.is_none()) {
            Some(room) => wrath_routines::rooms::room_and_name(&room, &name),
            None => name,
        };
        let name = text(&title).font(ty_device_title()).color(k.c.text_base)
            .key(format!("integration-scene-name-{path}"));
        let name = if k.narrow { name } else { name.grow(1.0).min_w(0.0) };
        card = card.child(
            scene_layout(k, 12.0).key(format!("integration-scene-{path}"))
                .w_full().px(16.0).py(8.0)
                .child(scene_text(k, name))
                .children((active && pending.is_none()).then(|| {
                    text("Active").font(k.ty.text_xsmall).color(k.c.text_muted)
                }))
                .child(pill_action_button_compact(
                    k, dark, format!("integration-activate-{path}"),
                    pending.as_deref().unwrap_or("Activate"), None, false,
                    pending.is_some() || s.showing_stale_state(),
                    controls_devices::send(path, DeviceAction::ActivateScene),
                ).min_h(k.target_size(30.0)).label(format!("Activate {title}"))),
        );
        if let Some(failure) = s.devices.failures.get(path) {
            card = card.child(controls_devices::failure_line(k, dark, path, failure));
        }
    }
    let heading = if room.is_some() { "Scenes" } else { "From integrations" };
    Some(col().key("integration-scenes").w_full().gap(8.0)
        .child(text(heading).font(ty_section_title()).color(k.c.text_base))
        .child(card))
}

/// Title, one-line explainer and the primary capture button.
fn scenes_header(s: &State, k: &Kit, dark: bool) -> El {
    // Saving a scene is for the hub's owner or an admin; anyone who sees scenes activates them.
    let allowed = !s.routines_not_allowed() && s.may_manage_routines();
    col()
        .key("scenes-header")
        .w_full()
        .gap(6.0)
        .child(
            row()
                .key("scenes-header-row")
                .w_full()
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(
                    text("Scenes")
                        .key("scenes-title")
                        .font(ty_section_title())
                        .color(k.c.text_base),
                )
                .children(allowed.then(|| pill_action_button_compact(
                    k,
                    dark,
                    "scene-capture-btn".to_owned(),
                    "New scene",
                    Some(&icons::PLUS),
                    true,
                    false,
                    // An empty id lets the state layer pick the first free scene id, so repeated captures never collide.
                    |s: &mut State, tx| {
                        let seq = s.next_scene_seq;
                        dispatch(
                            s,
                            Msg::CaptureScene {
                                id: String::new(),
                                name: format!("Scene {seq}"),
                            },
                            tx,
                        );
                    },
                ))),
        )
        .child(
            text("A new scene saves how your devices are set right now. Activate brings it back in one tap.")
                .key("scenes-explainer")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        )
}

/// Captured scenes list, or a calm empty state.
fn scenes_card(s: &State, k: &Kit, dark: bool) -> El {
    let open_id = s.scene_inspector.is_open().then_some(s.scene_inspector.id.as_str());

    let mut card = col()
        .key("scenes-card")
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .clip_rounded(14.0);

    if s.scenes.is_empty() {
        if s.routines_not_allowed() {
            // The status line says why there is nothing to show.
            return el().key("scenes-card");
        }
        return card.child(empty_state(k));
    }

    for (index, scene) in s.scenes.iter().enumerate() {
        card = card.child(scene_row(
            s,
            k,
            dark,
            scene,
            open_id == Some(scene.id.as_str()),
            s.scene_activate_armed.as_deref() == Some(scene.id.as_str()),
        ));
        if index + 1 < s.scenes.len() {
            card = card.child(
                el().key(format!("scene-sep-{}", scene.id))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }

    card
}

/// Empty state centred on both axes: the card has a real height, and both lines are centred
/// inside the full card width, so the title's centre sits exactly on the card's centre.
fn empty_state(k: &Kit) -> El {
    col()
        .key("scenes-empty")
        .w_full()
        .min_h(220.0)
        .px(24.0)
        .py(24.0)
        .center()
        .gap(6.0)
        .child(
            text("No scenes yet")
                .key("scenes-empty-title")
                .font(k.ty.ui_medium)
                .color(k.c.text_muted)
                .w_full()
                .align(Align::Center),
        )
        .child(
            text("Set the lights, locks and covers the way you like them, then save them as a scene.")
                .key("scenes-empty-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .w_full()
                .max_w(420.0)
                .wrap()
                .align(Align::Center),
        )
}

/// One scene row: the row opens the Scene Inspector, the trailing pill activates the scene.
fn scene_row(s: &State, k: &Kit, dark: bool, scene: &SceneSummary, open: bool, armed: bool) -> El {
    let inspect_id = scene.id.clone();
    let activate_id = scene.id.clone();
    let things = if scene.entries == 1 {
        "1 device".to_owned()
    } else {
        format!("{} devices", scene.entries)
    };
    let meta = match scene.captured_at.as_deref().map(|ts| s.clock_at_home(ts)) {
        Some(captured) => format!("{things}, saved at {captured}"),
        None => things,
    };

    // Keep Open and Activate as siblings in the accessibility tree.
    let info = if k.narrow { col().w_full() } else { col().grow(1.0).min_w(0.0) };
    scene_layout(k, 16.0)
        .key(format!("scene-row-{}", scene.id))
        .w_full()
        .min_h(64.0)
        .px(18.0)
        .py(12.0)
        .fill(if open {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .hover(k.c.hover)
        .child(
            info.key(format!("scene-row-text-{}", scene.id))
                .role("button")
                .label(format!("Open {}", scene.name))
                .description(meta.clone())
                .checked(open)
                .focusable(true)
                .on_press_tx(move |s: &mut State, tx| {
                    dispatch(s, Msg::InspectScene(inspect_id.clone()), tx);
                })
                .gap(2.0)
                .child(scene_text(
                    k,
                    text(&scene.name)
                        .key(format!("scene-name-{}", scene.id))
                        .font(ty_device_title())
                        .color(k.c.text_base),
                ))
                .child(scene_text(
                    k,
                    text(meta)
                        .key(format!("scene-meta-{}", scene.id))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted),
                )),
        )
        .child(pill_action_button_compact(
            k,
            dark,
            format!("scene-activate-{}", scene.id),
            // A scene that moves a lock or a door asks for a second press, on the same button.
            if armed { "Press again to activate" } else { "Activate" },
            None,
            armed,
            false,
            move |s: &mut State, tx| {
                dispatch(
                    s,
                    Msg::ActivateScene {
                        id: activate_id.clone(),
                    },
                    tx,
                );
            },
        )
        .min_h(k.target_size(30.0))
        // Every row has one: its name says which scene.
        .label(if armed {
            format!("Press again to activate {}", scene.name)
        } else {
            format!("Activate {}", scene.name)
        }))
}

/// The open scene: every device and the setting it restores, a two-step Delete, the confirmed
/// Update from your home now, and Activate.
fn scene_inspector_card(s: &State, k: &Kit, dark: bool, inspector: &SceneInspector) -> El {
    let total = inspector.entries.len();
    let left_out = inspector.excluded.len();
    let updating = s.routine_ui.recapture_armed;
    let name = s
        .scenes
        .iter()
        .find(|scene| scene.id == inspector.id)
        .map(|scene| scene.name.clone())
        .unwrap_or_default();

    let mut card = col()
        .key("scene-inspector")
        .role("complementary")
        .label("Scene")
        .w_full()
        .gap(14.0)
        .padding(18.0)
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_base)
        .child(inspector_header(k, &name, left_out, total, updating))
        .child(
            text(if updating {
                "KEEP IN THE SCENE"
            } else {
                "WHAT ACTIVATE SETS"
            })
            .key("scene-inspector-entries-label")
            .font(ty_overline())
            .color(k.c.text_muted),
        )
        .child(inspector_entries(s, k, dark, inspector, updating));
    if updating {
        card = card.child(update_block(s, k, dark));
    } else if s.may_manage_routines() {
        card = card.child(rename_block(s, k, &name)).child(inspector_actions(
            k,
            dark,
            inspector,
            s.scene_activate_armed.as_deref() == Some(inspector.id.as_str()),
        ));
    }
    card
}

/// Scene name, how many devices it sets, and a quiet close control.
fn inspector_header(k: &Kit, name: &str, left_out: usize, total: usize, updating: bool) -> El {
    let devices = if total == 1 {
        "1 device".to_owned()
    } else {
        format!("{total} devices")
    };
    let summary = if updating && left_out > 0 {
        format!("{devices}, {left_out} left out of the update")
    } else {
        devices
    };
    row()
        .key("scene-inspector-header")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(
            col()
                .key("scene-inspector-titles")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(name)
                        .key("scene-inspector-title")
                        .font(ty_section_title())
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(summary)
                        .key("scene-inspector-summary")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            IconButton::new(&icons::CLOSE)
                .label("Close scene")
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::CloseSceneInspector, tx))
                .build(k)
                .key("scene-inspector-close"),
        )
}

/// Every entry the hub reported for this scene, in hub order.
fn inspector_entries(s: &State, k: &Kit, dark: bool, inspector: &SceneInspector, updating: bool) -> El {
    let mut list = col()
        .key("scene-inspector-entries")
        .w_full()
        .fill(if dark { k.c.bg_base } else { k.c.bg_deep })
        .radius(12.0)
        .border(1.0, k.c.border_muted)
        .clip_rounded(12.0);

    if inspector.entries.is_empty() {
        return list.child(
            text("The hub reported no devices in this scene.")
                .key("scene-inspector-entries-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .px(14.0)
                .py(12.0)
                .wrap(),
        );
    }

    for (index, entry) in inspector.entries.iter().enumerate() {
        if index > 0 {
            list = list.child(
                el().key(format!("scene-entry-sep-{index}"))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
        let included = !inspector.excluded.contains(&index);
        list = list.child(scene_entry_row(s, k, index, entry, included, updating));
    }

    list
}

/// One device in the scene: its name, room and the setting Activate restores. While updating,
/// a checkbox decides whether it stays in the scene.
fn scene_entry_row(
    s: &State,
    k: &Kit,
    index: usize,
    entry: &SceneEntryView,
    included: bool,
    updating: bool,
) -> El {
    let label = entry.label(s);
    let state = entry.state_label(s.devices.unit);
    let (title_color, detail_color, state_color) = if included {
        (k.c.text_base, k.c.text_muted, k.c.text_base)
    } else {
        (k.c.text_faint, k.c.text_faint, k.c.text_faint)
    };

    row()
        .key(format!("scene-entry-{index}"))
        .w_full()
        .px(14.0)
        .py(11.0)
        .center_y()
        .justify_between()
        .gap(12.0)
        .children(updating.then(|| include_toggle(k, index, label.as_str(), included)))
        .child(
            col()
                .key(format!("scene-entry-text-{index}"))
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(label.as_str())
                        .key(format!("scene-entry-label-{index}"))
                        .font(ty_device_title())
                        .color(title_color)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(s.room_label_of(&entry.target_path))
                    .key(format!("scene-entry-room-{index}"))
                    .font(k.ty.text_xsmall)
                    .color(detail_color)
                    .truncate()
                    .shrink(),
                ),
        )
        .child(
            col()
                .key(format!("scene-entry-state-{index}"))
                .gap(2.0)
                .shrink()
                .child(
                    text(state.as_str())
                        .font(ty_mono_strong())
                        .color(state_color)
                        .align(Align::End),
                )
                .children((!included).then(|| {
                    text("Left out")
                        .key(format!("scene-entry-left-out-{index}"))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .align(Align::End)
                })),
        )
}

/// Checkbox-like include/exclude control for one entry.
fn include_toggle(k: &Kit, index: usize, label: &str, included: bool) -> El {
    let size = k.target_size(20.0);
    let check = el().size(20.0, 20.0)
        .center()
        .radius(5.0)
        .fill(if included {
            k.c.layer_03
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if included {
                k.c.border_strong
            } else {
                k.c.border_base
            },
        )
        .children(included.then(|| icon(&icons::CHECK, 12.0).color(k.c.icon_base).a11y_hidden()));
    el().key(format!("scene-entry-toggle-{index}"))
        .role("checkbox")
        .label(format!("Include {label} in this scene"))
        .checked(included)
        .focusable(true)
        .size(size, size)
        .center()
        .radius(5.0)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| dispatch(s, Msg::ToggleSceneEntry(index), tx))
        .child(check)
}

/// Delete behind a two-step confirm, Update from your home now, and Activate.
fn inspector_actions(k: &Kit, dark: bool, inspector: &SceneInspector, armed: bool) -> El {
    let delete_id = inspector.id.clone();
    let activate_id = inspector.id.clone();

    if inspector.delete_armed {
        return col()
            .key("scene-delete-armed")
            .w_full()
            .gap(8.0)
            .child(
                text("Delete this scene? Routines that set its devices keep working.")
                    .key("scene-delete-question")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_base)
                    .w_full()
                    .wrap(),
            )
            .child(
                row()
                    .key("scene-delete-armed-row")
                    .w_full()
                    .center_y()
                    .justify_end()
                    .gap(8.0)
                    .child(
                        Button::new("Keep it")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Regular)
                            .on_press_tx(|s: &mut State, tx| {
                                dispatch(s, Msg::CancelSceneDelete, tx)
                            })
                            .build(k)
                            .key("scene-delete-cancel-btn"),
                    )
                    .child(
                        Button::new("Delete scene")
                            .icon(&icons::TRASH)
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Regular)
                            .on_press_tx(move |s: &mut State, tx| {
                                dispatch(s, Msg::DeleteScene(delete_id.clone()), tx);
                            })
                            .build(k)
                            .key("scene-delete-confirm-btn"),
                    ),
            );
    }

    row()
        .key("scene-inspector-actions")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .flex_wrap()
        .child(
            Button::new("Delete")
                .icon(&icons::TRASH)
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Regular)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::ArmSceneDelete, tx))
                .build(k)
                .key("scene-delete-btn"),
        )
        .child(
            row()
                .key("scene-inspector-primary")
                .center_y()
                .gap(8.0)
                .child(
                    Button::new("Update from your home now")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut State, tx| {
                            dispatch(s, Msg::Routine(RoutineMsg::ArmRecapture), tx);
                        })
                        .build(k)
                        .key("scene-update-btn"),
                )
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "scene-inspector-activate".to_owned(),
                    if armed { "Press again to activate" } else { "Activate" },
                    None,
                    true,
                    false,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::ActivateScene {
                                id: activate_id.clone(),
                            },
                            tx,
                        );
                    },
                )),
        )
}

/// The scene's name and its own Rename action. A rename changes nothing else.
fn rename_block(s: &State, k: &Kit, name: &str) -> El {
    let typed = s.scene_name.text.trim();
    let changed = !typed.is_empty() && typed != name;
    row()
        .key("scene-rename-block")
        .w_full()
        .items_end()
        .gap(8.0)
        .child(
            col().key("scene-rename-field").grow(1.0).min_w(0.0).child(
                TextInput::new(&s.scene_name)
                    .label("Scene name")
                    .placeholder("Name this scene")
                    .width(None)
                    .on_edit(|s: &mut State| &mut s.scene_name)
                    .build(k)
                    .key("scene-name-input"),
            ),
        )
        .child(
            Button::new("Rename")
                .variant(if changed {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::GhostMuted
                })
                .control_size(ControlSize::Regular)
                .on_press_tx(|s: &mut State, tx| {
                    dispatch(s, Msg::Routine(RoutineMsg::RenameScene), tx);
                })
                .build(k)
                .key("scene-rename-btn"),
        )
}

/// The explicit update: what it replaces, and a confirming press. The name stays as it is.
fn update_block(s: &State, k: &Kit, dark: bool) -> El {
    let reason = s.scene_edit_plan().err();
    col()
        .key("scene-update-block")
        .w_full()
        .gap(8.0)
        .child(
            text("Replaces the saved settings with how these devices are set right now. The name stays the same.")
                .key("scene-update-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        )
        .children(reason.as_deref().map(|reason| {
            text(reason)
                .key("scene-save-reason")
                .font(k.ty.text_xsmall)
                .color(k.c.text_base)
                .w_full()
                .wrap()
        }))
        .child(
            row()
                .key("scene-update-row")
                .w_full()
                .center_y()
                .justify_end()
                .gap(8.0)
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut State, tx| {
                            dispatch(s, Msg::Routine(RoutineMsg::CancelRecapture), tx);
                        })
                        .build(k)
                        .key("scene-update-cancel"),
                )
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "scene-save-btn".to_owned(),
                    "Update scene",
                    None,
                    true,
                    reason.is_some(),
                    |s: &mut State, tx| dispatch(s, Msg::SaveSceneEdits, tx),
                )),
        )
}
