//! Scenes sub-view: capture how the home is right now, then bring it back in one tap.
//!
//! Capture needs no form: the hub numbers each new scene, so the button only has to say "save
//! what is true now". Every row opens a Scene Inspector that lists each Thing in the scene with
//! its raw path, its schema and the exact target state `Activate` would restore, so nothing
//! changes unseen. Opening a row never activates anything: `Activate` stays its own control.

use rune::{Align, Color, El, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Kit, TextInput};
use rune_theme_opencode::icons;

use crate::protocol::human_time_12h;
use crate::state::{Msg, SceneEntryView, SceneInspector, SceneSummary, State, dispatch};
use crate::view::controls::pill_action_button_compact;
use crate::view::{ty_device_title, ty_mono_sm, ty_mono_strong, ty_overline, ty_section_title};

/// Scenes body: a short explainer with the capture action, the open inspector, and the list.
pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let mut pane = col()
        .key("scenes-pane")
        .w_full()
        .gap(16.0)
        .child(scenes_header(k, dark));

    if s.scene_inspector.is_open() {
        pane = pane.child(scene_inspector_card(s, k, dark, &s.scene_inspector));
    }

    pane.child(scenes_card(s, k, dark))
}

/// Title, one-line explainer and the primary capture button.
fn scenes_header(k: &Kit, dark: bool) -> El {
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
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "scene-capture-btn".to_owned(),
                    "Capture current state",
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
                )),
        )
        .child(
            text("Capture how things are right now, then restore it in one tap.")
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
        return card.child(empty_state(k));
    }

    for (index, scene) in s.scenes.iter().enumerate() {
        card = card.child(scene_row(
            k,
            dark,
            scene,
            open_id == Some(scene.id.as_str()),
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
            text("Capture the lights, locks and covers you care about, then bring them back in one tap.")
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
fn scene_row(k: &Kit, dark: bool, scene: &SceneSummary, open: bool) -> El {
    let inspect_id = scene.id.clone();
    let activate_id = scene.id.clone();
    let things = if scene.entries == 1 {
        "1 device".to_owned()
    } else {
        format!("{} devices", scene.entries)
    };
    let meta = match scene.captured_at.as_deref().map(human_time_12h) {
        Some(captured) => format!("{things}, saved at {captured}"),
        None => things,
    };

    row()
        .key(format!("scene-row-{}", scene.id))
        .role("button")
        .label(format!("Open {}", scene.name))
        .checked(open)
        .focusable(true)
        .w_full()
        .min_h(64.0)
        .px(18.0)
        .py(12.0)
        .center_y()
        .justify_between()
        .gap(16.0)
        .fill(if open {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| {
            dispatch(s, Msg::InspectScene(inspect_id.clone()), tx);
        })
        .child(
            col()
                .key(format!("scene-row-text-{}", scene.id))
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(&scene.name)
                        .key(format!("scene-name-{}", scene.id))
                        .font(ty_device_title())
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(meta)
                        .key(format!("scene-meta-{}", scene.id))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(pill_action_button_compact(
            k,
            dark,
            format!("scene-activate-{}", scene.id),
            "Activate",
            None,
            false,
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
        ))
}

/// Scene Inspector / Editor: every Thing and target state inside the scene, plus rename,
/// re-capture, activate and a two-step delete.
fn scene_inspector_card(s: &State, k: &Kit, dark: bool, inspector: &SceneInspector) -> El {
    let total = inspector.entries.len();
    let left_out = inspector.excluded.len();
    let save_reason = s.scene_edit_plan().err();

    let name_input = TextInput::new(&s.scene_name)
        .label("Scene name")
        .placeholder("Name this scene")
        .width(None)
        .on_edit(|s: &mut State| &mut s.scene_name)
        .build(k)
        .key("scene-name-input");

    col()
        .key("scene-inspector")
        .role("complementary")
        .label("Scene inspector")
        .w_full()
        .gap(14.0)
        .padding(18.0)
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_base)
        .child(inspector_header(k, left_out, total))
        .child(name_input)
        .child(
            text("WHAT ACTIVATE RESTORES")
                .key("scene-inspector-entries-label")
                .font(ty_overline())
                .color(k.c.text_muted),
        )
        .child(inspector_entries(k, dark, inspector))
        .child(inspector_actions(k, dark, inspector))
        .child(save_block(k, dark, save_reason))
}

/// Inspector title, the left-out count, and a quiet close control.
fn inspector_header(k: &Kit, left_out: usize, total: usize) -> El {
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
                    text("Scene inspector")
                        .key("scene-inspector-title")
                        .font(ty_section_title())
                        .color(k.c.text_base),
                )
                .child(
                    text(format!("{left_out} of {total} devices left out"))
                        .key("scene-inspector-summary")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            IconButton::new(&icons::CLOSE)
                .label("Close scene inspector")
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::CloseSceneInspector, tx))
                .build(k)
                .key("scene-inspector-close"),
        )
}

/// Every entry the hub reported for this scene, in hub order.
fn inspector_entries(k: &Kit, dark: bool, inspector: &SceneInspector) -> El {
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
        list = list.child(scene_entry_row(k, index, entry, included));
    }

    list
}

/// One inspected entry: include/exclude toggle, Thing label, raw path, schema, target state.
fn scene_entry_row(k: &Kit, index: usize, entry: &SceneEntryView, included: bool) -> El {
    let label = entry.label();
    let state = entry.state_label();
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
        .child(include_toggle(k, index, label.as_str(), included))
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
                    text(entry.target_path.as_str())
                        .key(format!("scene-entry-path-{index}"))
                        .font(ty_mono_sm())
                        .color(detail_color)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(entry.schema.as_str())
                        .key(format!("scene-entry-schema-{index}"))
                        .font(ty_mono_sm())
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
    el().key(format!("scene-entry-toggle-{index}"))
        .role("checkbox")
        .label(format!("Include {label} in this scene"))
        .checked(included)
        .focusable(true)
        .size(20.0, 20.0)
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
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| dispatch(s, Msg::ToggleSceneEntry(index), tx))
        .children(included.then(|| icon(&icons::CHECK, 12.0).color(k.c.icon_base).a11y_hidden()))
}

/// Delete behind a two-step confirm, with Close and Activate beside it.
fn inspector_actions(k: &Kit, dark: bool, inspector: &SceneInspector) -> El {
    let delete_id = inspector.id.clone();
    let activate_id = inspector.id.clone();

    let delete = if inspector.delete_armed {
        row()
            .key("scene-delete-armed")
            .center_y()
            .gap(8.0)
            .child(
                Button::new("Confirm delete")
                    .icon(&icons::TRASH)
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(move |s: &mut State, tx| {
                        dispatch(s, Msg::DeleteScene(delete_id.clone()), tx);
                    })
                    .build(k)
                    .key("scene-delete-confirm-btn"),
            )
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::CancelSceneDelete, tx))
                    .build(k)
                    .key("scene-delete-cancel-btn"),
            )
    } else {
        row().key("scene-delete-idle").center_y().child(
            Button::new("Delete")
                .icon(&icons::TRASH)
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Regular)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::ArmSceneDelete, tx))
                .build(k)
                .key("scene-delete-btn"),
        )
    };

    row()
        .key("scene-inspector-actions")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(delete)
        .child(
            row()
                .key("scene-inspector-primary")
                .center_y()
                .gap(8.0)
                .child(
                    Button::new("Close")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut State, tx| {
                            dispatch(s, Msg::CloseSceneInspector, tx);
                        })
                        .build(k)
                        .key("scene-close-btn"),
                )
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "scene-inspector-activate".to_owned(),
                    "Activate",
                    None,
                    false,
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

/// Save changes, the exact reason it is blocked, and plainly what saving does.
fn save_block(k: &Kit, dark: bool, save_reason: Option<String>) -> El {
    col()
        .key("scene-save-block")
        .w_full()
        .gap(6.0)
        .child(
            row()
                .key("scene-save-row")
                .w_full()
                .center_y()
                .child(pill_action_button_compact(
                    k,
                    dark,
                    "scene-save-btn".to_owned(),
                    "Save changes",
                    None,
                    true,
                    save_reason.is_some(),
                    |s: &mut State, tx| dispatch(s, Msg::SaveSceneEdits, tx),
                )),
        )
        .children(save_reason.map(|reason| {
            text(reason)
                .key("scene-save-reason")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
        }))
        .child(
            text("Re-captures this scene from how your home is right now, keeping only the devices you left checked, and applies the new name.")
                .key("scene-save-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        )
}

