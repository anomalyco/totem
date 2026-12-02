//! Scenes sub-view: capture how the home is right now, then bring it back in one tap.
//!
//! Capture needs no form: the hub numbers each new scene, so the button only has to say "save
//! what is true now". Rows are read-only; activating a scene is the single action offered.

use rune::{Color, El, col, el, row, text};
use rune_kit::Kit;
use rune_theme_opencode::icons;

use crate::protocol::human_time_12h;
use crate::state::{Msg, SceneSummary, State, dispatch};
use crate::view::controls::pill_action_button_compact;
use crate::view::{ty_device_title, ty_section_title};

/// Scenes body: a short explainer with the capture action, above the captured list.
pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    col()
        .key("scenes-pane")
        .w_full()
        .max_w(860.0)
        .gap(16.0)
        .child(scenes_header(k, dark))
        .child(scenes_card(s, k, dark))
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
        card = card.child(scene_row(k, dark, scene));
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

fn empty_state(k: &Kit) -> El {
    col()
        .key("scenes-empty")
        .w_full()
        .py(56.0)
        .center()
        .gap(4.0)
        .child(
            text("No scenes yet")
                .key("scenes-empty-title")
                .font(k.ty.ui_medium)
                .color(k.c.text_muted),
        )
        .child(
            text("Capture the lights, locks and covers you care about, then bring them back in one tap.")
                .key("scenes-empty-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .w_full()
                .wrap(),
        )
}

/// One read-only scene row with its single Activate action.
fn scene_row(k: &Kit, dark: bool, scene: &SceneSummary) -> El {
    let activate_id = scene.id.clone();
    let things = if scene.entries == 1 {
        "1 thing".to_owned()
    } else {
        format!("{} things", scene.entries)
    };
    let meta = match scene.captured_at.as_deref().map(human_time_12h) {
        Some(captured) => format!("{things} · captured {captured}"),
        None => things,
    };

    row()
        .key(format!("scene-row-{}", scene.id))
        .w_full()
        .min_h(64.0)
        .px(18.0)
        .py(12.0)
        .center_y()
        .justify_between()
        .gap(16.0)
        .fill(Color::TRANSPARENT)
        .hover(k.c.hover)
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
