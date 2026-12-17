//! Empty states for Home and Routines.

use rune::{Align, El, col, text};

use crate::view::Kit;
use crate::state::{SessionState, Msg, State, dispatch};
use crate::view::controls::pill_action_button_compact;

/// Home's body when the hub has reported no devices.
pub(super) fn no_devices(s: &State, k: &Kit, dark: bool) -> El {
    let (title, detail, action) = match &s.connection {
        SessionState::Connecting(_) => (
            "Connecting to your hub",
            "Devices appear here once it answers.",
            false,
        ),
        SessionState::Offline { .. } => (
            "Can't load devices",
            "They show here once the hub can be reached again.",
            false,
        ),
        _ => (
            "No devices yet",
            "Integrations bring in your lights, locks and sensors.",
            true,
        ),
    };

    let mut block = col()
        .key("home-empty")
        .w_full()
        .py(72.0)
        .center()
        .gap(6.0)
        .child(
            text(title)
                .key("home-empty-title")
                .font(k.ty.ui_medium)
                .color(k.c.text_base),
        )
        .child(
            text(detail)
                .key("home-empty-detail")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .align(Align::Center)
                .w_full()
                .wrap(),
        );
    if action {
        block = block.child(col().pt(12.0).child(pill_action_button_compact(
            k,
            dark,
            "home-empty-integrations".to_owned(),
            "Add an integration",
            Some(&rune_theme_opencode::icons::PLUS),
            false,
            false,
            |s: &mut State, tx| {
                dispatch(s, Msg::Manage(crate::manage::ManageMsg::OpenPicker), tx);
            },
        )));
    }
    block
}

pub(super) fn no_routines(k: &Kit) -> El {
    col()
        .key("routines-empty")
        .w_full()
        .py(56.0)
        .center()
        .gap(4.0)
        .child(
            text("No routines yet")
                .font(k.ty.ui_medium)
                .color(k.c.text_muted),
        )
        .child(
            text("Add a routine and your home will take care of the rest.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint),
        )
}
