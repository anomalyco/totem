//! What Home shows before there is anything to control: still connecting, cut off from the
//! hub, or a new hub with no devices yet. Each state names the next step.

use rune::{Align, El, col, text};
use rune_kit::Kit;

use crate::state::{ConnectionStatus, Msg, Section, State, SystemTab, dispatch};
use crate::view::controls::pill_action_button_compact;

/// Home's body when the hub has reported no devices.
pub(super) fn no_devices(s: &State, k: &Kit, dark: bool) -> El {
    let (title, detail, action) = match &s.connection {
        ConnectionStatus::Connecting => (
            "Connecting to your hub",
            "Devices appear here once it answers.",
            false,
        ),
        ConnectionStatus::Offline { preview: false, .. } => (
            "Can't load devices",
            "They show here once the hub can be reached again.",
            false,
        ),
        _ => (
            "No devices yet",
            "Add an integration to bring in lights, locks and sensors.",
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
            "Go to Integrations",
            None,
            false,
            false,
            |s: &mut State, tx| {
                dispatch(s, Msg::SelectSection(Section::System), tx);
                dispatch(s, Msg::SelectSystemTab(SystemTab::Integrations), tx);
            },
        )));
    }
    block
}
