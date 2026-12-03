//! The Connect screen: the first thing a new install shows, and where an access token the hub
//! stopped accepting is replaced. The demo home is an explicit second choice here.

use rune::{El, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};

use crate::state::{Msg, State, dispatch};
use crate::view::controls::pill_action_button;
use crate::view::{TITLEBAR_INSET, signal_danger, totem_mark, ty_page_title};

const FORM_WIDTH: f32 = 380.0;

pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let form = &s.connect;

    let field = |label: &'static str, input: El| {
        col()
            .w_full()
            .gap(6.0)
            .child(text(label).font(k.ty.text_xsmall).color(k.c.text_muted))
            .child(input)
    };

    let address = TextInput::new(&form.address)
        .label("Hub address")
        .placeholder(crate::connection::DEFAULT_HUB_URL)
        .width(None)
        .on_edit(|s: &mut State| &mut s.connect.address)
        .on_submit(|s: &mut State, tx| dispatch(s, Msg::SubmitConnect, tx))
        .build(k)
        .key("connect-address");

    let token = TextInput::new(&form.token)
        .label("Access token")
        .placeholder("Paste the access token")
        .secure()
        .width(None)
        .on_edit(|s: &mut State| &mut s.connect.token)
        .on_submit(|s: &mut State, tx| dispatch(s, Msg::SubmitConnect, tx))
        .build(k)
        .key("connect-token");

    let mut card = col()
        .key("connect-form")
        .w(FORM_WIDTH)
        .gap(16.0)
        .child(
            row()
                .center_y()
                .gap(10.0)
                .child(totem_mark(k, dark))
                .child(text("Totem").font(ty_page_title()).color(k.c.text_base)),
        )
        .child(
            col()
                .w_full()
                .gap(6.0)
                .pt(8.0)
                .child(
                    text("Connect to your hub")
                        .key("connect-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text("To see the access token, run totemd token on the computer the hub runs on.")
                        .key("connect-hint")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .w_full()
                        .wrap(),
                ),
        )
        .child(field("Address", address))
        .child(field("Access token", token));

    if let Some(notice) = form.notice.as_deref() {
        card = card.child(
            text(notice)
                .key("connect-notice")
                .role("alert")
                .font(k.ty.text_xsmall)
                .color(signal_danger(k))
                .w_full()
                .wrap(),
        );
    }

    card = card
        .child(
            row().w_full().pt(4.0).child(
                pill_action_button(
                    k,
                    dark,
                    "connect-submit".to_owned(),
                    if form.submitting {
                        "Connecting…"
                    } else {
                        "Connect"
                    },
                    None,
                    true,
                    !form.can_submit(),
                    |s: &mut State, tx| dispatch(s, Msg::SubmitConnect, tx),
                )
                .w_full(),
            ),
        )
        .child(
            el().w_full()
                .h(1.0)
                .mt(8.0)
                .fill(k.c.border_muted)
                .a11y_hidden(),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(
                    text("No hub yet? Try the app with sample devices.")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(
                    Button::new("Explore a demo home")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::ExploreDemo, tx))
                        .build(k)
                        .key("connect-demo"),
                ),
        );

    col()
        .key("connect-screen")
        .role("main")
        .w_full()
        .h_full()
        .fill(k.c.bg_base)
        .child(
            el().key("connect-titlebar")
                .w_full()
                .h(TITLEBAR_INSET.max(12.0))
                .window_drag(),
        )
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .center()
                .pb(48.0)
                .child(card),
        )
}
