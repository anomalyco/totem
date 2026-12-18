//! The Connect screen: the first thing a new install shows, and where an access token the hub
//! stopped accepting is replaced. The demo home is an explicit second choice here.

use rune::{El, ScrollSpec, Tx, col, el, row, text, text_input};
use rune_kit::{ControlSize, IconButton, IconButtonVariant};
use rune_theme_opencode::icons;

use crate::state::{Msg, State, dispatch};
use crate::view::controls::pill_action_button;
use crate::view::{Kit, TITLEBAR_INSET, signal_danger, wrath_mark, ty_mono_strong, ty_page_title};

const FORM_WIDTH: f32 = 380.0;
/// What a person types on the hub's computer to see the access token.
const TOKEN_COMMAND: &str = "wrathd token";

pub(super) fn view(s: &State, k: &Kit, dark: bool, window_height: f32) -> El {
    let form = &s.connect;
    // Safari can keep the canvas at full height behind the software keyboard.
    // A browser that already resized the canvas needs no additional inset.
    let covered = (window_height - form.visible_height.unwrap_or(window_height)).max(0.0);

    let field = |label: &'static str, input: El| {
        col()
            .w_full()
            .gap(6.0)
            .child(text(label).font(k.ty.text_xsmall).color(k.c.text_muted))
            .child(input)
    };

    let address = row()
        .w_full()
        .h(46.0)
        .px(14.0)
        .center_y()
        .radius(14.0)
        .fill(super::surface::control(dark))
        .child(
            text_input(&form.address, k.ty.ui)
                .key("connect-address")
                .label("Hub address")
                .color(k.c.text_base)
                .placeholder(crate::connection::DEFAULT_HUB_URL, k.c.text_muted)
                .on_edit(|s: &mut State| &mut s.connect.address)
                .on_submit(|s: &mut State, tx| dispatch(s, Msg::SubmitConnect, tx))
                .grow(1.0)
                .min_w(0.0),
        );

    let token = row()
        .w_full()
        .h(46.0)
        .px(14.0)
        .center_y()
        .radius(14.0)
        .fill(super::surface::control(dark))
        .child(
            text_input(&form.token, k.ty.ui)
                .key("connect-token")
                .label("Access token")
                .secure()
                .color(k.c.text_base)
                .placeholder("Paste the access token", k.c.text_muted)
                .on_edit(|s: &mut State| &mut s.connect.token)
                .on_submit(|s: &mut State, tx| dispatch(s, Msg::SubmitConnect, tx))
                .grow(1.0)
                .min_w(0.0),
        );

    let mut card = col()
        .key("connect-form")
        .w_full()
        .max_w(FORM_WIDTH)
        .gap(16.0)
        .child(
            row()
                .center_y()
                .gap(10.0)
                .child(wrath_mark(k))
                .child(text("Wrath").font(ty_page_title()).color(k.c.text_base)),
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
                ),
        )
        // The desktop app on the hub's own computer signs in with the hub's own token.
        .children(s.connection.local_hub().filter(|_| !form.fixed_address).map(|url| local_hub_offer(k, dark, url, s.connection.submitting())))
        .child(
            col()
                .w_full()
                .gap(6.0)
                .child(
                    text("To see the access token, run this on the computer the hub runs on:")
                        .key("connect-hint")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .w_full()
                        .wrap(),
                )
                .child(
                    row()
                        .key("connect-command")
                        .w_full()
                        .h(k.target_size(34.0))
                        .pl(12.0)
                        .pr(4.0)
                        .mt(2.0)
                        .center_y()
                        .justify_between()
                        .radius(k.radius.lg)
                        .fill(super::surface::control(dark))
                        .child(
                            text(TOKEN_COMMAND)
                                .key("connect-command-text")
                                .font(ty_mono_strong())
                                .color(k.c.text_base)
                                .selectable(true),
                        )
                        .child(
                            IconButton::new(&icons::COPY)
                                .label("Copy the command")
                                .variant(IconButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(|_: &mut State, tx: &mut Tx| tx.copy(TOKEN_COMMAND.to_owned()))
                                .build(k)
                                .min_h(k.min_target())
                                .min_w(k.min_target())
                                .key("connect-command-copy"),
                        ),
                ),
        )
        // The web app served by the hub talks to the page's own address: only the token is asked.
        .children((!form.fixed_address).then(|| field("Address", address)))
        .child(field("Access token", token));

    if let Some(notice) = s.connection.notice() {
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
                    if s.connection.submitting() {
                        "Connecting…"
                    } else {
                        "Connect"
                    },
                    None,
                    true,
                    !s.can_submit(),
                    |s: &mut State, tx| dispatch(s, Msg::SubmitConnect, tx),
                )
                .w_full(),
            ),
        )
        .children((cfg!(target_os = "ios") && !form.fixed_address).then(|| {
            pill_action_button(
                k,
                dark,
                "connect-scan-qr".to_owned(),
                if form.scanning { "Opening camera…" } else { "Scan QR code" },
                None,
                false,
                form.scanning || s.connection.submitting(),
                |s: &mut State, tx| dispatch(s, Msg::StartQrScan, tx),
            )
            .w_full()
        }))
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
                    pill_action_button(
                        k,
                        dark,
                        "connect-demo".to_owned(),
                        "Explore a demo home",
                        None,
                        false,
                        false,
                        |s: &mut State, tx| dispatch(s, Msg::ExploreDemo, tx),
                    ),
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
                .key("connect-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .px(20.0)
                // Flexible space collapses before the card overflows, keeping the top reachable.
                .child(el().grow(1.0))
                .child(row().w_full().center().child(card))
                .child(el().grow(1.0))
                .child(el().key("connect-bottom-inset").w_full().h(48.0 + covered).a11y_hidden()),
        )
}

/// "Connect to the hub on this Mac": one press, no typing. The token is read from the hub's own
/// files on this computer, the way the wrath command finds it.
fn local_hub_offer(k: &Kit, dark: bool, url: &str, submitting: bool) -> El {
    col()
        .key("connect-local")
        .w_full()
        .gap(8.0)
        .pt(4.0)
        .child(
            pill_action_button(
                k,
                dark,
                "connect-local-submit".to_owned(),
                if submitting { "Connecting…" } else { LOCAL_HUB_LABEL },
                None,
                true,
                submitting,
                |s: &mut State, tx| dispatch(s, Msg::ConnectLocalHub, tx),
            )
            .w_full(),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(text("A hub is running here at").font(k.ty.text_xsmall).color(k.c.text_muted))
                .child(
                    text(crate::connection::display_host(url))
                        .key("connect-local-address")
                        .font(ty_mono_strong())
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .child(
            el().w_full()
                .h(1.0)
                .mt(8.0)
                .fill(k.c.border_muted)
                .a11y_hidden(),
        )
}

/// The offer's words. The desktop app ships for macOS; on another system it names the
/// computer instead.
pub(crate) const LOCAL_HUB_LABEL: &str = if cfg!(target_os = "macos") {
    "Connect to the hub on this Mac"
} else {
    "Connect to the hub on this computer"
};
