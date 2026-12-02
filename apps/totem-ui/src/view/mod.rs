//! Pure functional Rune view layer (`fn view(&State, &mut Cx<State>) -> El`).
//!
//! Modern consumer-first home app with a clean 4-item left rail (Home, Timeline,
//! Routines, System), human room list, tactile full-pill controls, visual vertical
//! Timeline, and plain-English approval requests.

mod controls;
mod home;
mod requests;
mod system;
mod timeline;

use rune::{Color, ColorScheme, Cx, El, Icon, ScrollSpec, TextStyle, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Kit};
use rune_theme_opencode::icons;

use crate::state::{ConnectionStatus, Msg, Section, State, dispatch};

pub(super) const RAIL_WIDTH: f32 = 224.0;
pub(super) const HEADER_HEIGHT: f32 = 52.0;
pub(super) const INSPECTOR_WIDTH: f32 = 388.0;
pub(super) const GUTTER: f32 = 28.0;

/// Resolves whether the current appearance is dark.
pub fn is_dark(s: &State, cx: &Cx<State>) -> bool {
    match s.color_scheme {
        ColorScheme::Dark => true,
        ColorScheme::Light => false,
        ColorScheme::System => cx.system_dark(),
    }
}

/// Pure view entry point for native, web (`wasm32`), and headless snaps.
pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    let dark = is_dark(s, cx);
    let k = rune_theme_opencode::kit(dark);
    let [safe_top, safe_right, safe_bottom, safe_left] = cx.safe_area();

    let main_pane = match s.section {
        Section::Home => home::view(s, k, dark),
        Section::Requests => requests::view(s, k, dark),
        Section::Timeline => timeline::view(s, k, dark),
        Section::Routines => system::routines_view(s, k, dark),
        Section::System => system::system_view(s, k, dark),
    };

    let shell = row()
        .key("totem-shell")
        .role("main")
        .w_full()
        .h_full()
        .pt(safe_top)
        .pr(safe_right)
        .pb(safe_bottom)
        .pl(safe_left)
        .fill(k.c.bg_base)
        .child(left_rail(s, k, dark))
        .child(el().key("rail-sep").w(1.0).h_full().fill(k.c.border_muted).a11y_hidden())
        .child(main_pane);

    rune_kit::root(shell, [])
}

fn left_rail(s: &State, k: &Kit, dark: bool) -> El {
    let header = row()
        .key("rail-header")
        .w_full()
        .h(HEADER_HEIGHT)
        .px(16.0)
        .center_y()
        .justify_between()
        .window_drag()
        .child(
            row()
                .key("brand")
                .center_y()
                .gap(9.0)
                .child(totem_mark(k, dark))
                .child(
                    text("Totem")
                        .key("brand-name")
                        .font(ty_page_title())
                        .color(k.c.text_base),
                ),
        )
        .child(
            IconButton::new(&icons::APPEARANCE)
                .label(if dark {
                    "Switch to light theme"
                } else {
                    "Switch to dark theme"
                })
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Regular)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::ToggleColorScheme, tx))
                .build(k)
                .key("theme-toggle"),
        );

    let mut nav = col().key("rail-nav").w_full().px(10.0).pt(12.0).pb(12.0).gap(3.0);
    for section in Section::RAIL {
        let selected = s.section == section
            || (section == Section::Home && s.section == Section::Requests);
        let (glyph, trailing_count, attention) = match section {
            Section::Home => (
                &icons::CUBE,
                if s.approvals.is_empty() {
                    None
                } else {
                    Some(s.approvals.len())
                },
                !s.approvals.is_empty(),
            ),
            Section::Timeline => (&icons::WAVEFORM, None, false),
            Section::Routines => (&icons::BRANCH, None, false),
            Section::System => (&icons::SERVER, None, false),
            Section::Requests => (&icons::SHIELD, None, false),
        };
        nav = nav.child(nav_row(k, dark, section, glyph, selected, trailing_count, attention));
    }

    let mut rooms = col()
        .key("rail-rooms")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .px(10.0)
        .pt(12.0)
        .pb(12.0)
        .gap(2.0);

    rooms = rooms.child(
        row()
            .key("rooms-heading")
            .w_full()
            .h(26.0)
            .px(10.0)
            .center_y()
            .child(
                text("ROOMS")
                    .font(ty_overline())
                    .color(k.c.text_muted),
            ),
    );

    let room_filter_active = matches!(
        s.section,
        Section::Home | Section::Requests | Section::Timeline
    );

    rooms = rooms.child(room_row(
        k,
        "room-all",
        "All rooms",
        s.things.len(),
        s.selected_room.is_none() && room_filter_active,
        None,
    ));

    for room in s.rooms() {
        let selected =
            room_filter_active && s.selected_room.as_deref() == Some(room.prefix.as_str());
        rooms = rooms.child(room_row(
            k,
            &format!("room-{}", room.prefix),
            &room.label,
            room.count,
            selected,
            Some(room.prefix),
        ));
    }

    let (dot_color, status_label, sub_label) = match &s.connection {
        ConnectionStatus::Connected { .. } => {
            (signal_ok(k), s.connection.label(), s.config.host_label().to_owned())
        }
        ConnectionStatus::Connecting => {
            (signal_warn(k, dark), s.connection.label(), s.config.host_label().to_owned())
        }
        ConnectionStatus::Offline { preview: true, .. } => (
            signal_ok(k),
            s.connection.label(),
            "Local home snapshot".to_owned(),
        ),
        ConnectionStatus::Offline { preview: false, .. } => (
            signal_danger(k),
            s.connection.label(),
            s.config.host_label().to_owned(),
        ),
    };

    let footer = row()
        .key("rail-footer")
        .w_full()
        .px(16.0)
        .py(12.0)
        .center_y()
        .justify_between()
        .gap(6.0)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .key("conn-row")
                        .center_y()
                        .gap(7.0)
                        .child(status_dot(dot_color))
                        .child(
                            text(status_label)
                                .font(k.ty.text_xsmall_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink(),
                        ),
                )
                .child(
                    text(sub_label)
                        .key("conn-host")
                        .pl(13.0)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        )
        .children((!s.connection.is_connected()).then(|| {
            IconButton::new(&icons::REFRESH)
                .label("Connect to Totem hub")
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::RetryConnect, tx))
                .build(k)
                .key("conn-retry")
        }));

    col()
        .key("left-rail")
        .role("navigation")
        .label("Primary navigation")
        .w(RAIL_WIDTH)
        .h_full()
        .fill(k.c.bg_deep)
        .child(header)
        .child(el().key("rail-hdr-sep").w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
        .child(nav)
        .child(el().key("rail-nav-sep").w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
        .child(rooms)
        .child(el().key("rail-ftr-sep").w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
        .child(footer)
}

fn totem_mark(k: &Kit, dark: bool) -> El {
    let accent = rune_theme_opencode::brand(dark);
    el().key("totem-mark")
        .size(22.0, 22.0)
        .center()
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(icon(&icons::CUBE, 13.0).color(accent).a11y_hidden())
        .a11y_hidden()
}

fn nav_row(
    k: &Kit,
    dark: bool,
    section: Section,
    glyph: &'static Icon,
    selected: bool,
    count: Option<usize>,
    attention: bool,
) -> El {
    let icon_color = if selected {
        k.c.icon_base
    } else {
        k.c.icon_muted
    };
    let text_color = if selected {
        k.c.text_base
    } else {
        k.c.text_muted
    };

    let trailing = count.map(|n| {
        row()
            .center_y()
            .gap(5.0)
            .children(attention.then(|| status_dot(signal_warn(k, dark))))
            .child(
                text(n.to_string())
                    .font(ty_mono_sm())
                    .color(if attention {
                        signal_warn(k, dark)
                    } else {
                        k.c.text_muted
                    }),
            )
    });

    row()
        .key(section.key())
        .role("tab")
        .label(section.title())
        .checked(selected)
        .focusable(true)
        .w_full()
        .h(32.0)
        .px(10.0)
        .center_y()
        .gap(9.0)
        .radius(k.radius.lg)
        .fill(if selected {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| dispatch(s, Msg::SelectSection(section), tx))
        .child(icon(glyph, 15.0).color(icon_color).a11y_hidden())
        .child(
            text(section.title())
                .font(k.ty.ui)
                .color(text_color)
                .grow(1.0)
                .truncate()
                .shrink()
                .a11y_hidden(),
        )
        .children(trailing.map(El::a11y_hidden))
}

fn room_row(
    k: &Kit,
    key: &str,
    label: &str,
    count: usize,
    selected: bool,
    prefix: Option<String>,
) -> El {
    let label_color = if selected {
        k.c.text_base
    } else {
        k.c.text_muted
    };

    row()
        .key(key)
        .role("button")
        .label(label)
        .checked(selected)
        .focusable(true)
        .w_full()
        .h(30.0)
        .px(10.0)
        .center_y()
        .justify_between()
        .gap(8.0)
        .radius(k.radius.lg)
        .fill(if selected {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press_tx(move |s: &mut State, tx| {
            dispatch(s, Msg::SelectRoom(prefix.clone()), tx);
        })
        .child(
            text(label)
                .font(k.ty.ui)
                .color(label_color)
                .grow(1.0)
                .truncate()
                .shrink()
                .a11y_hidden(),
        )
        .child(
            text(count.to_string())
                .font(ty_mono_sm())
                .color(k.c.text_muted)
                .a11y_hidden(),
        )
}

/// Shared 52 pt top header bar aligned cleanly with the left rail header.
pub(super) fn workspace_header(k: &Kit, title: &str, subtitle_chip: Option<&str>, trailing: El) -> El {
    let mut left = row().key("hdr-left").center_y().gap(8.0).shrink();
    left = left.child(
        text(title)
            .key("hdr-title")
            .font(ty_page_title())
            .color(k.c.text_base),
    );
    if let Some(room_label) = subtitle_chip {
        left = left
            .child(
                text("·")
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .a11y_hidden(),
            )
            .child(
                row()
                    .key("hdr-room-clear")
                    .role("button")
                    .label(format!("Clear {room_label} filter"))
                    .focusable(true)
                    .h(24.0)
                    .px(9.0)
                    .center_y()
                    .gap(5.0)
                    .radius(12.0)
                    .fill(k.c.layer_02)
                    .hover(k.c.hover)
                    .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::SelectRoom(None), tx))
                    .child(
                        text(room_label)
                            .font(k.ty.text_xsmall_medium)
                            .color(k.c.text_base)
                            .a11y_hidden(),
                    )
                    .child(
                        icon(&icons::XMARK_SMALL, 11.0)
                            .color(k.c.icon_muted)
                            .a11y_hidden(),
                    ),
            );
    }

    col()
        .key("workspace-header")
        .w_full()
        .child(
            row()
                .w_full()
                .h(HEADER_HEIGHT)
                .px(GUTTER)
                .center_y()
                .justify_between()
                .gap(12.0)
                .window_drag()
                .child(left)
                .child(trailing),
        )
        .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
}

/// Optional dismissible error bar rendered beneath the header when a transport/API error occurs.
pub(super) fn error_banner(s: &State, k: &Kit) -> Option<El> {
    let msg = s.last_error.as_deref()?;
    Some(
        col()
            .key("error-banner")
            .role("alert")
            .w_full()
            .fill(k.c.danger.bg)
            .child(
                row()
                    .w_full()
                    .px(GUTTER)
                    .py(8.0)
                    .center_y()
                    .justify_between()
                    .gap(12.0)
                    .child(
                        text(msg)
                            .font(k.ty.text_xsmall)
                            .color(k.c.danger.fg)
                            .grow(1.0)
                            .min_w(0.0)
                            .truncate()
                            .shrink(),
                    )
                    .child(
                        Button::new("Dismiss")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::DismissError, tx))
                            .build(k)
                            .key("error-dismiss"),
                    ),
            )
            .child(el().w_full().h(1.0).fill(k.c.danger.border).a11y_hidden()),
    )
}

/// Crisp 6 pt circular status indicator dot.
pub(super) fn status_dot(color: Color) -> El {
    el().size(6.0, 6.0).radius(3.0).fill(color).a11y_hidden()
}

pub(super) fn signal_ok(k: &Kit) -> Color {
    k.c.success.fg
}

pub(super) fn signal_warn(k: &Kit, dark: bool) -> Color {
    if dark {
        k.c.warning.fg
    } else {
        rune_theme_opencode::scale("amber", false, 11)
    }
}

pub(super) fn signal_danger(k: &Kit) -> Color {
    k.c.danger.fg
}

pub(super) const fn ty_page_title() -> TextStyle {
    TextStyle::new(15.0, 580.0).lh(20.0).tracking(-0.15)
}

pub(super) const fn ty_section_title() -> TextStyle {
    TextStyle::new(13.5, 560.0).lh(18.0).tracking(-0.08)
}

pub(super) const fn ty_device_title() -> TextStyle {
    TextStyle::new(14.0, 520.0).lh(19.0).tracking(-0.05)
}

pub(super) const fn ty_overline() -> TextStyle {
    TextStyle::new(10.5, 550.0).lh(14.0).tracking(0.6)
}

pub(super) const fn ty_mono() -> TextStyle {
    TextStyle::new(11.5, 400.0).mono().lh(17.0)
}

pub(super) const fn ty_mono_strong() -> TextStyle {
    TextStyle::new(12.0, 520.0).mono().lh(17.0)
}

pub(super) const fn ty_mono_sm() -> TextStyle {
    TextStyle::new(11.0, 400.0).mono().lh(15.0)
}
