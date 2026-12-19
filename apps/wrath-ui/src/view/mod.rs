//! Pure functional Rune view layer (`fn view(&State, &mut Cx<State>) -> El`).
//!
//! Home app shell: a 4-item left rail (Home, Activity, Routines, Settings), the room list,
//! the connection banner, and the Connect screen that replaces the shell until a hub (or the
//! demo home) is chosen.

mod connect;
mod controls;
mod controls_devices;
mod empty;
mod home;
mod integrations;
mod integrations_add;
mod requests;
mod rooms;
mod routines;
mod routines_dryrun;
mod routines_scenes;
mod surface;
mod system;
mod timeline;

use rune::{Color, ColorScheme, Cx, El, Icon, ScrollSpec, TextStyle, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, TextInput};
use rune_theme_opencode::icons;

use crate::state::{Msg, Section, SessionState, State, dispatch};
use crate::view::controls::pill_action_button;

pub(super) const RAIL_WIDTH: f32 = 224.0;
pub(super) const HEADER_HEIGHT: f32 = 52.0;
pub(super) const INSPECTOR_WIDTH: f32 = 388.0;
pub(super) const GUTTER: f32 = 28.0;
/// The side margin of a narrow window, its header's and its pages' alike.
pub(super) const NARROW_GUTTER: f32 = 14.0;

/// Top inset reserved for the macOS window controls.
///
/// Both the left rail and every workspace header reserve it, so their bottom rules land on one
/// continuous line across the window instead of stepping at the rail edge.
#[cfg(target_os = "macos")]
pub(super) const TITLEBAR_INSET: f32 = 36.0;
/// Top inset reserved for the macOS window controls (zero off macOS).
#[cfg(not(target_os = "macos"))]
pub(super) const TITLEBAR_INSET: f32 = 0.0;

/// Resolves whether the current appearance is dark.
pub fn is_dark(s: &State, cx: &Cx<State>) -> bool {
    match s.color_scheme {
        ColorScheme::Dark => true,
        ColorScheme::Light => false,
        ColorScheme::System => cx.system_dark(),
    }
}

/// Pure view entry point for native, web (`wasm32`), and headless snaps.
///
/// The app reads left to right, as its words do. Names keep the direction of their own letters
/// (an Arabic room reads right to left), but a name never moves its row: without a direction
/// set, a text would take its first letter's, and an Arabic heading or rail entry would sit at
/// the right of its box.
///
/// Return presses the focused control, as on a web page, and Space does too; a text field
/// keeps Return for itself.
pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    cx.press_on_return();
    screen(s, cx).dir(rune::Direction::Ltr)
}

fn screen(s: &State, cx: &mut Cx<State>) -> El {
    let dark = is_dark(s, cx);
    let (window_w, window_h) = cx.window_size();
    let k = &Kit {
        theme: rune_theme_opencode::kit(dark),
        narrow: window_w < home::NARROW_WIDTH,
        compact_phone: window_w < 390.0,
        dark,
        demo: s.connection.is_demo(),
        room_picker: room_filter_applies(s.section),
        room_picker_open: s.room_picker_open,
    };
    let [safe_top, safe_right, safe_bottom, safe_left] = cx.safe_area();
    let keyboard_inset = cx.keyboard_inset();

    #[cfg(target_os = "ios")]
    {
        let visible = !s.connection.form_open();
        let selected = match s.section {
            Section::Home | Section::Requests => 0,
            Section::Timeline => 1,
            Section::Routines => 2,
            Section::System => 3,
        };
        wrath_ios_qr::sync_tab_bar(visible, selected, s.approvals.len(), dark);
    }

    if s.connection.form_open() {
        let screen = surface::style_canvas(
            col()
                .w_full()
                .h_full()
                .pt(safe_top)
                .pr(safe_right)
                .pb(safe_bottom.max(keyboard_inset))
                .pl(safe_left),
            dark,
        )
        .child(connect::view(s, k, dark, (window_h - keyboard_inset).max(0.0)));
        return rune_kit::root(screen, Vec::new());
    }

    let mut overlays = Vec::new();
    let main_pane = match s.section {
        Section::Home => home::view(s, k, dark, window_w),
        Section::Requests => requests::view(s, k, dark),
        Section::Timeline => timeline::view(s, k, dark),
        Section::Routines => routines::view(s, k, dark),
        Section::System => system::system_view(s, k, dark, &mut overlays),
    };

    if s.home_switcher_open {
        build_home_switcher_dialog(s, k, dark, window_w, &mut overlays);
    }

    if k.narrow {
        // A phone-width window: no rail. Sections move to a bar along the bottom, and the
        // header's title opens the room list (see `workspace_header`).
        if k.room_picker_open && k.room_picker {
            build_room_picker_dialog(s, k, window_w, &mut overlays);
        }
        let mut shell = surface::style_canvas(
            col()
                .key("wrath-shell")
                .role("main")
                .w_full()
                .h_full()
                .pt(safe_top)
                .pr(safe_right)
                .pl(safe_left),
            dark,
        )
        .child(
                row()
                    .key("compact-pane")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .child(main_pane),
            );
        // On iOS, a native SwiftUI/UIKit UITabBar provides the floating Liquid Glass tab bar
        // above this canvas so content scrolls directly underneath it.
        if !cfg!(target_os = "ios") {
            shell = shell.child(bottom_nav(s, k, dark, safe_bottom));
        }
        return rune_kit::root(shell, overlays);
    }

    let shell = row()
        .key("wrath-shell")
        .role("main")
        // A wide window shows rooms in the rail: a sheet opened while it was narrow is closed,
        // so it doesn't come back by itself when the window narrows again.
        .on_layout_tx(|s: &mut State, _, tx| {
            if s.room_picker_open {
                dispatch(s, Msg::CloseRoomPicker, tx);
            }
        })
        .w_full()
        .h_full()
        .pt(safe_top)
        .pr(safe_right)
        .pb(safe_bottom)
        .pl(safe_left)
        .child(left_rail(s, k, dark))
        .child(el().key("rail-sep").w(1.0).h_full().fill(k.c.border_muted).a11y_hidden())
        .child(main_pane);

    rune_kit::root(surface::style_canvas(shell, dark), overlays)
}

fn left_rail(s: &State, k: &Kit, dark: bool) -> El {
    let header = row()
        .key("rail-header")
        .w_full()
        .h(HEADER_HEIGHT + TITLEBAR_INSET)
        .px(16.0)
        .center_y()
        .justify_between()
        .window_drag()
        .child(
            row()
                .key("brand")
                .center_y()
                .gap(9.0)
                .child(wrath_mark(k))
                .child(
                    text("Wrath")
                        .key("brand-name")
                        .font(ty_page_title())
                        .color(k.c.text_base),
                )
                .children(s.connection.is_demo().then(|| demo_tag(k))),
        )
        .child(
            k.icon_action(
                &icons::APPEARANCE,
                if dark { "Switch to light theme" } else { "Switch to dark theme" },
            )
            .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::ToggleColorScheme, tx))
            .key("theme-toggle"),
        );

    let mut nav = col().key("rail-nav").w_full().px(10.0).pt(12.0).pb(12.0).gap(3.0);
    for section in Section::RAIL {
        let selected = s.section == section
            || (section == Section::Home && s.section == Section::Requests);
        let (glyph, trailing_count, attention) = match section {
            Section::Home => (
                &surface::ICON_HOME,
                if s.approvals.is_empty() {
                    None
                } else {
                    Some(s.approvals.len())
                },
                !s.approvals.is_empty(),
            ),
            Section::Timeline => (&surface::ICON_CLOCK, None, false),
            Section::Routines => (&surface::ICON_BOLT, None, false),
            Section::System => (&icons::SETTINGS_GEAR, None, false),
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

    let room_filter_active = room_filter_applies(s.section);

    rooms = rooms.child(room_row(
        k,
        "room-all",
        "All rooms",
        s.home_things_count(),
        s.selected_room.is_none() && room_filter_active,
        None,
    ));

    for room in s.rooms() {
        let selected =
            room_filter_active && s.selected_room.as_deref() == Some(room.key.as_str());
        rooms = rooms.child(room_row(
            k,
            &format!("room-{}", room.label),
            &room.label,
            room.count,
            selected,
            Some(room.key.clone()),
        ));
    }

    let (status_color, status_sub) = match &s.connection {
        SessionState::Connected { .. } => (k.c.text_muted, "Connected"),
        SessionState::Connecting(_) => (k.c.text_muted, "Connecting…"),
        SessionState::SignedOut { .. } => (k.c.text_muted, "Not connected"),
        SessionState::Demo => (k.c.text_muted, "Sample devices"),
        SessionState::Offline { .. } => (signal_danger(k), "Offline"),
    };

    let footer = row()
        .key("rail-footer")
        .w_full()
        .px(10.0)
        .py(10.0)
        .center_y()
        .child(
            row()
                .key("home-switcher-btn")
                .role("button")
                .label(format!("Switch home ({})", s.active_home_name()))
                .focusable(true)
                .w_full()
                .px(10.0)
                .py(8.0)
                .center_y()
                .justify_between()
                .gap(8.0)
                .radius(surface::R_CTRL).continuous_corners()
                .fill(Color::TRANSPARENT)
                .hover(k.c.hover)
                .press(k.c.pressed)
                .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::OpenHomeSwitcher, tx))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(s.active_home_name())
                                .key("active-home-name")
                                .font(k.ty.text_xsmall_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink(),
                        )
                        .child(
                            text(status_sub)
                                .key("conn-status-sub")
                                .font(k.ty.small)
                                .color(status_color)
                                .truncate()
                                .shrink(),
                        ),
                )
                .child(
                    icon(&icons::CHEVRON_DOWN, 13.0)
                        .color(k.c.icon_muted)
                        .a11y_hidden(),
                ),
        );

    col()
        .key("left-rail")
        .role("navigation")
        .label("Primary navigation")
        .w(RAIL_WIDTH)
        .h_full()
        .fill(surface::chrome(k.dark))
        .child(header)
        .child(el().key("rail-hdr-sep").w_full().h(1.0).fill(surface::hairline(k.dark)).a11y_hidden())
        .child(nav)
        .child(el().key("rail-nav-sep").w_full().px(14.0).child(el().w_full().h(1.0).fill(surface::hairline(k.dark))).a11y_hidden())
        .child(rooms)
        .child(footer)
}

/// Sections whose lists follow the selected room.
fn room_filter_applies(section: Section) -> bool {
    matches!(section, Section::Home | Section::Requests | Section::Timeline)
}

/// The Rune theme and the chrome for this frame, shared by the pages and their headers.
pub(super) struct Kit {
    theme: &'static rune_kit::Kit,
    narrow: bool,
    compact_phone: bool,
    dark: bool,
    demo: bool,
    room_picker: bool,
    room_picker_open: bool,
}

impl std::ops::Deref for Kit {
    type Target = rune_kit::Kit;

    fn deref(&self) -> &Self::Target {
        self.theme
    }
}

impl Kit {
    fn ctrl_h(&self) -> f32 {
        if self.narrow { surface::H_CTRL_NARROW } else { surface::H_CTRL_WIDE }
    }

    fn hit_h(&self) -> f32 {
        self.target_size(self.ctrl_h())
    }

    fn cap_h(&self) -> f32 {
        self.ctrl_h() - 2.0 * surface::INSET
    }

    fn cap_radius(&self) -> f32 {
        if self.narrow { surface::R_SEGMENT } else { 5.0 }
    }

    /// The painted layer follows the hit box's final width, even for flexible controls.
    fn face(&self, height: f32) -> El {
        let offset = (self.hit_h() - height).max(0.0) / 2.0;
        el().absolute(0.0, offset).w_full().h(height).a11y_hidden()
    }

    fn segment_track(&self, node: El) -> El {
        let inset = (self.hit_h() - self.ctrl_h()) / 2.0;
        let tray = el().pin(Some(0.0), Some(inset), Some(0.0), Some(inset)).a11y_hidden();
        node.min_h(self.hit_h())
            .center_y()
            .px(surface::INSET)
            .child(surface::style_segment_track(tray, self.dark))
    }

    fn segment(&self, active: bool, padding: f32, label: El) -> El {
        let hit = row().h(self.hit_h()).min_w(self.min_target()).px(padding).center();
        let face = self.face(self.cap_h());
        let face = if active {
            surface::style_segment_thumb(face, self.cap_radius(), self.dark)
        } else {
            face.radius(self.cap_radius()).continuous_corners().hover(self.c.hover)
        };
        hit.child(face).child(label)
    }

    fn outset(&self, node: El, active: bool) -> El {
        node.h(self.hit_h()).min_w(self.min_target())
            .child(surface::style_control_outset(self.face(self.ctrl_h()), active, self.dark))
    }

    fn segment_label(&self, active: bool, padding: f32, label: &str) -> El {
        let ink = if active { self.c.text_base } else { self.c.text_muted };
        let label = text(label).font(self.ty.text_xsmall_medium).color(ink).nowrap().a11y_hidden();
        self.segment(active, padding, label)
    }

    /// Preserve the kit's keyboard, focus and disabled states on secondary actions.
    fn secondary(&self, button: Button) -> El {
        self.kit_button(button, None)
    }

    fn destructive(&self, button: Button) -> El {
        self.kit_button(button, Some(surface::crimson(self.dark)))
    }

    fn kit_button(&self, button: Button, ink: Option<Color>) -> El {
        let mut node = button
            .skin_with(move |skin| {
                let skin = skin.fill(Color::TRANSPARENT).shadows(Vec::new()).ring(None).sheen(None);
                if let Some(ink) = ink { skin.ink(ink) } else { skin }
            })
            .build(self)
            .h(self.hit_h())
            .min_w(self.min_target())
            .radius(surface::R_CTRL)
            .continuous_corners();
        // Put the face behind the kit's existing glyph and label.
        node.children.insert(0, surface::style_control_outset(self.face(self.ctrl_h()), false, self.dark));
        node
    }

    fn choice(&self, selected: bool, label: &str) -> El {
        let height = self.ctrl_h();
        let ink = if selected { self.c.text_base } else { self.c.text_muted };
        let face = el().h(height).min_w(self.min_target()).px(12.0).center();
        el().role("radio")
            .label(label)
            .checked(selected)
            .focusable(true)
            .h(self.target_size(height))
            .center()
            .press_scale(0.97)
            .child(
                surface::style_control_outset(face, selected, self.dark)
                    .hover(self.c.hover)
                    .child(text(label).font(self.ty.text_xsmall_medium).color(ink).nowrap().a11y_hidden()),
            )
    }

    fn icon_action(&self, glyph: &'static Icon, label: &str) -> El {
        let target = self.hit_h();
        el().role("button")
            .label(label)
            .help(label)
            .focusable(true)
            .size(target, target)
            .center()
            .press_scale(0.96)
            .child(
                surface::icon_face(self.ctrl_h(), self.dark)
                    .hover(self.c.hover)
                    .child(icon(glyph, 14.0).color(self.c.icon_base).a11y_hidden()),
            )
    }

    fn input(&self, input: TextInput) -> El {
        self.input_well(input.plain().height(self.hit_h()).build(self).px(6.0))
    }

    fn input_well(&self, field: El) -> El {
        let mut field = field.h(self.hit_h());
        field.children.insert(0, surface::style_segment_track(self.face(self.ctrl_h()), self.dark));
        field
    }

    fn page_gutter(&self) -> f32 {
        if self.narrow { NARROW_GUTTER } else { GUTTER }
    }

    /// Minimum hit height for controls whose default size comes from the theme.
    fn min_target(&self) -> f32 {
        if self.narrow { surface::H_TOUCH } else { 0.0 }
    }

    /// Extra bottom padding for scrollable panes so the last item clears the floating iOS tab bar.
    pub(super) fn bottom_scroll_pad(&self) -> f32 {
        if cfg!(target_os = "ios") { 96.0 } else { 24.0 }
    }

    /// Soft bottom fade on scrollable panes so items dissolve gently behind the floating iOS bar.
    pub(super) fn bottom_fade(&self) -> f32 {
        16.0
    }

    fn target_size(&self, desktop: f32) -> f32 {
        desktop.max(self.min_target())
    }
}

/// The section bar along the bottom of a narrow window: the rail's four sections.
fn bottom_nav(s: &State, k: &Kit, dark: bool, safe_bottom: f32) -> El {
    let mut bar = row()
        .key("bottom-nav")
        .role("tablist")
        .label("Sections")
        .w_full()
        .h(56.0 + safe_bottom)
        .pb(safe_bottom)
        .px(6.0)
        .center_y()
        .fill(surface::chrome(dark));
    for section in Section::RAIL {
        let selected = s.section == section
            || (section == Section::Home && s.section == Section::Requests);
        let glyph = match section {
            Section::Home => &surface::ICON_HOME,
            Section::Timeline => &surface::ICON_CLOCK,
            Section::Routines => &surface::ICON_BOLT,
            Section::System | Section::Requests => &icons::SETTINGS_GEAR,
        };
        let waiting = (section == Section::Home && !s.approvals.is_empty())
            .then_some(s.approvals.len());
        let tint = if selected { k.c.text_base } else { k.c.text_muted };
        let label = match waiting {
            Some(n) => format!("{}, {n} waiting for approval", section.title()),
            None => section.title().to_owned(),
        };
        bar = bar.child(
            col()
                .key(format!("bottom-{}", section.key()))
                .role("tab")
                .label(label)
                .checked(selected)
                .focusable(true)
                .grow(1.0)
                .min_w(0.0)
                .h(56.0)
                .center()
                .gap(3.0)
                .children(selected.then(|| {
                    el().absolute(0.0, 0.0).w_full().center().a11y_hidden()
                        .child(el().size(18.0, 1.5).fill(tint))
                }))
                .hover(k.c.hover)
                .press(k.c.pressed)
                .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::SelectSection(section), tx))
                .child(
                    row()
                        .center_y()
                        .gap(4.0)
                        .child(icon(glyph, 17.0).color(tint).a11y_hidden())
                        .children(waiting.map(|n| {
                            text(n.to_string())
                                .font(ty_mono_sm())
                                .color(signal_warn(k, dark))
                                .a11y_hidden()
                        })),
                )
                .child(
                    text(section.title())
                        .font(TextStyle::new(10.0, 500.0).lh(13.0))
                        .color(tint)
                        .truncate()
                        .shrink()
                        .a11y_hidden(),
                ),
        );
    }
    col()
        .key("bottom-nav-wrap")
        .w_full()
        .fill(surface::chrome(dark))
        .child(el().w_full().h(1.0).fill(surface::hairline(dark)).a11y_hidden())
        .child(bar)
}

/// The room list as a sheet, for windows too narrow for the rail.
fn build_room_picker_dialog(s: &State, k: &Kit, window_w: f32, overlays: &mut Vec<El>) {
    let mut list = col().key("room-picker-list").w_full().gap(2.0);
    list = list.child(room_row(
        k,
        "picker-room-all",
        "All rooms",
        s.home_things_count(),
        s.selected_room.is_none(),
        None,
    ));
    for room in s.rooms() {
        let selected = s.selected_room.as_deref() == Some(room.key.as_str());
        list = list.child(room_row(
            k,
            &format!("picker-room-{}", room.label),
            &room.label,
            room.count,
            selected,
            Some(room.key.clone()),
        ));
    }
    Dialog::new("room-picker", "Rooms")
        .open(true)
        .fit()
        .width((window_w - 32.0).clamp(240.0, 360.0))
        .on_close(|s: &mut State| {
            let _ = crate::state::update(s, Msg::ToggleRoomPicker);
        })
        .child(
            col()
                .w_full()
                .px(10.0)
                .pb(14.0)
                .gap(8.0)
                .max_h(480.0)
                .scroll(ScrollSpec::default())
                .child(list)
                .child(el().w_full().h(1.0).fill(surface::hairline(k.dark)).a11y_hidden())
                .child(
                    row()
                        .key("room-picker-switch-home")
                        .role("button")
                        .label("Switch home")
                        .focusable(true)
                        .w_full()
                        .h(44.0)
                        .px(12.0)
                        .center_y()
                        .gap(10.0)
                        .radius(surface::R_CTRL).continuous_corners()
                        .hover(k.c.hover)
                        .press(k.c.pressed)
                        .on_press(|s: &mut State, tx: &mut Tx| {
                            s.room_picker_open = false;
                            dispatch(s, Msg::OpenHomeSwitcher, tx);
                        })
                        .child(icon(&surface::ICON_HOME, 16.0).color(k.c.text_muted).a11y_hidden())
                        .child(text("Switch home").font(k.ty.ui_medium).color(k.c.text_base).a11y_hidden()),
                ),
        )
        .build(k, overlays);
}

/// The persistent mark that every device and event on screen is sample data.
fn demo_tag(k: &Kit) -> El {
    el().key("demo-tag")
        .role("status")
        .label("Demo home: sample devices only")
        .h(18.0)
        .px(6.0)
        .center()
        .radius(surface::R_TAG)
        .continuous_corners()
        .border(1.0, surface::hairline(k.dark))
        .child(
            text("Demo").text_case(rune::TextCase::Uppercase)
                .font(TextStyle::new(10.0, 560.0).lh(12.0).tracking(0.6))
                .color(if k.dark { surface::srgb(190, 190, 196) } else { k.c.text_muted })
                .a11y_hidden(),
        )
}

fn build_home_switcher_dialog(s: &State, k: &Kit, dark: bool, window_w: f32, overlays: &mut Vec<El>) {
    let mut list = col()
        .key("home-switcher-list")
        .w_full()
        .fill(surface::chrome(dark))
        .radius(surface::R_INNER).continuous_corners()
        .clip_rounded(surface::R_INNER);

    for (idx, home) in s.homes.iter().enumerate() {
        let active = home.id == s.active_home_id;
        let home_id = home.id.clone();
        let host = home
            .url
            .strip_prefix("https://")
            .or_else(|| home.url.strip_prefix("http://"))
            .unwrap_or(&home.url);

        list = list.child(
            row()
                .key(format!("home-profile-{}", home.id))
                .role("button")
                .label(format!("Connect to {}", home.name))
                .checked(active)
                .focusable(true)
                .w_full()
                .px(14.0)
                .py(11.0)
                .center_y()
                .justify_between()
                .gap(12.0)
                .fill(if active {
                    k.c.layer_02
                } else {
                    Color::TRANSPARENT
                })
                .hover(k.c.hover)
                .press(k.c.pressed)
                .on_press(move |s: &mut State, tx: &mut Tx| {
                    dispatch(s, Msg::SelectHome(home_id.clone()), tx);
                })
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(&home.name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink(),
                        )
                        .child(
                            text(host)
                                .font(ty_mono_sm())
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink(),
                        ),
                )
                .children(active.then(|| {
                    icon(&icons::CHECK, 14.0)
                        .color(signal_ok(k))
                        .a11y_hidden()
                })),
        );
        if idx + 1 < s.homes.len() {
            list = list.child(
                el().key(format!("home-profile-sep-{}", home.id))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }

    let mut body = col()
        .key("home-switcher-body")
        .w_full()
        .px(16.0)
        .pb(18.0)
        .gap(14.0)
        .child(list);

    if s.add_home_open {
        let can_add = !s.add_home_name.text.trim().is_empty()
            && crate::connection::normalize_address(&s.add_home_url.text).is_ok();
        body = body.child(
            col()
                .key("add-home-form")
                .w_full()
                .padding(14.0)
                .gap(10.0)
                .radius(surface::R_CTRL).continuous_corners()
                .fill(surface::control(dark))
                .child(
                    col()
                        .w_full()
                        .gap(4.0)
                        .child(text("Home name").font(k.ty.text_xsmall).color(k.c.text_muted))
                        .child(
                            k.input(
                                TextInput::new(&s.add_home_name)
                                    .label("Home name")
                                    .placeholder("e.g. Lake House")
                                    .width(None)
                                    .on_edit(|s: &mut State| &mut s.add_home_name),
                            )
                            .key("add-home-name-input"),
                        ),
                )
                .child(
                    col()
                        .w_full()
                        .gap(4.0)
                        .child(text("Hub address").font(k.ty.text_xsmall).color(k.c.text_muted))
                        .child(
                            k.input(
                                TextInput::new(&s.add_home_url)
                                    .label("Hub address")
                                    .placeholder(crate::connection::DEFAULT_HUB_URL)
                                    .width(None)
                                    .on_edit(|s: &mut State| &mut s.add_home_url),
                            )
                            .key("add-home-url-input"),
                        ),
                )
                .child(
                    col()
                        .w_full()
                        .gap(4.0)
                        .child(text("Access token").font(k.ty.text_xsmall).color(k.c.text_muted))
                        .child(
                            k.input(
                                TextInput::new(&s.add_home_token)
                                    .label("Access token")
                                    .placeholder("Paste the access token")
                                    .secure()
                                    .width(None)
                                    .on_edit(|s: &mut State| &mut s.add_home_token),
                            )
                            .key("add-home-token-input"),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .pt(4.0)
                        .center_y()
                        .justify_end()
                        .gap(8.0)
                        .child(
                            k.secondary(
                                Button::new("Cancel")
                                    .variant(ButtonVariant::GhostMuted)
                                    .control_size(ControlSize::Regular)
                                    .on_press(|s: &mut State, tx: &mut Tx| {
                                        dispatch(s, Msg::ToggleAddHomeForm, tx);
                                    }),
                            )
                            .key("add-home-cancel"),
                        )
                        .child(pill_action_button(
                            k,
                            dark,
                            "add-home-submit".to_owned(),
                            "Add & connect",
                            None,
                            true,
                            !can_add,
                            |s: &mut State, tx| dispatch(s, Msg::SubmitAddHome, tx),
                        )),
                ),
        );
    } else {
        body = body.child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(8.0)
                .child(pill_action_button(
                    k,
                    dark,
                    "home-switcher-add-btn".to_owned(),
                    "Add home",
                    Some(&icons::PLUS),
                    false,
                    false,
                    |s: &mut State, tx| dispatch(s, Msg::ToggleAddHomeForm, tx),
                ))
                .children(s.connection.is_demo().then(|| {
                    k.secondary(
                        Button::new("Connect to your hub")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::OpenConnect, tx)),
                    )
                    .key("home-switcher-connect")
                }))
                .children(s.showing_stale_state().then(|| {
                    k.secondary(
                        Button::new("Reconnect")
                            .icon(&icons::REFRESH)
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut State, tx: &mut Tx| {
                                let _ = crate::state::update(s, Msg::CloseHomeSwitcher);
                                dispatch(s, Msg::RetryConnect, tx);
                            }),
                    )
                    .key("home-switcher-retry")
                })),
        );
    }

    Dialog::new("home-switcher", "Switch home")
        .open(true)
        .fit()
        .width((window_w - 32.0).min(420.0))
        .description("Choose a hub, or add another one.")
        .on_close(|s: &mut State| {
            let _ = crate::state::update(s, Msg::CloseHomeSwitcher);
        })
        .child(body)
        .build(k, overlays);
}

fn wrath_mark(_k: &Kit) -> El {
    static MARK_PIXELS: std::sync::OnceLock<rune::Pixels> = std::sync::OnceLock::new();
    let pixels = MARK_PIXELS.get_or_init(|| {
        let p = rune::Pixels::new();
        p.set(64, 64, include_bytes!("../../assets/wrath-icon-64.rgba").to_vec());
        p
    });
    el().key("wrath-mark")
        .size(24.0, 24.0)
        .radius(6.0)
        .clip_rounded(6.0)
        .pixels(pixels)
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
        text(n.to_string())
            .font(ty_mono_sm())
            .color(if attention {
                signal_warn(k, dark)
            } else {
                k.c.text_muted
            })
    });

    if selected { k.outset(row(), true) } else { row() }
        .key(section.key())
        .role("tab")
        .label(section.title())
        .checked(selected)
        .focusable(true)
        .w_full()
        .h(k.ctrl_h())
        .px(10.0)
        .center_y()
        .gap(9.0)
        .radius(surface::R_CTRL).continuous_corners()
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::SelectSection(section), tx))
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

    if selected { k.outset(row(), true) } else { row() }
        .key(key)
        .role("button")
        .label(label)
        .checked(selected)
        .focusable(true)
        .w_full()
        .h(k.hit_h())
        .px(10.0)
        .center_y()
        .justify_between()
        .gap(8.0)
        .radius(surface::R_CTRL).continuous_corners()
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(move |s: &mut State, tx: &mut Tx| {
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

/// Shared top header bar, the same total height as the left rail header so both bottom rules
/// meet on one continuous line.
fn workspace_header(k: &Kit, title: &str, trailing: El) -> El {
    if k.narrow {
        return compact_header(k, title, Some(trailing));
    }
    let left = row()
        .key("hdr-left")
        .center_y()
        .gap(8.0)
        .shrink()
        .child(
            text(title)
                .key("hdr-title")
                .font(ty_page_title())
                .color(k.c.text_base),
        );

    col()
        .key("workspace-header")
        .w_full()
        .child(
            row()
                .w_full()
                .h(HEADER_HEIGHT + TITLEBAR_INSET)
                .px(GUTTER)
                .center_y()
                .justify_between()
                .gap(12.0)
                .window_drag()
                .child(left)
                .child(trailing),
        )
        .child(el().w_full().h(1.0).fill(surface::hairline(k.dark)).a11y_hidden())
}

/// Narrow header with an optional second row for filters and actions.
fn compact_header(k: &Kit, title: &str, trailing: Option<El>) -> El {
    let title_el = if k.room_picker {
        row()
            .key("room-picker-btn")
            .role("button")
            .label(format!("{title}. Choose a room"))
            .expanded(k.room_picker_open)
            .focusable(true)
            .h(44.0)
            .min_w(0.0)
            .shrink()
            .center_y()
            .gap(6.0)
            .radius(surface::R_CTRL).continuous_corners()
            .hover(k.c.hover)
            .press(k.c.pressed)
            .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::ToggleRoomPicker, tx))
            .child(
                text(title)
                    .key("hdr-title")
                    .font(ty_large_title())
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .a11y_hidden(),
            )
            .child(icon(&icons::CHEVRON_DOWN, 14.0).color(k.c.icon_muted).a11y_hidden())
    } else {
        text(title)
            .key("hdr-title")
            .font(ty_large_title())
            .color(k.c.text_base)
            .truncate()
            .shrink()
    };

    let app_bar = row()
        .key("compact-app-bar")
        .w_full()
        .pt(TITLEBAR_INSET + 10.0)
        .pb(4.0)
        .px(NARROW_GUTTER)
        .center_y()
        .justify_between()
        .gap(8.0)
        .window_drag()
        .child(
            row()
                .key("brand")
                .h(surface::H_TOUCH)
                .center_y()
                .gap(8.0)
                .min_w(0.0)
                .shrink()
                .child(title_el)
                .children(k.demo.then(|| demo_tag(k))),
        );

    col().key("workspace-header").w_full().child(app_bar).children(trailing.map(|trailing| {
        row()
            .key("compact-controls-row")
            .w_full()
            .px(NARROW_GUTTER)
            .pb(6.0)
            .center_y()
            .flex_wrap()
            .gap(8.0)
            .child(trailing)
    }))
}

/// Banners under the header: the hub connection when it is down, then the last error.
///
/// Every workspace view places this right below its header, so the offline banner and its
/// Retry are on every screen, not only Home.
pub(super) fn error_banner(s: &State, k: &Kit) -> Option<El> {
    let offline = offline_banner(s, k);
    let error = s.last_error.as_deref().map(|msg| error_strip(k, msg));
    match (offline, error) {
        (None, None) => None,
        (Some(one), None) | (None, Some(one)) => Some(one),
        (Some(a), Some(b)) => Some(col().key("banners").w_full().child(a).child(b)),
    }
}

/// "Can't reach the hub at …" with what to do and a Retry, while the hub is unreachable.
fn offline_banner(s: &State, k: &Kit) -> Option<El> {
    if s.connection.is_demo() {
        return None;
    }
    let connecting = matches!(s.connection, SessionState::Connecting(_));
    let problem = s.connection.problem()?;
    let next = if matches!(s.connection, SessionState::Offline { schedule: crate::state::ReconnectSchedule::Scheduled { .. }, .. }) {
        format!("{} Trying again automatically.", problem.next)
    } else {
        problem.next.clone()
    };
    Some(
        col()
            .key("offline-banner")
            .role("alert")
            .w_full()
            .fill(surface::chrome(k.dark))
            .child(
                row()
                    .w_full()
                    .px(k.page_gutter())
                    .py(10.0)
                    .center_y()
                    .justify_between()
                    .gap(16.0)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(&problem.what)
                                    .key("offline-what")
                                    .font(k.ty.text_xsmall_medium)
                                    .color(k.c.text_base)
                                    .w_full()
                                    .wrap(),
                            )
                            .child(
                                text(next)
                                    .key("offline-next")
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_muted)
                                    .w_full()
                                    .wrap(),
                            ),
                    )
                    .child(
                        k.secondary(
                            Button::new(if connecting { "Connecting…" } else { "Retry" })
                                .icon(&icons::REFRESH)
                                .variant(ButtonVariant::Neutral)
                                .control_size(ControlSize::Small)
                                .disabled(connecting)
                                .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::RetryConnect, tx)),
                        )
                        .key("offline-retry")
                        .min_w(92.0),
                    ),
            )
            .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden()),
    )
}

/// Dismissible red bar for the last failed action.
fn error_strip(k: &Kit, msg: &str) -> El {
    col()
        .key("error-banner")
        .role("alert")
        .w_full()
        .fill(k.c.danger.bg)
        .child(
            row()
                .w_full()
                .px(k.page_gutter())
                .py(8.0)
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(text(msg).font(k.ty.text_xsmall).color(k.c.danger.fg).grow(1.0).min_w(0.0).wrap())
                .child(
                    k.secondary(
                        Button::new("Dismiss")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::DismissError, tx)),
                    )
                    .key("error-dismiss")
                    // The message wraps; the action never shrinks. Without an explicit
                    // minimum the label was squeezed to "Dismi" beside a long message.
                    .min_w(80.0),
                ),
        )
        .child(el().w_full().h(1.0).fill(k.c.danger.border).a11y_hidden())
}

pub(super) fn signal_ok(k: &Kit) -> Color {
    surface::silver(k.dark)
}

pub(super) fn signal_warn(_k: &Kit, dark: bool) -> Color {
    surface::amber(dark)
}

pub(super) fn signal_danger(k: &Kit) -> Color {
    surface::crimson(k.dark)
}

pub(super) const fn ty_large_title() -> TextStyle {
    TextStyle::new(26.0, 520.0).lh(30.0).tracking(-0.45)
}

pub(super) const fn ty_metric() -> TextStyle {
    TextStyle::new(20.0, 420.0).lh(23.0).tracking(-0.35)
}

pub(super) const fn ty_page_title() -> TextStyle {
    TextStyle::new(16.5, 540.0).lh(22.0).tracking(-0.18)
}

pub(super) const fn ty_section_title() -> TextStyle {
    TextStyle::new(10.5, 600.0).lh(14.0).tracking(0.95)
}

pub(super) const fn ty_device_title() -> TextStyle {
    TextStyle::new(13.5, 520.0).lh(17.5).tracking(-0.08)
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
