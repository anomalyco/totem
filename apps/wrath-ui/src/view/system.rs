//! Settings: integrations (see `integrations`), display choices, the hub's identity, and a
//! Developer area that holds the raw paths, message types and permissions behind closed
//! disclosures.

use rune::{Align, Color, El, ImageFilter, ScrollSpec, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Switch};
use rune_theme_opencode::icons;

use crate::devices::format::TempUnit;
use crate::state::{AdapterSummary, SessionState, DevPanel, Msg, State, SystemTab, dispatch};
use crate::view::controls::pill_action_button_compact;
use crate::view::{
    Kit, error_banner, surface, ty_mono, ty_mono_sm, ty_mono_strong, ty_overline,
    ty_section_title, workspace_header,
};

pub(super) fn system_view(s: &State, k: &Kit, dark: bool, _overlays: &mut Vec<El>) -> El {
    // Five tabs fit a phone-width window only with tighter padding.
    let tab_px = if k.narrow { 6.0 } else { 12.0 };
    let tab_size = k.target_size(24.0);
    let tab_row = if k.narrow { row().w_full().justify_between() } else { row() };
    let tabs = SystemTab::ALL.into_iter().fold(
        tab_row
            .key("settings-tabs")
            .role("tablist")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(tab_size / 2.0 + 2.0)
            .fill(surface::control(k.dark)),
        |r, tab| {
            let active = s.system_tab == tab;
            r.child(
                el().key(format!("settings-tab-{}", tab.label()))
                    .role("tab")
                    .label(tab.label())
                    .checked(active)
                    .focusable(true)
                    .h(tab_size)
                    .px(tab_px)
                    .center()
                    .radius(tab_size / 2.0)
                    .fill(if active {
                        surface::control_active(k.dark)
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover(if active {
                        Color::TRANSPARENT
                    } else {
                        k.c.hover
                    })
                    .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::SelectSystemTab(tab), tx))
                    .child(
                        text(tab.label())
                            .font(k.ty.text_xsmall)
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .a11y_hidden(),
                    ),
            )
        },
    );

    if k.narrow {
        let in_manage_subview = !matches!(s.manage.page, crate::manage::ManagePage::List { .. });
        let body = if in_manage_subview {
            super::integrations::section(s, k, dark)
        } else {
            col()
                .key("settings-unified-scroll")
                .w_full()
                .gap(26.0)
                .child(
                    col()
                        .w_full()
                        .gap(8.0)
                        .child(section_heading(k, "General"))
                        .child(general_section(s, k)),
                )
                .child(
                    col()
                        .w_full()
                        .gap(8.0)
                        .child(section_heading(k, "Integrations"))
                        .child(super::integrations::section(s, k, dark)),
                )
                .child(super::rooms::settings_section(s, k, dark))
                .child(about_section(s, k))
                .child(developer_section(s, k))
        };
        return col()
            .key("settings-pane")
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .child(workspace_header(k, "Settings", el().a11y_hidden()))
            .children(error_banner(s, k))
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec::default())
                    .px(k.page_gutter())
                    .pt(6.0)
                    .clip_fade(0.0, 0.0, 0.0, k.bottom_fade())
                    .pb(k.bottom_scroll_pad())
                    .child(body),
            );
    }

    let content = match s.system_tab {
        SystemTab::Integrations => super::integrations::section(s, k, dark),
        SystemTab::Rooms => super::rooms::settings_section(s, k, dark),
        SystemTab::General => general_section(s, k),
        SystemTab::About => about_section(s, k),
        SystemTab::Developer => developer_section(s, k),
    };

    col()
        .key("settings-pane")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(k, "Settings", tabs))
        .children(error_banner(s, k))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .px(k.page_gutter())
                .pt(12.0)
                .clip_fade(0.0, 0.0, 0.0, k.bottom_fade())
                .pb(k.bottom_scroll_pad())
                .child(content),
        )
}

pub(super) fn section_heading(k: &Kit, title: &str) -> El {
    text(title).font(ty_section_title()).color(k.c.text_muted)
}

pub(super) fn card(k: &Kit, key: &str) -> El {
    surface::style_card(col().key(key).w_full(), k.dark, surface::R_PAGE)
}

/// Choices about how this app shows things. Saved on this device, not on the hub.
fn general_section(s: &State, k: &Kit) -> El {
    let current = s.devices.unit;
    let size = k.target_size(24.0);
    let picker = TempUnit::ALL.into_iter().fold(
        row()
            .key("temp-unit")
            .role("radiogroup")
            .label("Temperature unit")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(size / 2.0 + 2.0)
            .fill(surface::control(k.dark)),
        |r, unit| {
            let active = unit == current;
            r.child(
                el().key(format!("temp-unit-{}", unit.key()))
                    .role("radio")
                    .label(unit.label())
                    .checked(active)
                    .focusable(true)
                    .h(size)
                    .px(10.0)
                    .center()
                    .radius(size / 2.0)
                    .fill(if active { surface::control_active(k.dark) } else { Color::TRANSPARENT })
                    .hover(if active { Color::TRANSPARENT } else { k.c.hover })
                    .on_press(move |s: &mut State, tx: &mut Tx| { tx.haptic(rune::Haptic::Selection); dispatch(s, Msg::SetTempUnit(unit), tx); })
                    .child(
                        text(if k.narrow { unit.suffix().to_owned() } else { format!("{} {}", unit.label(), unit.suffix()) })
                            .font(k.ty.text_xsmall_medium.features("'tnum' 1"))
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .nowrap()
                            .a11y_hidden(),
                    ),
            )
        },
    );
    let appearance_picker = [
        ("Dark", "dark", rune::ColorScheme::Dark, k.dark),
        ("Light", "light", rune::ColorScheme::Light, !k.dark),
    ]
    .into_iter()
    .fold(
        row()
            .key("appearance-picker")
            .role("radiogroup")
            .label("Appearance")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(size / 2.0 + 2.0)
            .fill(surface::control(k.dark)),
        |r, (label, id, scheme, active)| {
            r.child(
                el().key(format!("theme-toggle-{id}"))
                    .role("radio")
                    .label(label)
                    .checked(active)
                    .focusable(true)
                    .h(size)
                    .px(11.0)
                    .center()
                    .radius(size / 2.0)
                    .fill(if active { surface::control_active(k.dark) } else { Color::TRANSPARENT })
                    .hover(if active { Color::TRANSPARENT } else { k.c.hover })
                    .on_press(move |s: &mut State, tx: &mut Tx| { tx.haptic(rune::Haptic::Selection); dispatch(s, Msg::SetColorScheme(scheme), tx); })
                    .child(
                        text(label)
                            .font(k.ty.text_xsmall_medium)
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .nowrap()
                            .a11y_hidden(),
                    ),
            )
        },
    );
    let mut main_card = card(k, "general-card")
        .child(
            row()
                .key("general-appearance")
                .w_full()
                .min_h(56.0)
                .px(18.0)
                .py(10.0)
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(text("Appearance").font(k.ty.ui_medium).color(k.c.text_base))
                .child(appearance_picker),
        )
        .child(hairline(k, "general-temp-sep"))
        .child(
            row()
                .key("general-temperature")
                .w_full()
                .min_h(56.0)
                .px(18.0)
                .py(10.0)
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(text("Temperature").font(k.ty.ui_medium).color(k.c.text_base))
                .child(picker),
        );
    if k.narrow {
        let switch_btn = pill_action_button_compact(
            k,
            k.dark,
            "home-switcher-btn".to_owned(),
            "Switch",
            None,
            false,
            false,
            |s: &mut State, tx| dispatch(s, Msg::OpenHomeSwitcher, tx),
        )
        .label("Switch home");
        main_card = main_card.child(hairline(k, "general-home-sep")).child(
            row()
                .key("general-home")
                .w_full()
                .min_h(56.0)
                .px(18.0)
                .py(10.0)
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(text("Home").font(k.ty.ui_medium).color(k.c.text_base))
                .child(switch_btn),
        );
    }
    if let Some((pair_row, pair_body)) = pair_device_rows(s, k) {
        main_card = main_card
            .child(hairline(k, "general-pair-sep"))
            .child(pair_row)
            .children(pair_body);
    }
    col()
        .key("general-section")
        .w_full()
        .gap(14.0)
        .children((!k.narrow).then(|| section_heading(k, "General")))
        .child(main_card)
        .children(local_error_logs_section(s, k))
}

/// Settings > General: row and expandable QR body for pairing another device.
fn pair_device_rows(s: &State, k: &Kit) -> Option<(El, Option<El>)> {
    if !s.connection.is_connected() || s.connection.is_demo() {
        return None;
    }
    let token = s.config.token.as_deref().filter(|t| !t.trim().is_empty())?;
    let toggle = pill_action_button_compact(
        k,
        k.dark,
        "pair-qr-toggle".to_owned(),
        if s.pair_qr_open { "Hide QR" } else { "Show QR" },
        None,
        false,
        false,
        |s: &mut State, tx| dispatch(s, Msg::TogglePairQr, tx),
    );
    let header = row()
        .key("general-pair-qr-card")
        .w_full()
        .min_h(56.0)
        .px(18.0)
        .py(10.0)
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(text("Pair a device").font(k.ty.ui_medium).color(k.c.text_base))
        .child(toggle);
    let body = s.pair_qr_open.then(|| {
        let link = crate::connection::connect_link(&s.config.base_url, token);
        let qr_el = crate::manage::qr::QrCode::encode(link.as_bytes()).map(|code| {
            let pixels = code.pixels();
            el().key("pair-qr-image")
                .role("img")
                .label("QR code to sign in to this hub")
                .size(196.0, 196.0)
                .radius(12.0)
                .clip_rounded(12.0)
                .pixels(&pixels)
                .image_filter(ImageFilter::Nearest)
        });
        let mut inner = col().w_full().px(18.0).pb(18.0).pt(4.0).gap(10.0).items_center();
        if let Some(img) = qr_el {
            inner = inner.child(img);
        } else {
            inner = inner.child(
                text("This sign-in link is too long for a QR code. Use wrathd token.")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .w_full()
                    .wrap(),
            );
        }
        if crate::connection::is_loopback(&s.config.base_url) {
            inner = inner.child(
                text("Open Wrath at your local network address so your phone can reach it.")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .w_full()
                    .wrap(),
            );
        }
        inner.child(
            text("Anyone who scans this gets the same access as this device.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        )
    });
    Some((header, body))
}

/// Strictly local-only hub error log controls shown to the hub owner or an admin.
fn local_error_logs_section(s: &State, k: &Kit) -> Option<El> {
    use crate::error_logs::ErrorLogsState;

    if !s.connection.is_connected() {
        return None;
    }

    let body = match &s.error_logs {
        ErrorLogsState::Idle | ErrorLogsState::Unavailable => return None,
        ErrorLogsState::Loading => card(k, "general-error-logs-card").child(
            row()
                .key("general-error-logs-loading")
                .w_full()
                .min_h(52.0)
                .px(18.0)
                .py(12.0)
                .center_y()
                .child(
                    text("Loading local error logs...")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted),
                ),
        ),
        ErrorLogsState::Failed(message) => card(k, "general-error-logs-card").child(
            row()
                .key("general-error-logs-failed")
                .w_full()
                .min_h(52.0)
                .px(18.0)
                .py(12.0)
                .center_y()
                .justify_between()
                .gap(16.0)
                .child(
                    text(message)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(
                    Button::new("Retry")
                        .variant(ButtonVariant::Neutral)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::LoadErrorLogs, tx))
                        .build(k)
                        .min_h(k.min_target())
                        .key("error-logs-retry"),
                ),
        ),
        ErrorLogsState::Ready { snapshot: snap, .. } => {
            let enabled = snap.enabled;
            let busy = s.error_logs.busy();
            let summary = s
                .error_logs
                .status_summary()
                .unwrap_or_else(|| "No errors recorded yet".to_owned());
            let can_copy = s.error_logs.export_text_to_copy().is_some();
            let can_clear = s.error_logs.can_clear();

            let mut status_col = col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(summary)
                        .key("error-logs-status")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_base)
                        .w_full()
                        .wrap(),
                );
            if let Some(notice) = s.error_logs.notice() {
                status_col = status_col.child(
                    text(notice)
                        .key("error-logs-notice")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .w_full()
                        .wrap(),
                );
            }

            let actions = row()
                .center_y()
                .gap(8.0)
                .child(
                    Button::new("Copy logs")
                        .variant(ButtonVariant::Neutral)
                        .control_size(ControlSize::Small)
                        .disabled(!can_copy)
                        .on_press(|s: &mut State, tx: &mut Tx| {
                            if let Some(exported) = s.error_logs.export_text_to_copy() {
                                tx.copy(exported.to_owned());
                                dispatch(s, Msg::ErrorLogsCopied, tx);
                            }
                        })
                        .build(k)
                        .min_h(k.min_target())
                        .key("error-logs-copy"),
                )
                .child(
                    Button::new("Clear")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .disabled(!can_clear)
                        .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::ClearErrorLogs, tx))
                        .build(k)
                        .min_h(k.min_target())
                        .key("error-logs-clear"),
                );

            card(k, "general-error-logs-card")
                .child(
                    row()
                        .key("general-error-logs-toggle-row")
                        .w_full()
                        .min_h(56.0)
                        .px(18.0)
                        .py(12.0)
                        .center_y()
                        .justify_between()
                        .gap(16.0)
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(
                                    text("Keep local error logs")
                                        .font(k.ty.ui_medium)
                                        .color(k.c.text_base),
                                )
                                .child(
                                    text("Saved only on this hub so you can share them if something goes wrong. Never sent anywhere automatically.")
                                        .font(k.ty.text_xsmall)
                                        .color(k.c.text_muted)
                                        .w_full()
                                        .wrap(),
                                ),
                        )
                        .child(
                            Switch::new(enabled)
                                .label("Keep local error logs")
                                .hide_label()
                                .on_toggle_tx(move |s: &mut State, tx| {
                                    if !busy {
                                        dispatch(s, Msg::SetErrorLogsEnabled(!enabled), tx);
                                    }
                                })
                                .build(k)
                                .min_h(k.min_target())
                                .key("error-logs-toggle"),
                        ),
                )
                .child(hairline(k, "general-error-logs-sep"))
                .child(
                    row()
                        .key("general-error-logs-status-row")
                        .w_full()
                        .min_h(52.0)
                        .px(18.0)
                        .py(10.0)
                        .center_y()
                        .justify_between()
                        .gap(16.0)
                        .child(status_col)
                        .child(actions),
                )
        }
    };

    Some(
        col()
            .key("general-error-logs-section")
            .w_full()
            .pt(12.0)
            .gap(12.0)
            .child(section_heading(k, "Local error logs"))
            .child(body),
    )
}

/// The hub's identity and the way out (sign out, or leave the demo).
fn about_section(s: &State, k: &Kit) -> El {
    let info = match &s.connection { SessionState::Connected { hub_info, .. } => hub_info.as_ref(), _ => None };
    let version = info
        .and_then(|i| i.version.clone())
        .unwrap_or_else(|| "Not reported".to_owned());
    // The hub's own identity from `GET /v1/hub`. The product name ("Wrath") says nothing
    // about which hub this is, so only a name the owner gave it is shown, then its id.
    let hub_name = info
        .and_then(|i| i.name.clone())
        .filter(|n| !n.trim().is_empty() && !n.trim().eq_ignore_ascii_case("wrath"));
    let hub_id = info
        .and_then(|i| i.hub_id.clone())
        .filter(|id| !id.trim().is_empty());
    let address = if s.connection.is_demo() {
        "None (demo home)".to_owned()
    } else {
        crate::connection::display_host(&s.config.base_url).to_owned()
    };
    let status = match &s.connection {
        SessionState::Offline { .. } => "Offline",
        other => other.label(),
    };

    let mut rows: Vec<(&str, String, bool)> = Vec::new();
    if !s.connection.is_demo() {
        if let Some(name) = hub_name {
            rows.push(("Hub name", name, false));
        }
        if let Some(id) = hub_id {
            rows.push(("Hub ID", id, true));
        }
    }
    rows.extend([
        ("Hub version", if s.connection.is_demo() { "Demo".to_owned() } else { version }, true),
        ("Address", address, true),
        ("Connection", status.to_owned(), false),
        ("App version", env!("CARGO_PKG_VERSION").to_owned(), true),
    ]);
    let mut facts = card(k, "about-card");
    for (idx, (label, value, mono)) in rows.into_iter().enumerate() {
        if idx > 0 {
            facts = facts.child(hairline(k, &format!("about-sep-{idx}")));
        }
        facts = facts.child(
            row()
                .key(format!("about-{}", label.to_lowercase().replace(' ', "-")))
                .w_full()
                .h(44.0)
                .px(18.0)
                .center_y()
                .justify_between()
                .gap(16.0)
                .child(text(label).font(k.ty.ui).color(k.c.text_muted))
                .child(
                    text(value)
                        .font(if mono { ty_mono_strong() } else { k.ty.ui_medium })
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                ),
        );
    }

    let (action_label, action_note, msg) = if s.connection.is_demo() {
        (
            "Connect to your hub",
            "Leaves the demo home and its sample devices.",
            Msg::OpenConnect,
        )
    } else {
        (
            "Sign out",
            "Removes the access token from this computer. You'll need it to connect again.",
            Msg::SignOut,
        )
    };
    let action = row()
        .key("about-account")
        .w_full()
        .center_y()
        .justify_between()
        .gap(16.0)
        .pt(8.0)
        .child(
            text(action_note)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
        .child(
            Button::new(action_label)
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Regular)
                .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, msg.clone(), tx))
                .build(k)
                .min_h(k.min_target())
                .key(if s.connection.is_demo() { "about-connect" } else { "about-sign-out" }),
        );

    col()
        .key("about-section")
        .w_full()
        .gap(12.0)
        .child(section_heading(k, "About"))
        .child(facts)
        .child(action)
}

/// Raw tables for troubleshooting, each closed until opened.
fn developer_section(s: &State, k: &Kit) -> El {
    let panels = [
        (DevPanel::Parts, "Running parts", s.adapters.len()),
        (DevPanel::Paths, "Paths and message types", s.things.len()),
        (DevPanel::Grants, "Permissions", s.grants.len()),
    ];
    let mut section = col()
        .key("developer-section")
        .w_full()
        .gap(12.0)
        .child(section_heading(k, "Developer"))
        .child(
            text("Raw identifiers from the hub, for troubleshooting and building integrations.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted),
        );
    for (panel, title, count) in panels {
        let open = s.dev_panels.contains(&panel);
        let mut block = card(k, &format!("dev-panel-{panel:?}")).child(dev_toggle(k, panel, title, count, open));
        if open {
            let table = match panel {
                DevPanel::Parts => adapters_table(s, k),
                DevPanel::Paths => paths_table(s, k),
                DevPanel::Grants => grants_table(s, k),
            };
            block = block.child(hairline(k, &format!("dev-panel-sep-{panel:?}"))).child(table);
        }
        section = section.child(block);
    }
    section
}

fn dev_toggle(k: &Kit, panel: DevPanel, title: &str, count: usize, open: bool) -> El {
    row()
        .key(format!("dev-toggle-{panel:?}"))
        .role("button")
        .label(title)
        .expanded(open)
        .focusable(true)
        .w_full()
        .h(44.0)
        .px(18.0)
        .center_y()
        .gap(10.0)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::ToggleDevPanel(panel), tx))
        .child(
            icon(
                if open {
                    &icons::CHEVRON_DOWN
                } else {
                    &icons::CHEVRON_RIGHT
                },
                12.0,
            )
            .color(k.c.icon_muted)
            .a11y_hidden(),
        )
        .child(
            text(title)
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .grow(1.0)
                .a11y_hidden(),
        )
        .child(
            text(count.to_string())
                .font(ty_mono_sm())
                .color(k.c.text_muted)
                .a11y_hidden(),
        )
}

/// Narrow tables repeat the field name beside each value, leaving identifiers room to wrap.
fn developer_field(k: &Kit, label: &str, value: &str) -> El {
    row()
        .w_full()
        .items_start()
        .gap(8.0)
        .child(text(label).w(80.0).font(k.ty.text_xsmall).color(k.c.text_muted))
        .child(text(value).grow(1.0).min_w(0.0).font(ty_mono()).color(k.c.text_base).wrap())
}

fn adapters_table(s: &State, k: &Kit) -> El {
    let mut table = col().key("adapters-table").w_full();
    if !k.narrow {
        let header = row()
            .w_full()
            .h(34.0)
            .px(18.0)
            .center_y()
            .gap(12.0)
            .child(hdr_cell(k, "PART", 160.0))
            .child(hdr_flex(k, "PRINCIPAL", 1.1))
            .child(hdr_flex(k, "SANDBOX", 1.0))
            .child(
                text("PATHS")
                    .w(60.0)
                    .font(ty_overline())
                    .color(k.c.text_muted)
                    .align(Align::End),
            )
            .child(
                text("PERMISSIONS")
                    .w(96.0)
                    .font(ty_overline())
                    .color(k.c.text_muted)
                    .align(Align::End),
            )
            .child(el().w(13.0).a11y_hidden());
        table = table.child(header).child(hairline(k, "adapters-header-sep"));
    }

    for (idx, ad) in s.adapters.iter().enumerate() {
        let expanded = s.expanded_adapters.contains(&ad.principal);
        table = table.child(adapter_row(k, ad, expanded));
        if expanded {
            table = table.child(hairline(k, &format!("adapter-sep-{}", ad.principal)));
            table = table.child(adapter_paths_panel(s, k, &ad.principal));
        }
        if idx + 1 < s.adapters.len() {
            let sep_key = if expanded {
                format!("adapter-panel-sep-{}", ad.principal)
            } else {
                format!("adapter-sep-{}", ad.principal)
            };
            table = table.child(hairline(k, &sep_key));
        }
    }
    table
}

/// One adapter row: a real button that opens the mounted-paths inspector beneath it.
fn adapter_row(k: &Kit, ad: &AdapterSummary, expanded: bool) -> El {
    let principal = ad.principal.clone();

    let button = row()
        .key(format!("adapter-row-{}", ad.principal))
        .role("button")
        .label(format!("Inspect {}", ad.name))
        .expanded(expanded)
        .focusable(true)
        .w_full()
        .px(18.0)
        .center_y()
        .gap(12.0)
        .fill(if expanded {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(move |s: &mut State, tx: &mut Tx| {
            dispatch(s, Msg::ToggleAdapterExpanded(principal.clone()), tx);
        });
    let button = if k.narrow {
        button.py(12.0).child(
            col().grow(1.0).min_w(0.0).gap(6.0)
                .child(text(&ad.name).w_full().font(k.ty.ui_medium).color(k.c.text_base).wrap())
                .child(developer_field(k, "Principal", &ad.principal))
                .child(developer_field(k, "Sandbox", &ad.sandbox))
                .child(developer_field(k, "Paths", &ad.mounted_paths.to_string()))
                .child(developer_field(k, "Permissions", &ad.grants.to_string())),
        )
    } else {
        button.h(46.0)
            .child(
                text(&ad.name)
                    .w(160.0)
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .truncate(),
            )
            .child(
                text(&ad.principal)
                    .font(ty_mono())
                    .color(k.c.text_muted)
                    .grow(1.1)
                    .min_w(0.0)
                    .truncate()
                    .shrink(),
            )
            .child(
                text(&ad.sandbox)
                    .font(ty_mono())
                    .color(k.c.text_muted)
                    .grow(1.0)
                    .min_w(0.0)
                    .truncate()
                    .shrink(),
            )
            .child(
                text(ad.mounted_paths.to_string())
                    .w(60.0)
                    .font(ty_mono_strong())
                    .color(k.c.text_base)
                    .align(Align::End),
            )
            .child(
                text(ad.grants.to_string())
                    .w(96.0)
                    .font(ty_mono_strong())
                    .color(k.c.text_muted)
                    .align(Align::End),
            )
    };
    button.child(
        icon(
            if expanded {
                &icons::CHEVRON_DOWN
            } else {
                &icons::CHEVRON_RIGHT
            },
            13.0,
        )
        .color(if expanded {
            k.c.icon_base
        } else {
            k.c.icon_faint
        })
        .a11y_hidden(),
    )
}

/// Inspector panel under an expanded adapter row: the exact paths and schemas it owns.
fn adapter_paths_panel(s: &State, k: &Kit, principal: &str) -> El {
    let rows = s.adapter_paths(principal);
    let count_label = if rows.len() == 1 {
        "1 path".to_owned()
    } else {
        format!("{} paths", rows.len())
    };

    let mut list = col().key(format!("adapter-paths-list-{principal}")).w_full();
    for (idx, path_row) in rows.iter().enumerate() {
        if idx > 0 {
            list = list.child(hairline(
                k,
                &format!("adapter-path-sep-{principal}-{idx}"),
            ));
        }
        list = list.child(
            row()
                .w_full()
                .py(7.0)
                .items_start()
                .justify_between()
                .gap(12.0)
                .child(
                    text(&path_row.path)
                        .font(ty_mono_strong())
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(
                    text(path_row.schemas.join(", "))
                        .font(ty_mono())
                        .color(k.c.text_muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                ),
        );
    }

    let body = if rows.is_empty() {
        text("No paths of its own.")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .w_full()
            .wrap()
    } else {
        list
    };

    col()
        .key(format!("adapter-paths-{principal}"))
        .w_full()
        .px(18.0)
        .py(14.0)
        .gap(10.0)
        .fill(k.c.layer_02)
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(12.0)
                .child(
                    text("MOUNTED PATHS")
                        .font(ty_overline())
                        .color(k.c.text_muted),
                )
                .child(text(count_label).font(ty_mono_sm()).color(k.c.text_muted)),
        )
        .child(body)
}

pub(super) fn hairline(k: &Kit, key: &str) -> El {
    el().key(key)
        .w_full()
        .px(16.0)
        .child(el().w_full().h(1.0).fill(surface::hairline(k.dark)))
        .a11y_hidden()
}

fn paths_table(s: &State, k: &Kit) -> El {
    let mut table = col().key("paths-table").w_full();
    if !k.narrow {
        let header = row()
            .w_full()
            .h(34.0)
            .px(18.0)
            .center_y()
            .gap(12.0)
            .child(hdr_flex(k, "PATH", 1.1))
            .child(hdr_flex(k, "SCHEMAS", 1.0))
            .child(hdr_flex(k, "OWNER", 0.9));
        table = table.child(header).child(hairline(k, "paths-header-sep"));
    }

    for (idx, thing) in s.things.iter().enumerate() {
        let mut schemas: Vec<&str> = Vec::new();
        for sc in thing
            .schemas_emitted
            .iter()
            .chain(thing.schemas_accepted.iter())
        {
            if !schemas.contains(&sc.as_str()) {
                schemas.push(sc.as_str());
            }
        }
        let schemas = schemas.join(", ");
        let owner = thing.owner.as_deref().unwrap_or("Not reported");
        let path = if k.narrow {
            col().w_full().px(18.0).py(12.0).gap(6.0)
                .child(developer_field(k, "Path", &thing.primary_path))
                .child(developer_field(k, "Schemas", &schemas))
                .child(developer_field(k, "Owner", owner))
        } else {
            row()
                .w_full()
                .h(42.0)
                .px(18.0)
                .center_y()
                .gap(12.0)
                .child(
                    text(&thing.primary_path)
                        .font(ty_mono_strong())
                        .color(k.c.text_base)
                        .grow(1.1)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(schemas)
                        .font(ty_mono())
                        .color(k.c.text_muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(owner)
                        .font(ty_mono())
                        .color(k.c.text_muted)
                        .grow(0.9)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
        };
        table = table.child(path.key(format!("sys-path-{}", thing.thing_id.id)));
        if idx + 1 < s.things.len() {
            table = table.child(hairline(k, &format!("sys-path-sep-{}", thing.thing_id.id)));
        }
    }
    table
}

fn grants_table(s: &State, k: &Kit) -> El {
    let mut table = col().key("grants-table").w_full();
    if !k.narrow {
        let header = row()
            .w_full()
            .h(34.0)
            .px(18.0)
            .center_y()
            .gap(12.0)
            .child(hdr_flex(k, "PRINCIPAL", 1.0))
            .child(hdr_cell(k, "ACTION", 80.0))
            .child(hdr_flex(k, "TARGET", 1.1))
            .child(hdr_cell(k, "SCHEMA", 110.0))
            .child(hdr_cell(k, "EFFECT", 72.0));
        table = table.child(header).child(hairline(k, "grants-header-sep"));
    }

    for (idx, g) in s.grants.iter().enumerate() {
        let grant = if k.narrow {
            col().w_full().px(18.0).py(12.0).gap(6.0)
                .child(developer_field(k, "Principal", &g.principal))
                .child(developer_field(k, "Action", &g.action))
                .child(developer_field(k, "Target", &g.target.display()))
                .child(developer_field(k, "Schema", g.schema.display()))
                .child(developer_field(k, "Effect", g.effect.label()))
        } else {
            row()
                .w_full()
                .h(42.0)
                .px(18.0)
                .center_y()
                .gap(12.0)
                .child(
                    text(&g.principal)
                        .font(ty_mono_strong())
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(&g.action)
                        .w(80.0)
                        .font(ty_mono())
                        .color(k.c.text_muted),
                )
                .child(
                    text(g.target.display())
                        .font(ty_mono())
                        .color(k.c.text_base)
                        .grow(1.1)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(g.schema.display())
                        .w(110.0)
                        .font(ty_mono())
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    text(g.effect.label())
                        .w(72.0)
                        .font(ty_mono_strong())
                        .color(k.c.text_base),
                )
        };
        table = table.child(grant.key(format!("sys-grant-{}", g.id)));
        if idx + 1 < s.grants.len() {
            table = table.child(
                el().key(format!("sys-grant-sep-{}", g.id))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }
    table
}

fn hdr_cell(k: &Kit, label: &str, width: f32) -> El {
    text(label)
        .w(width)
        .font(ty_overline())
        .color(k.c.text_muted)
}

fn hdr_flex(k: &Kit, label: &str, grow: f32) -> El {
    text(label)
        .font(ty_overline())
        .color(k.c.text_muted)
        .grow(grow)
        .min_w(0.0)
}
