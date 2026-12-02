//! Clean System view: discovered local bridges, running adapters, raw Paths & Schemas, and Grants.
//!
//! Discovery and guided setup are plain language: a calm 2×2 card grid for bridges found on the
//! local network, and one dialog per bridge kind that asks only for what it needs.

use rune::{Align, Color, El, Icon, ScrollSpec, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit, Switch, TextInput};
use rune_theme_opencode::icons;

use crate::state::{
    AdapterHealthKind, AdapterSummary, DiscoveredBridge, DiscoveryKind, Msg, State, SystemTab,
    dispatch,
};
use crate::view::controls::{pill_action_button, pill_action_button_compact};
use crate::view::{
    GUTTER, error_banner, signal_danger, signal_ok, signal_warn, ty_device_title, ty_mono,
    ty_mono_sm, ty_mono_strong, ty_overline, ty_section_title, workspace_header,
};

/// A bulb: used for a bridge that owns lights (Philips Hue).
static BULB_ICON: Icon = Icon {
    name: "totem-bulb",
    view: 16.0,
    body: r#"<path d="M8 1.75a3.6 3.6 0 0 0-2.02 6.58c.33.23.53.6.57 1l.04.42h2.82l.04-.42c.04-.4.24-.77.57-1A3.6 3.6 0 0 0 8 1.75Z" stroke-linecap="round" stroke-linejoin="round" stroke="currentColor"/><path d="M6.6 12.6h2.8" stroke-linecap="round" stroke="currentColor"/>"#,
};

/// A house outline: used for a bridge that pairs accessories directly (HomeKit).
static HOUSE_ICON: Icon = Icon {
    name: "totem-house",
    view: 16.0,
    body: r#"<path d="M2.4 7.15L8 2.4l5.6 4.75v5.95a.7.7 0 0 1-.7.7H3.1a.7.7 0 0 1-.7-.7Z" stroke-linecap="round" stroke-linejoin="round" stroke="currentColor"/><path d="M6.3 13.8v-3.2h3.4v3.2" stroke-linecap="round" stroke-linejoin="round" stroke="currentColor"/>"#,
};

/// Technical System view housing Adapters, raw Paths & Schemas, and Grants.
pub(super) fn system_view(s: &State, k: &Kit, dark: bool, overlays: &mut Vec<El>) -> El {
    let tabs = SystemTab::ALL.into_iter().fold(
        row()
            .key("system-tabs")
            .role("tablist")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(14.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_muted),
        |r, tab| {
            let active = s.system_tab == tab;
            r.child(
                el().key(format!("sys-tab-{}", tab.label()))
                    .role("tab")
                    .label(tab.label())
                    .checked(active)
                    .focusable(true)
                    .h(24.0)
                    .px(12.0)
                    .center()
                    .radius(12.0)
                    .fill(if active {
                        k.c.layer_03
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover(if active {
                        Color::TRANSPARENT
                    } else {
                        k.c.hover
                    })
                    .on_press_tx(move |s: &mut State, tx| dispatch(s, Msg::SelectSystemTab(tab), tx))
                    .child(
                        text(tab.label())
                            .font(k.ty.text_xsmall)
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .a11y_hidden(),
                    ),
            )
        },
    );

    let content = match s.system_tab {
        SystemTab::Adapters => adapters_sections(s, k, dark),
        SystemTab::Paths => paths_table(s, k),
        SystemTab::Grants => grants_table(s, k),
    };

    setup_dialog(s, k, dark, overlays);

    col()
        .key("system-pane")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(k, "System", tabs))
        .children(error_banner(s, k))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .px(GUTTER)
                .py(20.0)
                .child(content),
        )
}

/// Adapters tab: what is waiting to be set up, above what is already running.
fn adapters_sections(s: &State, k: &Kit, dark: bool) -> El {
    let mut sections = col().key("adapters-sections").w_full().gap(24.0);

    if !s.discovered.is_empty() {
        sections = sections.child(discovered_section(s, k, dark));
    }

    sections.child(
        col()
            .key("running-adapters")
            .w_full()
            .gap(12.0)
            .child(section_heading(k, "Running adapters"))
            .child(adapters_table(s, k, dark)),
    )
}

/// Local bridges found on the network, as a calm 2×2 grid of quiet cards.
fn discovered_section(s: &State, k: &Kit, dark: bool) -> El {
    let unconfigured = s.discovered.iter().filter(|b| !b.configured).count();
    let summary = if unconfigured > 0 {
        format!("{unconfigured} ready")
    } else {
        format!("{} found", s.discovered.len())
    };

    let header = row()
        .key("discovered-header")
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(section_heading(k, "Discovered on your network"))
        .child(text(summary).font(k.ty.text_xsmall).color(k.c.text_muted));

    let mut grid = col().key("discovered-grid").w_full().gap(12.0);
    for pair in s.discovered.chunks(2) {
        let mut grid_row = row().w_full().gap(12.0);
        for bridge in pair {
            grid_row = grid_row.child(discovered_card(bridge, k, dark));
        }
        if pair.len() == 1 {
            // Keep the card width of the row above when the last row holds a single bridge.
            grid_row = grid_row.child(el().grow(1.0).min_w(0.0).a11y_hidden());
        }
        grid = grid.child(grid_row);
    }

    col()
        .key("discovered-section")
        .w_full()
        .gap(12.0)
        .child(header)
        .child(grid)
}

fn discovered_card(bridge: &DiscoveredBridge, k: &Kit, dark: bool) -> El {
    let glyph = discovery_icon(bridge.kind);

    let tile = el()
        .key(format!("discovered-glyph-{}", bridge.id))
        .size(34.0, 34.0)
        .center()
        .radius(9.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(icon(glyph, 16.0).color(k.c.icon_base).a11y_hidden())
        .a11y_hidden();

    let identity = row()
        .grow(1.0)
        .min_w(0.0)
        .center_y()
        .gap(11.0)
        .child(tile)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text(&bridge.name)
                        .font(ty_device_title())
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(&bridge.protocol)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                ),
        );

    let trailing = if bridge.configured {
        let mirroring = bridge.kind == DiscoveryKind::HomeAssistant && bridge.read_only_mirror;
        let bridge_id = bridge.id.clone();
        row()
            .center_y()
            .gap(10.0)
            .shrink()
            .child(
                text(if mirroring { "Mirroring" } else { "Connected" })
                    .font(k.ty.text_xsmall_medium)
                    .color(k.c.text_muted),
            )
            .child(
                Button::new("Edit")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut State, tx| {
                        dispatch(s, Msg::OpenDeviceSetup(bridge_id.clone()), tx);
                    })
                    .build(k)
                    .key(format!("edit-btn-{}", bridge.id)),
            )
    } else {
        let bridge_id = bridge.id.clone();
        pill_action_button_compact(
            k,
            dark,
            format!("setup-btn-{}", bridge.id),
            "Set up",
            None,
            false,
            false,
            move |s: &mut State, tx| {
                dispatch(s, Msg::OpenDeviceSetup(bridge_id.clone()), tx);
            },
        )
    };

    row()
        .key(format!("discovered-card-{}", bridge.id))
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .center_y()
        .justify_between()
        .gap(12.0)
        .px(16.0)
        .py(14.0)
        .radius(14.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(identity)
        .child(trailing)
}

fn discovery_icon(kind: DiscoveryKind) -> &'static Icon {
    match kind {
        DiscoveryKind::PhilipsHue => &BULB_ICON,
        DiscoveryKind::LutronCaseta => &icons::SLIDERS,
        DiscoveryKind::HomeKit => &HOUSE_ICON,
        DiscoveryKind::HomeAssistant => &icons::BRANCH,
    }
}

fn section_heading(k: &Kit, title: &str) -> El {
    text(title).font(ty_section_title()).color(k.c.text_base)
}

/// Guided setup sheet, opened from a discovered card and drawn into `overlays`.
fn setup_dialog(s: &State, k: &Kit, dark: bool, overlays: &mut Vec<El>) {
    let Some(bridge_id) = s.setup_modal.bridge_id.as_deref() else {
        return;
    };
    let Some(bridge) = s.discovered.iter().find(|b| b.id == bridge_id) else {
        return;
    };

    let fields = match bridge.kind {
        DiscoveryKind::HomeAssistant => home_assistant_fields(s, k),
        DiscoveryKind::PhilipsHue => pairing_card(
            k,
            "setup-hue-steps",
            [
                (
                    "Press the link button",
                    "The round link button on top of the Hue Bridge.",
                ),
                (
                    "Totem pairs locally",
                    "Lights and dimmers are found on your own network — no Hue account, no cloud.",
                ),
            ],
        ),
        DiscoveryKind::LutronCaseta => pairing_card(
            k,
            "setup-lutron-steps",
            [
                (
                    "Press and hold the bridge button",
                    "Hold it until the bridge's status light blinks.",
                ),
                (
                    "Totem pairs over LEAP",
                    "Local TLS only — your Lutron account is never needed.",
                ),
            ],
        ),
        DiscoveryKind::HomeKit => homekit_fields(s, k),
    };

    let body = col()
        .key("device-setup-body")
        .w_full()
        .px(16.0)
        .pb(18.0)
        .gap(14.0)
        .child(fields)
        .child(setup_footer(s, k, dark, bridge));

    Dialog::new("device-setup", format!("Set up {}", bridge.name))
        .open(true)
        .fit()
        .width(468.0)
        .description(bridge.detail.as_str())
        .on_close(|s: &mut State| {
            let _ = crate::state::update(s, Msg::CloseDeviceSetup);
        })
        .child(body)
        .build(k, overlays);
}

fn home_assistant_fields(s: &State, k: &Kit) -> El {
    let readonly_card = row()
        .key("setup-ha-readonly-card")
        .w_full()
        .center_y()
        .justify_between()
        .gap(14.0)
        .px(14.0)
        .py(12.0)
        .radius(12.0)
        .border(1.0, k.c.border_base)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text("Read-only mirror")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(
                        "Mirrors devices and states into Totem without sending commands back. \
                         Existing Home Assistant automations stay untouched.",
                    )
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap(),
                ),
        )
        .child(
            Switch::new(s.setup_modal.read_only_mirror)
                .label("Read-only mirror")
                .hide_label()
                .on_toggle_tx(|s: &mut State, tx| {
                    dispatch(s, Msg::ToggleSetupReadOnlyMirror, tx);
                })
                .build(k)
                .key("setup-ha-readonly-switch"),
        );

    col()
        .key("setup-ha-fields")
        .w_full()
        .gap(14.0)
        .child(
            col()
                .w_full()
                .gap(6.0)
                .child(field_eyebrow(k, "Local address"))
                .child(
                    TextInput::new(&s.setup_modal.host_input)
                        .label("Home Assistant address")
                        .placeholder("http://homeassistant.local:8123")
                        .width(None)
                        .on_edit(|s: &mut State| &mut s.setup_modal.host_input)
                        .build(k),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(6.0)
                .child(field_eyebrow(k, "Long-lived access token"))
                .child(
                    TextInput::new(&s.setup_modal.token_input)
                        .label("Home Assistant long-lived access token")
                        .placeholder("Paste Home Assistant long-lived token…")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut State| &mut s.setup_modal.token_input)
                        .build(k),
                ),
        )
        .child(readonly_card)
}

fn homekit_fields(s: &State, k: &Kit) -> El {
    col().key("setup-homekit-fields").w_full().gap(8.0).child(
        col()
            .w_full()
            .gap(6.0)
            .child(field_eyebrow(k, "Setup code"))
            .child(
                TextInput::new(&s.setup_modal.pairing_code)
                    .label("HomeKit setup code")
                    .placeholder("XXX-XX-XXX")
                    .width(None)
                    .on_edit(|s: &mut State| &mut s.setup_modal.pairing_code)
                    .build(k),
            )
            .child(
                text("Eight digits, printed on the accessory or its packaging.")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap(),
            ),
    )
}

/// Quiet eyebrow above a field, so a filled input keeps its label.
fn field_eyebrow(k: &Kit, label: &str) -> El {
    text(label).font(k.ty.text_xsmall).color(k.c.text_muted)
}

/// Two numbered steps of local pairing, without a wall of text.
fn pairing_card(k: &Kit, key: &str, steps: [(&str, &str); 2]) -> El {
    col()
        .key(key)
        .w_full()
        .gap(12.0)
        .px(14.0)
        .py(12.0)
        .radius(12.0)
        .border(1.0, k.c.border_muted)
        .child(pairing_step(k, "1", steps[0].0, steps[0].1))
        .child(pairing_step(k, "2", steps[1].0, steps[1].1))
}

fn pairing_step(k: &Kit, index: &str, title: &str, detail: &str) -> El {
    row()
        .w_full()
        .items_start()
        .gap(10.0)
        .child(
            el().size(18.0, 18.0)
                .mt(1.0)
                .center()
                .radius(9.0)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(index)
                        .font(ty_mono_sm())
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                )
                .a11y_hidden(),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(text(title).font(k.ty.ui_medium).color(k.c.text_base).wrap())
                .child(
                    text(detail)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        )
}

fn setup_footer(s: &State, k: &Kit, dark: bool, bridge: &DiscoveredBridge) -> El {
    let confirm_label = match bridge.kind {
        DiscoveryKind::HomeAssistant if s.setup_modal.read_only_mirror => "Start mirroring",
        DiscoveryKind::HomeAssistant => "Connect bridge",
        DiscoveryKind::HomeKit => "Pair bridge",
        DiscoveryKind::PhilipsHue | DiscoveryKind::LutronCaseta => "Connect bridge",
    };

    row()
        .key("setup-footer")
        .w_full()
        .center_y()
        .justify_end()
        .gap(8.0)
        .pt(4.0)
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Regular)
                .on_press_tx(|s: &mut State, tx| dispatch(s, Msg::CloseDeviceSetup, tx))
                .build(k)
                .key("setup-cancel"),
        )
        .child(pill_action_button(
            k,
            dark,
            "setup-confirm".to_owned(),
            confirm_label,
            None,
            true,
            !s.setup_modal.can_submit(bridge),
            |s: &mut State, tx| dispatch(s, Msg::CompleteDeviceSetup, tx),
        ))
}

fn adapters_table(s: &State, k: &Kit, dark: bool) -> El {
    let header = row()
        .w_full()
        .h(34.0)
        .px(18.0)
        .center_y()
        .gap(12.0)
        .child(hdr_cell(k, "ADAPTER", 160.0))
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
            text("GRANTS")
                .w(60.0)
                .font(ty_overline())
                .color(k.c.text_muted)
                .align(Align::End),
        )
        .child(hdr_cell(k, "STATUS", 88.0));

    let mut table = col()
        .key("adapters-table")
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .child(header)
        .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden());

    for (idx, ad) in s.adapters.iter().enumerate() {
        let expanded = s.expanded_adapters.contains(&ad.principal);
        table = table.child(adapter_row(k, dark, ad, expanded));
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
fn adapter_row(k: &Kit, dark: bool, ad: &AdapterSummary, expanded: bool) -> El {
    let dot = match ad.health {
        AdapterHealthKind::Running => signal_ok(k),
        AdapterHealthKind::Degraded => signal_warn(k, dark),
        AdapterHealthKind::Stopped => signal_danger(k),
    };
    let principal = ad.principal.clone();

    row()
        .key(format!("adapter-row-{}", ad.principal))
        .role("button")
        .label(format!("Inspect {}", ad.name))
        .expanded(expanded)
        .focusable(true)
        .w_full()
        .h(46.0)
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
        .on_press_tx(move |s: &mut State, tx| {
            dispatch(s, Msg::ToggleAdapterExpanded(principal.clone()), tx);
        })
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
                .w(60.0)
                .font(ty_mono_strong())
                .color(k.c.text_muted)
                .align(Align::End),
        )
        .child(
            row()
                .w(88.0)
                .center_y()
                .justify_between()
                .gap(6.0)
                .child(
                    text(ad.health.label())
                        .font(k.ty.text_xsmall_medium)
                        .color(if ad.health == AdapterHealthKind::Running {
                            k.c.text_base
                        } else {
                            dot
                        })
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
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
                ),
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
        text("This adapter mounts no paths of its own.")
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
        .child(
            row().w_full().center_y().justify_end().child(
                Button::new("View paths & schemas")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .on_press_tx(|s: &mut State, tx| {
                        dispatch(s, Msg::SelectSystemTab(SystemTab::Paths), tx);
                    })
                    .build(k)
                    .key(format!("adapter-paths-link-{principal}")),
            ),
        )
}

fn hairline(k: &Kit, key: &str) -> El {
    el().key(key)
        .w_full()
        .h(1.0)
        .fill(k.c.border_muted)
        .a11y_hidden()
}

fn paths_table(s: &State, k: &Kit) -> El {
    let header = row()
        .w_full()
        .h(34.0)
        .px(18.0)
        .center_y()
        .gap(12.0)
        .child(hdr_flex(k, "PATH", 1.1))
        .child(hdr_flex(k, "SCHEMAS", 1.0))
        .child(hdr_flex(k, "OWNER", 0.9));

    let mut table = col()
        .key("paths-table")
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .child(header)
        .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden());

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
        table = table.child(
            row()
                .key(format!("sys-path-{}", thing.thing_id.id))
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
                    text(schemas.join(", "))
                        .font(ty_mono())
                        .color(k.c.text_muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(thing.owner.as_deref().unwrap_or("—"))
                        .font(ty_mono())
                        .color(k.c.text_muted)
                        .grow(0.9)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                ),
        );
        if idx + 1 < s.things.len() {
            table = table.child(
                el().key(format!("sys-path-sep-{}", thing.thing_id.id))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }
    table
}

fn grants_table(s: &State, k: &Kit) -> El {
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

    let mut table = col()
        .key("grants-table")
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .child(header)
        .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden());

    for (idx, g) in s.grants.iter().enumerate() {
        table = table.child(
            row()
                .key(format!("sys-grant-{}", g.id))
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
                ),
        );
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
