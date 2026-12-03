//! Settings: integrations and their health, the hub's identity, and a Developer area that
//! holds the raw paths, message types and permissions behind closed disclosures.

use rune::{Align, Color, El, ScrollSpec, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use rune_theme_opencode::icons;

use crate::devices::format::TempUnit;
use crate::integrations::{IntegrationState, IntegrationStatus};
use crate::state::{AdapterSummary, ConnectionStatus, DevPanel, Msg, State, SystemTab, dispatch};
use crate::view::{
    GUTTER, error_banner, signal_danger, ty_mono, ty_mono_sm, ty_mono_strong, ty_overline,
    ty_section_title, workspace_header,
};

/// How to add an integration until the hub can do it from the app.
const ADD_INTEGRATION_HOWTO: &str =
    "To add an integration, turn it on in the hub's totem.toml file, then restart the hub.";

pub(super) fn system_view(s: &State, k: &Kit, _dark: bool, _overlays: &mut Vec<El>) -> El {
    let tabs = SystemTab::ALL.into_iter().fold(
        row()
            .key("settings-tabs")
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
                el().key(format!("settings-tab-{}", tab.label()))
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
        SystemTab::Integrations => integrations_section(s, k),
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
                .px(GUTTER)
                .py(20.0)
                .child(content),
        )
}

fn section_heading(k: &Kit, title: &str) -> El {
    text(title).font(ty_section_title()).color(k.c.text_base)
}

fn card(k: &Kit, key: &str) -> El {
    col()
        .key(key)
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted)
        .clip_rounded(14.0)
}

/// Integrations as the hub reports them: problems first, each with its reason in words.
fn integrations_section(s: &State, k: &Kit) -> El {
    let list = crate::integrations::collect(&s.values);
    let problems = list.iter().filter(|i| i.state.is_problem()).count();
    let now = crate::store::now_ms();

    let summary = match (list.len(), problems) {
        (0, _) => String::new(),
        (n, 0) => format!("{n} {}", if n == 1 { "integration" } else { "integrations" }),
        (n, p) => format!("{n} {}, {p} not working", if n == 1 { "integration" } else { "integrations" }),
    };

    let header = row()
        .w_full()
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(section_heading(k, "Integrations"))
        .child(
            text(summary)
                .key("integrations-summary")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted),
        );

    let mut body = card(k, "integrations-card");
    if list.is_empty() {
        let (title, detail) = match &s.connection {
            ConnectionStatus::Connected { .. } => (
                "No integrations yet",
                "The hub hasn't reported any integrations. Add one to bring in your devices.",
            ),
            ConnectionStatus::Offline { preview: false, .. } => (
                "Can't load integrations",
                "They show here once the hub is reachable again.",
            ),
            _ => ("Loading integrations", "Waiting for the hub to answer."),
        };
        body = body.child(
            col()
                .key("integrations-empty")
                .w_full()
                .py(40.0)
                .center()
                .gap(4.0)
                .px(18.0)
                .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
                .child(
                    text(detail)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .align(Align::Center)
                        .w_full()
                        .wrap(),
                ),
        );
    } else {
        for (idx, status) in list.iter().enumerate() {
            if idx > 0 {
                body = body.child(hairline(k, &format!("integration-sep-{}", status.id)));
            }
            body = body.child(integration_row(k, status, now));
        }
    }

    let howto = col()
        .key("integrations-add")
        .w_full()
        .gap(4.0)
        .child(text("Add an integration").font(k.ty.ui_medium).color(k.c.text_base))
        .child(
            text(ADD_INTEGRATION_HOWTO)
                .key("integrations-add-howto")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );

    col()
        .key("integrations-section")
        .w_full()
        .gap(12.0)
        .child(header)
        .child(body)
        .child(col().w_full().pt(12.0).child(howto))
}

fn integration_row(k: &Kit, status: &IntegrationStatus, now_ms: u64) -> El {
    let state_color = match status.state {
        IntegrationState::Failed | IntegrationState::Retrying => signal_danger(k),
        IntegrationState::Running => k.c.text_base,
        IntegrationState::Starting | IntegrationState::Stopped | IntegrationState::Unknown => {
            k.c.text_muted
        }
    };
    let detail = status.detail(now_ms);

    row()
        .key(format!("integration-{}", status.id))
        .w_full()
        .min_h(52.0)
        .px(18.0)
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
                    text(&status.name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .children(detail.map(|d| {
                    text(d)
                        .key(format!("integration-detail-{}", status.id))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .w_full()
                        .wrap()
                })),
        )
        .child(
            text(status.state.label())
                .key(format!("integration-state-{}", status.id))
                .font(k.ty.text_xsmall_medium)
                .color(state_color),
        )
}

/// Choices about how this app shows things. Saved on this device, not on the hub.
fn general_section(s: &State, k: &Kit) -> El {
    let current = s.devices.unit;
    let picker = TempUnit::ALL.into_iter().fold(
        row()
            .key("temp-unit")
            .role("radiogroup")
            .label("Temperature unit")
            .center_y()
            .gap(2.0)
            .padding(2.0)
            .radius(14.0)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted),
        |r, unit| {
            let active = unit == current;
            r.child(
                el().key(format!("temp-unit-{}", unit.key()))
                    .role("radio")
                    .label(unit.label())
                    .checked(active)
                    .focusable(true)
                    .h(24.0)
                    .px(10.0)
                    .center()
                    .radius(12.0)
                    .fill(if active { k.c.layer_03 } else { Color::TRANSPARENT })
                    .hover(if active { Color::TRANSPARENT } else { k.c.hover })
                    .on_press_tx(move |s: &mut State, tx| dispatch(s, Msg::SetTempUnit(unit), tx))
                    .child(
                        text(format!("{} {}", unit.label(), unit.suffix()))
                            .font(k.ty.text_xsmall.features("'tnum' 1"))
                            .color(if active { k.c.text_base } else { k.c.text_muted })
                            .nowrap()
                            .a11y_hidden(),
                    ),
            )
        },
    );
    let units = card(k, "general-card").child(
        row()
            .key("general-temperature")
            .w_full()
            .min_h(52.0)
            .px(18.0)
            .py(10.0)
            .center_y()
            .justify_between()
            .gap(16.0)
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(text("Temperature").font(k.ty.ui_medium).color(k.c.text_base))
                    .child(
                        text("Thermostats and sensors on Home use this unit.")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .w_full()
                            .wrap(),
                    ),
            )
            .child(picker),
    );
    col()
        .key("general-section")
        .w_full()
        .gap(12.0)
        .child(section_heading(k, "General"))
        .child(units)
        .child(
            text("Saved on this device.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted),
        )
}

/// The hub's identity and the way out (sign out, or leave the demo).
fn about_section(s: &State, k: &Kit) -> El {
    let info = s.hub_info.as_ref();
    let version = info
        .and_then(|i| i.version.clone())
        .unwrap_or_else(|| "Not reported".to_owned());
    // The hub's own identity from `GET /v1/hub`. The product name ("Totem") says nothing
    // about which hub this is, so only a name the owner gave it is shown, then its id.
    let hub_name = info
        .and_then(|i| i.name.clone())
        .filter(|n| !n.trim().is_empty() && !n.trim().eq_ignore_ascii_case("totem"));
    let hub_id = info
        .and_then(|i| i.hub_id.clone())
        .filter(|id| !id.trim().is_empty());
    let address = if s.preview_mode {
        "None (demo home)".to_owned()
    } else {
        crate::connection::display_host(&s.config.base_url).to_owned()
    };
    let status = match &s.connection {
        ConnectionStatus::Offline { preview: false, .. } => "Offline",
        other => other.label(),
    };

    let mut rows: Vec<(&str, String, bool)> = Vec::new();
    if !s.preview_mode {
        if let Some(name) = hub_name {
            rows.push(("Hub name", name, false));
        }
        if let Some(id) = hub_id {
            rows.push(("Hub ID", id, true));
        }
    }
    rows.extend([
        ("Hub version", if s.preview_mode { "Demo".to_owned() } else { version }, true),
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

    let (action_label, action_note, msg) = if s.preview_mode {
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
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .on_press_tx(move |s: &mut State, tx| dispatch(s, msg.clone(), tx))
                .build(k)
                .key(if s.preview_mode { "about-connect" } else { "about-sign-out" }),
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
        .on_press_tx(move |s: &mut State, tx| dispatch(s, Msg::ToggleDevPanel(panel), tx))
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

fn adapters_table(s: &State, k: &Kit) -> El {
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
        .child(el().w(13.0).a11y_hidden());

    let mut table = col()
        .key("adapters-table")
        .w_full()
        .child(header)
        .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden());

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
                    text(thing.owner.as_deref().unwrap_or("Not reported"))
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
