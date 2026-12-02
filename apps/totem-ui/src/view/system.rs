//! Consumer-friendly Routines (Flows) view and clean System view (Adapters, Paths & Schemas, Grants).

use rune::{Align, Color, El, ScrollSpec, col, el, row, text};
use rune_kit::{Kit, Switch};

use crate::state::{AdapterHealthKind, Msg, State, SystemTab, dispatch};
use crate::view::{
    GUTTER, error_banner, signal_danger, signal_ok, signal_warn, status_dot, ty_device_title,
    ty_mono, ty_mono_strong, ty_overline, workspace_header,
};

/// Human-friendly Routines view (Totem Flows).
pub(super) fn routines_view(s: &State, k: &Kit, _dark: bool) -> El {
    let active_count = s.flows.iter().filter(|f| f.active).count();
    let trailing = text(format!("{active_count} active"))
        .font(k.ty.text_xsmall_medium)
        .color(k.c.text_muted);

    let mut card = col()
        .key("routines-card")
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted);

    if s.flows.is_empty() {
        card = card.child(
            row()
                .w_full()
                .py(40.0)
                .center()
                .child(
                    text("No routines configured")
                        .font(k.ty.ui)
                        .color(k.c.text_muted),
                ),
        );
    } else {
        for (idx, flow) in s.flows.iter().enumerate() {
            let id = flow.id.clone();
            let subtitle = format!("When {} → {}", flow.trigger_summary, flow.action_summary);
            card = card.child(
                row()
                    .key(format!("routine-row-{}", flow.id))
                    .w_full()
                    .min_h(60.0)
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
                                text(&flow.name)
                                    .font(ty_device_title())
                                    .color(k.c.text_base)
                                    .truncate()
                                    .shrink(),
                            )
                            .child(
                                text(subtitle)
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .shrink(),
                            ),
                    )
                    .child(
                        Switch::new(flow.active)
                            .label(format!("{} routine", flow.name))
                            .hide_label()
                            .disabled(!s.preview_mode)
                            .on_toggle_tx(move |s: &mut State, tx| {
                                dispatch(s, Msg::ToggleFlow { flow_id: id.clone() }, tx);
                            })
                            .build(k)
                            .key(format!("routine-switch-{}", flow.id)),
                    ),
            );
            if idx + 1 < s.flows.len() {
                card = card.child(
                    el().key(format!("routine-sep-{}", flow.id))
                        .w_full()
                        .h(1.0)
                        .fill(k.c.border_muted)
                        .a11y_hidden(),
                );
            }
        }
    }

    col()
        .key("routines-pane")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(k, "Routines", None, trailing))
        .children(error_banner(s, k))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .px(GUTTER)
                .py(22.0)
                .child(card),
        )
}

/// Technical System view housing Adapters, raw Paths & Schemas, and Grants.
pub(super) fn system_view(s: &State, k: &Kit, dark: bool) -> El {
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
        SystemTab::Adapters => adapters_table(s, k, dark),
        SystemTab::Paths => paths_table(s, k),
        SystemTab::Grants => grants_table(s, k),
    };

    col()
        .key("system-pane")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(k, "System", None, tabs))
        .children(error_banner(s, k))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .px(GUTTER)
                .py(22.0)
                .child(content),
        )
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
        let dot = match ad.health {
            AdapterHealthKind::Running => signal_ok(k),
            AdapterHealthKind::Degraded => signal_warn(k, dark),
            AdapterHealthKind::Stopped => signal_danger(k),
        };
        table = table.child(
            row()
                .key(format!("adapter-row-{}", ad.principal))
                .w_full()
                .h(46.0)
                .px(18.0)
                .center_y()
                .gap(12.0)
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
                        .gap(6.0)
                        .child(status_dot(dot))
                        .child(
                            text(ad.health.label())
                                .font(k.ty.text_xsmall_medium)
                                .color(k.c.text_base),
                        ),
                ),
        );
        if idx + 1 < s.adapters.len() {
            table = table.child(
                el().key(format!("adapter-sep-{}", ad.principal))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }
    table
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
