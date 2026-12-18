//! Approvals: what is waiting for the person's yes or no.
//!
//! Each card says who wants to do what to which device, in plain words, with Deny and Allow.
//! Raw identifiers (path, schema, payload fingerprint) stay inside a closed "Technical details"
//! disclosure.

use rune::{El, ScrollSpec, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant};
use rune_theme_opencode::icons;

use crate::protocol::short_digest;
use crate::state::{
    Msg, PendingApproval, ResolvedApproval, Section, State, dispatch,
};
use crate::view::controls::pill_action_button;
use crate::view::{
    Kit, error_banner, signal_danger, signal_ok, signal_warn, ty_device_title, ty_mono,
    ty_mono_sm, ty_overline, workspace_header,
};

pub(super) fn view(s: &State, k: &Kit, dark: bool) -> El {
    let pending = s.filtered_approvals();
    let active_room = s.selected_room_label();

    let trailing = row()
        .key("requests-hdr-controls")
        .center_y()
        .gap(10.0)
        .child(
            text(match pending.len() {
                0 => "Nothing waiting".to_owned(),
                1 if !s.may_answer_approvals() => "1 waiting for approval".to_owned(),
                n if !s.may_answer_approvals() => format!("{n} waiting for approval"),
                1 => "1 needs your approval".to_owned(),
                n => format!("{n} need your approval"),
            })
            .font(k.ty.text_xsmall_medium)
            .color(k.c.text_muted),
        )
        .child(
            Button::new("Back to Home")
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut State, tx: &mut Tx| dispatch(s, Msg::SelectSection(Section::Home), tx))
                .build(k)
                .min_h(k.min_target())
                .key("requests-back-home"),
        );

    let mut body = col()
        .key("requests-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .clip_fade(0.0, 0.0, 0.0, 16.0)
        .px(k.page_gutter())
        .py(24.0)
        .gap(16.0);

    if pending.is_empty() {
        body = body.child(
            col()
                .key("requests-empty")
                .w_full()
                .py(64.0)
                .center()
                .gap(4.0)
                .child(
                    text("No approvals waiting")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text("When a person, app or routine needs your approval to control a device, it shows up here.")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .align(rune::Align::Center)
                        .w_full()
                        .wrap(),
                ),
        );
    } else {
        for item in pending {
            body = body.child(request_card(s, k, dark, item));
        }
    }

    if !s.resolved_approvals.is_empty() {
        body = body.child(resolved_section(k, &s.resolved_approvals));
    }

    let page_title = active_room
        .as_deref()
        .map(|r| format!("Approvals in {r}"))
        .unwrap_or_else(|| "Approvals".to_owned());

    col()
        .key("requests-pane")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(workspace_header(k, &page_title, trailing))
        .children(error_banner(s, k))
        .child(body)
}

fn request_card(s: &State, k: &Kit, dark: bool, item: &PendingApproval) -> El {
    let id = item.ask.approval_id.clone();
    let id_deny = id.clone();
    let id_allow = id.clone();
    let id_toggle = id.clone();
    let req_event_id = item.ask.request_event_id.clone();
    let trace_open = s.expanded_request_traces.contains(&id);

    let room = s.room_label_of(&item.ask.path);
    // Counted from the hub's own expiry, so the home's time zone never changes it.
    let expires = item.expires_ms.map_or_else(
        || format!("expires at {}", s.clock_at_home(&item.ask.expires_at)),
        |at| crate::approval_words::expires_in(at, s.clock_ms),
    );
    let answers = s.may_answer_approvals() && !item.asked_by_me;
    let is_tainted = item.provenance.is_tainted_llm();
    let missing_payload = item.payload.is_none();

    let dot_color = if is_tainted {
        signal_danger(k)
    } else {
        signal_warn(k, dark)
    };

    let top = col()
        .w_full()
        .px(20.0)
        .pt(18.0)
        .pb(16.0)
        .gap(8.0)
        .child({
            // A phone-width card puts where and until when under the headline, so neither is cut.
            let narrow = k.narrow;
            let headline = text(&item.headline).font(ty_device_title()).color(k.c.text_base);
            let head = row()
                .center_y()
                .gap(8.0)
                .shrink()
                .min_w(0.0)
                .child(icon(&icons::SHIELD, 14.0).color(dot_color).a11y_hidden())
                .child(if narrow {
                    headline.grow(1.0).min_w(0.0).wrap()
                } else {
                    headline.truncate().shrink()
                });
            let meta = text(format!("{room}, {expires}"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted);
            if narrow {
                col()
                    .w_full()
                    .gap(4.0)
                    .child(head.w_full())
                    .child(meta.pl(22.0))
            } else {
                row()
                    .w_full()
                    .center_y()
                    .justify_between()
                    .gap(12.0)
                    .child(head)
                    .child(meta)
            }
        })
        // What Allow would do, in words, before the reason it needs approval.
        .children(item.change_line().map(|change| {
            text(change)
                .key(format!("req-change-{id}"))
                .pl(22.0)
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .w_full()
                .wrap()
        }))
        .child(
            text(item.reason_line())
                .pl(22.0)
                .font(k.ty.ui)
                .color(if is_tainted {
                    signal_danger(k)
                } else {
                    k.c.text_muted
                })
                .w_full()
                .wrap(),
        )
        .children((missing_payload && answers).then(|| {
            text("This app didn't receive the exact change, so it can't be allowed from here. Deny it, or ask for it again.")
                .pl(22.0)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
        }));

    let disclosure_body = trace_open.then(|| {
        let payload_str = item
            .payload
            .as_ref()
            .and_then(|v| serde_json::to_string(v).ok())
            .unwrap_or_else(|| "Not received".to_owned());
        let full_hash = item.ask.payload_hash.clone();
        let ev_jump = req_event_id.clone();

        col()
            .key(format!("req-trace-details-{id}"))
            .w_full()
            .px(20.0)
            .py(14.0)
            .gap(8.0)
            .fill(k.c.bg_deep)
            .child(tech_line(k, "Asked by", &item.ask.principal))
            .child(tech_line(k, "Device path", &item.ask.path))
            .child(tech_line(k, "Message type", &item.ask.schema))
            .child(tech_line(k, "Contents", &payload_str))
            .child(
                row()
                    .w_full()
                    .center_y()
                    .gap(12.0)
                    .child(
                        text("Fingerprint")
                            .w(112.0)
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted),
                    )
                    .child(
                        row()
                            .center_y()
                            .gap(6.0)
                            .child(
                                text(short_digest(&item.ask.payload_hash))
                                    .font(ty_mono())
                                    .color(k.c.text_base)
                                    .selectable(true),
                            )
                            .child(
                                IconButton::new(&icons::COPY)
                                    .label("Copy fingerprint")
                                    .variant(IconButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |_: &mut State, tx: &mut Tx| {
                                        tx.copy(full_hash.clone());
                                    })
                                    .build(k)
                                    .min_h(k.min_target())
                                    .key(format!("req-copy-sha-{id}")),
                            ),
                    ),
            )
            .children((!ev_jump.is_empty()).then(|| {
                row()
                    .w_full()
                    .pt(4.0)
                    .child(
                        Button::new("Open in Activity")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut State, tx: &mut Tx| {
                                dispatch(s, Msg::InspectEventById(ev_jump.clone()), tx);
                            })
                            .build(k)
                            .min_h(k.min_target())
                            .key(format!("req-open-tl-{id}")),
                    )
            }))
    });

    let actions = row()
        .w_full()
        .pl(12.0)
        .pr(20.0)
        .py(12.0)
        .center_y()
        .justify_between()
        .gap(12.0)
        .child(
            row()
                .key(format!("req-inspect-toggle-{id}"))
                .role("button")
                .label("Technical details")
                .expanded(trace_open)
                .focusable(true)
                .h(k.target_size(28.0))
                .px(8.0)
                .center_y()
                .gap(6.0)
                .radius(k.radius.md)
                .hover(k.c.hover)
                .on_press(move |s: &mut State, tx: &mut Tx| {
                    dispatch(s, Msg::ToggleRequestTrace(id_toggle.clone()), tx);
                })
                .child(
                    icon(
                        if trace_open {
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
                    text("Technical details")
                        .font(k.ty.text_xsmall_medium)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        )
        .child(if !answers {
            // Family, a guest or an assistant: the hub never lets them answer, so they see
            // that it waits.
            text("Waiting for approval")
                .key(format!("approval-waiting-{id}"))
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted)
        } else {
            row()
                .center_y()
                .gap(10.0)
                .child(pill_action_button(
                    k,
                    dark,
                    format!("approval-deny-{id}"),
                    "Deny",
                    None,
                    false,
                    item.submitting,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::DecideApproval {
                                approval_id: id_deny.clone(),
                                approved: false,
                            },
                            tx,
                        );
                    },
                ))
                .child(pill_action_button(
                    k,
                    dark,
                    format!("approval-allow-{id}"),
                    "Allow",
                    None,
                    true,
                    item.submitting || missing_payload,
                    move |s: &mut State, tx| {
                        dispatch(
                            s,
                            Msg::DecideApproval {
                                approval_id: id_allow.clone(),
                                approved: true,
                            },
                            tx,
                        );
                    },
                ))
        });

    let mut card = col()
        .key(format!("request-card-{id}"))
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_base)
        .clip_rounded(14.0)
        .child(top);

    if let Some(details) = disclosure_body {
        card = card
            .child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
            .child(details);
    }

    card.child(el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden())
        .child(actions)
}

fn tech_line(k: &Kit, label: &str, value: &str) -> El {
    row()
        .w_full()
        .center_y()
        .gap(12.0)
        .child(
            text(label)
                .w(112.0)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted),
        )
        .child(
            text(value)
                .font(ty_mono())
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0)
                .wrap()
                .selectable(true),
        )
}

fn resolved_section(k: &Kit, resolved: &[ResolvedApproval]) -> El {
    let mut list = col()
        .w_full()
        .fill(k.c.layer_01)
        .radius(14.0)
        .border(1.0, k.c.border_muted);

    for (idx, item) in resolved.iter().enumerate() {
        let dot = if item.approved {
            signal_ok(k)
        } else {
            k.c.text_muted
        };
        list = list.child(
            row()
                .key(format!("resolved-{}", item.approval_id))
                .w_full()
                .h(44.0)
                .px(18.0)
                .center_y()
                .gap(10.0)
                .child(
                    text(if item.approved { "Allowed" } else { "Denied" })
                        .w(72.0)
                        .font(k.ty.text_xsmall_medium)
                        .color(dot),
                )
                .child(
                    text(&item.headline)
                        .font(k.ty.ui)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(format!("{} at {}", item.room, item.decided_at))
                        .font(ty_mono_sm())
                        .color(k.c.text_muted),
                ),
        );
        if idx + 1 < resolved.len() {
            list = list.child(
                el().key(format!("resolved-sep-{}", item.approval_id))
                    .w_full()
                    .h(1.0)
                    .fill(k.c.border_muted)
                    .a11y_hidden(),
            );
        }
    }

    col()
        .key("resolved-requests")
        .w_full()
        .gap(8.0)
        .child(text("RECENT").font(ty_overline()).color(k.c.text_muted))
        .child(list)
}
