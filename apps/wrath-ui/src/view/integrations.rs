//! Settings > Integrations: what the hub runs, what it found on the network, and the catalog
//! picker. The add flow, details and the Apple Home panel live in `integrations_add`.

use rune::{Color, El, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Spinner, TextInput};
use rune_theme_opencode::icons;

use crate::integrations::{Health, IntegrationStatus};
use crate::manage::form::{file_only, picker_list};
use crate::manage::wire::{CatalogEntry, EntryState, FoundItem};
use crate::manage::{Load, ManageMsg, ManagePage, not_addable_reason};
use crate::state::{SessionState, Msg, State, dispatch};
use crate::view::controls::pill_action_button_compact;
use crate::view::system::{card, hairline, section_heading};
use crate::view::{Kit, integrations_add, signal_danger, signal_ok, ty_mono_sm, ty_overline};

/// Sends one [`ManageMsg`] from a press.
pub(super) fn send(msg: ManageMsg) -> impl Fn(&mut State, &mut Tx) + 'static {
    move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::Manage(msg.clone()), tx)
}

pub(super) fn section(s: &State, k: &Kit, dark: bool) -> El {
    match &s.manage.page {
        ManagePage::List { .. } => list_page(s, k, dark),
        ManagePage::Picker => picker_page(s, k),
        ManagePage::Add(adding) => integrations_add::add_page(s, k, dark, adding),
        ManagePage::Details(screen) => integrations_add::details_page(s, k, dark, screen),
        ManagePage::AppleHome { back } => integrations_add::apple_home_page(s, k, *back),
    }
}

/// A quiet "‹ Integrations" link back up one level.
pub(super) fn back_link(k: &Kit, key: &str, label: &str, msg: ManageMsg) -> El {
    row()
        .key(key)
        .role("button")
        .label(format!("Back to {label}"))
        .focusable(true)
        .h(k.target_size(26.0))
        .pl(4.0)
        .pr(10.0)
        .ml(-4.0)
        .center_y()
        .gap(4.0)
        .radius(k.radius.lg)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(send(msg))
        .child(icon(&icons::CHEVRON_LEFT, 12.0).color(k.c.icon_muted).a11y_hidden())
        .child(
            text(label)
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted)
                .a11y_hidden(),
        )
}

/// Colour of a status word: red only for a problem.
pub(super) fn state_color(k: &Kit, health: Health) -> Color {
    match health {
        Health::NotWorking | Health::PartlyWorking => signal_danger(k),
        Health::Working => signal_ok(k),
        Health::Starting | Health::TurnedOff | Health::NoData => k.c.text_muted,
    }
}

/// Why nothing can be added right now, if something stands in the way.
fn add_blocked(s: &State) -> Option<String> {
    if let Some(reason) = &s.manage.unavailable {
        return Some(reason.clone());
    }
    match &s.connection {
        SessionState::Offline { .. } => {
            Some("Integrations can be added once the hub is reachable again.".to_owned())
        }
        SessionState::Connecting(_) => Some("Waiting for the hub to answer.".to_owned()),
        _ => None,
    }
}

fn list_page(s: &State, k: &Kit, dark: bool) -> El {
    let list = crate::integrations::collect(&s.values);
    let problems = list.iter().filter(|i| i.health() == Health::NotWorking).count();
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
            SessionState::Connected { .. } => (
                "No integrations yet",
                "Add one to bring in lights, locks and sensors.",
            ),
            SessionState::Offline { .. } => (
                "Can't load integrations",
                "They show here once the hub is reachable again.",
            ),
            SessionState::Demo => (
                "No integrations in the demo home",
                "Its devices are samples. Connect to your hub to add integrations.",
            ),
            _ => ("Loading integrations", "Waiting for the hub to answer."),
        };
        body = body.child(
            col()
                .key("integrations-empty")
                .w_full()
                .py(32.0)
                .center()
                .gap(4.0)
                .px(18.0)
                .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
                .child(
                    text(detail)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .align(rune::Align::Center)
                        .w_full()
                        .wrap(),
                ),
        );
    } else {
        for (idx, status) in list.iter().enumerate() {
            if idx > 0 {
                body = body.child(hairline(k, &format!("integration-sep-{}", status.id)));
            }
            body = body.child(integration_row(k, status, s.clock_ms));
        }
    }

    let blocked = add_blocked(s);
    let mut add_row = row()
        .key("integrations-add")
        .w_full()
        .center_y()
        .gap(12.0)
        .child(pill_action_button_compact(
            k,
            dark,
            "integrations-add-btn".to_owned(),
            if k.narrow { "Add integration" } else { "Add an integration" },
            Some(&icons::PLUS),
            false,
            blocked.is_some(),
            send(ManageMsg::OpenPicker),
        ));
    if let Some(reason) = blocked {
        add_row = add_row.child(
            text(reason)
                .key("integrations-add-blocked")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        );
    }

    let mut section = col()
        .key("integrations-section")
        .w_full()
        .gap(12.0)
        .children((!k.narrow).then_some(header));
    if let ManagePage::List { notice: Some(notice) } = &s.manage.page {
        section = section.child(
            text(notice)
                .key("integrations-notice")
                .role("status")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        );
    }
    // An empty list for a token the hub keeps integrations from says nothing about the hub:
    // the reason Add is unavailable, under it, is all there is to say.
    let hidden_from_token = list.is_empty() && s.manage.unavailable.as_deref() == Some(crate::manage::ROOT_ONLY);
    if !hidden_from_token {
        section = section.child(body);
    }

    let offers = s.manage.offers();
    if !offers.is_empty() && s.manage.unavailable.is_none() {
        let mut found = card(k, "found-card");
        for (idx, item) in offers.iter().enumerate() {
            if idx > 0 {
                found = found.child(hairline(k, &format!("found-sep-{}", item.found_id)));
            }
            found = found.child(found_row(s, k, dark, item));
        }
        section = section.child(
            col()
                .key("found-section")
                .w_full()
                .gap(10.0)
                .pt(12.0)
                .child(section_heading(k, if k.narrow { "Nearby" } else { "Found on your network" }))
                .child(found),
        );
    }
    section.child(col().w_full().pt(8.0).child(add_row))
}

fn integration_row(k: &Kit, status: &IntegrationStatus, now_ms: u64) -> El {
    let detail = status.detail(now_ms);
    let mut line = row()
        .key(format!("integration-{}", status.id))
        .role("button")
        .label(format!("{}, {}", status.name, status.health().label()));
    // The reason is read after the name and state, as it is seen under them.
    if let Some(d) = &detail {
        line = line.description(d.clone());
    }
    line
        .focusable(true)
        .w_full()
        .min_h(52.0)
        .pl(18.0)
        .pr(14.0)
        .py(10.0)
        .center_y()
        .justify_between()
        .gap(16.0)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(send(ManageMsg::OpenDetails(status.id.clone())))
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
                        .shrink()
                        .a11y_hidden(),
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
            row()
                .center_y()
                .gap(8.0)
                .children((status.health() == Health::Working).then(|| {
                    el().w(6.0).h(6.0).radius(3.0).fill(signal_ok(k)).a11y_hidden()
                }))
                .child(
                    text(status.health().label())
                        .key(format!("integration-state-{}", status.id))
                        .font(k.ty.text_xsmall_medium)
                        .color(state_color(k, status.health()))
                        .a11y_hidden(),
                )
                .child(icon(&icons::CHEVRON_RIGHT, 12.0).color(k.c.icon_faint).a11y_hidden()),
        )
}

fn found_row(s: &State, k: &Kit, dark: bool, item: &FoundItem) -> El {
    let integration = s.manage.entry(&item.integration).map(|e| e.name.as_str());
    let (title, what) = item.lines(integration);
    let mut sub = row().center_y().gap(8.0).min_w(0.0);
    if let Some(what) = what {
        sub = sub.child(text(what).font(k.ty.text_xsmall).color(k.c.text_muted).truncate().shrink());
    }
    if !item.address.is_empty() {
        sub = sub.child(
            text(&item.address)
                .font(ty_mono_sm())
                .color(k.c.text_muted)
                .truncate()
                .shrink(),
        );
    }
    row()
        .key(format!("found-{}", item.found_id))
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
                    text(title)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(sub),
        )
        .child(pill_action_button_compact(
            k,
            dark,
            format!("found-add-{}", item.found_id),
            "Add",
            None,
            false,
            false,
            send(ManageMsg::AddFound(item.found_id.clone())),
        ))
}

fn picker_page(s: &State, k: &Kit) -> El {
    let query = s.manage.search.text.trim().to_owned();
    let search = TextInput::new(&s.manage.search)
        .label("Search integrations")
        .placeholder("Search integrations")
        .leading_icon(&icons::MAGNIFYING_GLASS)
        .width(None)
        .on_edit(|s: &mut State| &mut s.manage.search)
        .build(k)
        .min_h(k.min_target())
        .key("integrations-search");

    let mut page = col()
        .key("integrations-picker")
        .w_full()
        .max_w(720.0)
        .gap(14.0)
        .child(back_link(k, "picker-back", "Integrations", ManageMsg::ShowList))
        .child(section_heading(k, "Add an integration"))
        .child(search);

    let body = match (&s.manage.catalog, &s.manage.unavailable) {
        (_, Some(reason)) => quiet_block(k, "picker-unavailable", reason, None),
        (Load::Ready(entries), _) => {
            let picker = picker_list(entries, &query);
            if picker.is_empty() {
                no_match(k, &query)
            } else {
                let mut list = col().key("picker-groups").w_full().gap(18.0);
                for (label, group) in &picker.groups {
                    let mut group_card = card(k, &format!("picker-group-{label}"));
                    for (idx, entry) in group.iter().enumerate() {
                        if idx > 0 {
                            group_card = group_card.child(hairline(k, &format!("picker-sep-{}", entry.id)));
                        }
                        group_card = group_card.child(entry_row(k, entry, None));
                    }
                    list = list.child(picker_group(k, label, None, group_card));
                }
                if !picker.file_only.is_empty() {
                    let mut file_card = card(k, "picker-group-file-only");
                    for (idx, entry) in picker.file_only.iter().enumerate() {
                        if idx > 0 {
                            file_card = file_card.child(hairline(k, &format!("picker-sep-{}", entry.id)));
                        }
                        file_card = file_card.child(entry_row(k, entry, picker.own_reason(entry)));
                    }
                    list = list.child(picker_group(
                        k,
                        "Add via the hub's config file",
                        Some(picker.file_only_reason.as_deref().unwrap_or(
                            "These can't be configured from the app yet. Add them to the hub's wrath.toml config file, then restart the hub.",
                        )),
                        file_card,
                    ));
                }
                list
            }
        }
        (Load::Failed(message), _) => quiet_block(
            k,
            "picker-failed",
            message,
            Some(
                Button::new("Try again")
                    .icon(&icons::REFRESH)
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press(send(ManageMsg::ReloadCatalog))
                    .build(k)
                    .min_h(k.min_target())
                    .key("picker-retry"),
            ),
        ),
        (Load::Idle | Load::Loading, _) => {
            if s.connection.is_connected() {
                loading_line(k, "picker-loading", "Getting the list from the hub")
            } else {
                quiet_block(
                    k,
                    "picker-offline",
                    "The list comes from the hub. It shows here once the hub is reachable.",
                    None,
                )
            }
        }
    };
    page = page.child(body);
    page
}

/// One picker heading, an optional line under it, and its card.
fn picker_group(k: &Kit, label: &str, caption: Option<&str>, group_card: El) -> El {
    col()
        .w_full()
        .gap(8.0)
        .child(text(label.to_uppercase()).font(ty_overline()).color(k.c.text_muted))
        .children(caption.map(|c| {
            text(c)
                .key("picker-file-only-reason")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
        }))
        .child(group_card)
}

/// The short word beside an entry's name, if any.
pub(crate) fn entry_note(entry: &CatalogEntry) -> Option<&'static str> {
    match entry.state {
        EntryState::Added => Some("Added"),
        EntryState::AddedInConfigFile => Some("Managed in the hub's config file"),
        _ => None,
    }
}

/// `reason` replaces the summary line: why the hub can't add this one from the app.
fn entry_row(k: &Kit, entry: &CatalogEntry, reason: Option<String>) -> El {
    let note = entry_note(entry);
    // A form or pairing the hub refuses here (a watch-only hub, a cloud sign-in) says why.
    let reason = reason.or_else(|| {
        (!file_only(entry) && !entry.is_added())
            .then(|| not_addable_reason(entry))
            .flatten()
    });
    // A phone has no room beside the name: the note takes the summary's line instead.
    let narrow = k.narrow;
    let wraps = reason.is_some();
    let subtitle = match (narrow, note, reason) {
        (_, _, Some(r)) => r,
        (true, Some(n), None) => n.to_owned(),
        _ => entry.summary.clone(),
    };
    let msg = if entry.is_added() {
        ManageMsg::OpenDetails(entry.id.clone())
    } else {
        ManageMsg::Choose(entry.id.clone())
    };
    row()
        .key(format!("picker-entry-{}", entry.id))
        .role("button")
        .label(match note {
            Some(n) => format!("{}, {}", entry.name, n.to_lowercase()),
            None => entry.name.clone(),
        })
        .focusable(true)
        .w_full()
        .min_h(48.0)
        .pl(18.0)
        .pr(14.0)
        .py(8.0)
        .center_y()
        .gap(16.0)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .on_press(send(msg))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text(&entry.name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .a11y_hidden(),
                )
                .children((!subtitle.is_empty()).then(|| {
                    let line = text(subtitle).font(k.ty.text_xsmall).color(k.c.text_muted);
                    if wraps { line.w_full().wrap() } else { line.truncate().shrink() }
                })),
        )
        .children(note.filter(|_| !narrow).map(|n| {
            text(n)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .nowrap()
                .a11y_hidden()
        }))
        .child(icon(&icons::CHEVRON_RIGHT, 12.0).color(k.c.icon_faint).a11y_hidden())
}

fn no_match(k: &Kit, query: &str) -> El {
    col()
        .key("picker-no-match")
        .w_full()
        .py(28.0)
        .center()
        .gap(4.0)
        .child(
            text(format!("Nothing matches \u{201c}{query}\u{201d}"))
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .align(rune::Align::Center)
                .w_full()
                .wrap(),
        )
        .child(
            text("Check the spelling, or search for the brand or the kind of device.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .align(rune::Align::Center)
                .w_full()
                .wrap(),
        )
        .child(
            col().pt(10.0).child(
                Button::new("Clear search")
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press(send(ManageMsg::ClearSearch))
                    .build(k)
                    .min_h(k.min_target())
                    .key("picker-clear"),
            ),
        )
}

/// One muted sentence, with an optional action under it.
pub(super) fn quiet_block(k: &Kit, key: &str, message: &str, action: Option<El>) -> El {
    col()
        .key(key)
        .w_full()
        .gap(10.0)
        .py(6.0)
        .child(
            text(message)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        )
        .children(action.map(|a| row().child(a)))
}

/// A small spinner with one line beside it.
pub(super) fn loading_line(k: &Kit, key: &str, message: &str) -> El {
    row()
        .key(key)
        .role("status")
        .label(message)
        .center_y()
        .gap(8.0)
        .py(6.0)
        .child(Spinner::new().size(14.0).color(k.c.icon_muted).build(k))
        .child(
            text(message)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .a11y_hidden(),
        )
}
