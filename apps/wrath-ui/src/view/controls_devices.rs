//! Controls for the device kinds beyond lights, switches, locks and doors: alarm panels,
//! thermostat modes and ranges, colour, fans, media, vacuums, irrigation, printers, cameras.
//!
//! Every control here reads a [`DeviceView`] from the pure mapping in `crate::devices` and sends
//! [`DeviceMsg`]s; nothing here decides what a payload means.

use rune::{Align, Color, El, Icon, Key, KeyEvent, TextStyle, Tx, col, el, icon, row, text};
use super::Kit;
use rune_theme_opencode::icons;

use crate::devices::command::{ArmMode, DeviceAction};
use crate::devices::format;
use crate::devices::model::{
    AlarmDialect, AlarmState, Detail, DeviceKind, DeviceView, HelperView, MediaState, Presence,
    ThermoMode, Tone, helper_number_text,
};
use crate::devices::ui::{DeviceMsg, Setpoint};
use crate::protocol::ThingRecord;
use crate::state::{Msg, State, dispatch};
use crate::view::controls::{
    CoverBadgeTone, cover_status_badge_keyed, pill_action_button_compact,
};

/// Numbers people read at a glance: tabular figures so digits never shift as they change.
pub(super) const fn ty_value() -> TextStyle {
    TextStyle::new(12.5, 520.0).features("'tnum' 1").lh(17.0)
}

pub(super) const fn ty_label() -> TextStyle {
    TextStyle::new(11.5, 500.0).lh(15.0)
}

const STEP_CAP: f32 = 26.0;

pub(super) fn send(path: &str, action: DeviceAction) -> impl Fn(&mut State, &mut Tx) + 'static {
    let path = path.to_owned();
    move |s: &mut State, tx: &mut Tx| {
        dispatch(
            s,
            Msg::Device(DeviceMsg::Run {
                path: path.clone(),
                action: action.clone(),
            }),
            tx,
        )
    }
}

fn device_msg(msg: DeviceMsg) -> impl Fn(&mut State, &mut Tx) + 'static {
    move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::Device(msg.clone()), tx)
}

/// Colour for a fact's tone. Neutral facts stay muted.
pub(super) fn tone_color(k: &Kit, dark: bool, tone: Tone) -> Color {
    match tone {
        Tone::Neutral => k.c.text_muted,
        Tone::Warning => super::signal_warn(k, dark),
        Tone::Danger => super::signal_danger(k),
    }
}

/// Read-only value text for the control slot.
fn readout(k: &Kit, dark: bool, key: String, value: &str, tone: Tone) -> El {
    text(value)
        .key(key)
        .font(ty_value())
        .color(match tone {
            Tone::Neutral => k.c.text_base,
            other => tone_color(k, dark, other),
        })
        .min_w(0.0)
        .shrink()
        .truncate()
}

fn badge(k: &Kit, dark: bool, key: String, label: &str, tone: Tone) -> El {
    let tone = match tone {
        Tone::Neutral => CoverBadgeTone::Resting,
        Tone::Warning => CoverBadgeTone::Warning,
        Tone::Danger => CoverBadgeTone::Critical,
    };
    cover_status_badge_keyed(k, dark, key, label, tone)
}

fn button(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    primary: bool,
    disabled: bool,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    pill_action_button_compact(k, dark, key, label, None, primary, disabled, on_press)
}

fn icon_button(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    glyph: &'static Icon,
    disabled: bool,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let size = k.target_size(30.0);
    let mut b = el()
        .key(key)
        .role("button")
        .label(label)
        .disabled(disabled)
        .focusable(!disabled)
        .size(size, size)
        .radius(size / 2.0)
        .center()
        .fill(super::surface::control(dark))
        .hover(k.c.hover)
        .press(k.c.pressed)
        .child(
            icon(glyph, 13.0)
                .color(if disabled { k.c.icon_faint } else { k.c.icon_base })
                .a11y_hidden(),
        );
    if !disabled {
        b = b.on_press(on_press);
    }
    b
}

/// A `−  value  +` stepper sharing the thermostat pill's geometry.
#[allow(clippy::too_many_arguments)]
fn stepper(
    k: &Kit,
    dark: bool,
    key: String,
    value: &str,
    noun: &str,
    width: f32,
    disabled: bool,
    on_dec: impl Fn(&mut State, &mut Tx) + 'static,
    on_inc: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let cap_bg = if dark { k.c.layer_03 } else { k.c.white };
    let size = k.target_size(STEP_CAP);
    let height = size + 4.0;
    let cap = |suffix: &str, label: String, glyph: &'static Icon| {
        let mut c = el()
            .key(format!("{key}-{suffix}"))
            .role("button")
            .label(label)
            .disabled(disabled)
            .focusable(!disabled)
            .size(size, size)
            .radius(size / 2.0)
            .center()
            .fill(cap_bg)
            .hover(k.c.hover)
            .press(k.c.pressed)
            .child(
                icon(glyph, 11.0)
                    .color(if disabled { k.c.icon_faint } else { k.c.icon_base })
                    .a11y_hidden(),
            );
        if disabled {
            c = c.a11y_hidden();
        }
        c
    };
    let mut dec = cap("dec", format!("Decrease {noun}"), &icons::MINUS);
    let mut inc = cap("inc", format!("Increase {noun}"), &icons::PLUS);
    if !disabled {
        dec = dec.on_press(on_dec);
        inc = inc.on_press(on_inc);
    }
    row()
        .key(key.clone())
        .role("group")
        .label(format!("{noun} {value}"))
        .w(width + 2.0 * (size - STEP_CAP))
        .h(height)
        .px(2.0)
        .center_y()
        .justify_between()
        .radius(height / 2.0)
        .fill(super::surface::control(dark))
        .child(dec)
        .child(
            text(value)
                .grow(1.0)
                .font(ty_value())
                .color(if disabled { k.c.text_faint } else { k.c.text_base })
                .align(Align::Center)
                .nowrap(),
        )
        .child(inc)
}

/// A row of mutually exclusive choices; the active one is filled.
fn segmented(k: &Kit, key: String, label: &str, options: Vec<Segment>) -> El {
    let size = k.target_size(24.0);
    let group = if k.narrow { row().flex_wrap() } else { row() };
    options.into_iter().fold(
        group
            .key(key.clone())
            .role("radiogroup")
            .label(label)
            .center_y()
            .gap(2.0)
            // Four 44 pt touch targets and three 2 pt gaps leave 2 pt in a phone slot.
            .px(if k.narrow { 1.0 } else { 2.0 })
            .py(2.0)
            .radius(size / 2.0 + 2.0)
            .fill(super::surface::control(k.dark)),
        |r, seg| {
            let mut item = el()
                .key(format!("{key}-{}", seg.label.to_ascii_lowercase().replace(' ', "-")))
                .role("radio")
                .label(seg.label.clone())
                .checked(seg.active)
                .disabled(seg.disabled)
                .focusable(!seg.disabled)
                .h(size)
                .min_w(size)
                .px(if k.narrow { 6.0 } else { 8.0 })
                .center()
                .radius(size / 2.0)
                .fill(if seg.active { super::surface::control_active(k.dark) } else { Color::TRANSPARENT })
                .hover(if seg.active { Color::TRANSPARENT } else { k.c.hover })
                .child(
                    text(seg.label.clone())
                        .font(k.ty.text_xsmall)
                        .color(if seg.active {
                            k.c.text_base
                        } else if seg.disabled {
                            k.c.text_faint
                        } else {
                            k.c.text_muted
                        })
                        .nowrap()
                        .a11y_hidden(),
                );
            if !seg.disabled && !seg.active {
                item = item.on_press(seg.on_press);
            }
            r.child(item)
        },
    )
}

type PressHandler = Box<dyn Fn(&mut State, &mut Tx)>;

struct Segment {
    label: String,
    active: bool,
    disabled: bool,
    on_press: PressHandler,
}

impl Segment {
    fn new(label: impl Into<String>, active: bool, on_press: impl Fn(&mut State, &mut Tx) + 'static) -> Self {
        Self {
            label: label.into(),
            active,
            disabled: false,
            on_press: Box::new(on_press),
        }
    }
}

/// One labelled line inside a detail strip (`Mode  [Off Heat Cool Auto]`).
pub(super) fn labeled(k: &Kit, label: &str, control: El) -> El {
    row()
        .w_full()
        .center_y()
        .gap(10.0)
        .flex_wrap()
        .child(
            text(label)
                .w(64.0)
                .font(ty_label())
                .color(k.c.text_muted)
                .nowrap(),
        )
        .child(control)
}

pub(super) fn strip(key: String, label: &str) -> El {
    col()
        .key(key)
        .role("group")
        .label(label)
        .w_full()
        .px(16.0)
        .pb(12.0)
        .gap(8.0)
}

/// `true` when a row has extra controls behind its disclosure.
pub(super) fn has_details(view: &DeviceView) -> bool {
    if !view.operable() {
        return false;
    }
    if view.can_identify {
        return true;
    }
    match &view.detail {
        Detail::Light(l) => l.supports_ct || l.supports_color,
        Detail::Thermostat(_) => true,
        Detail::Media(m) => m.muted.is_some() || m.volume.is_some() || !m.sources.is_empty(),
        Detail::Valve(_) => true,
        Detail::Printer(_) => true,
        _ => false,
    }
}

/// The control for a number, a choice, a counter or a timer that lives in the hub: the same
/// stepper, segmented choice and buttons the other kinds use.
fn helper_control(
    k: &Kit,
    dark: bool,
    path: &str,
    name: &str,
    helper: &HelperView,
    busy: bool,
    slot_w: f32,
) -> El {
    let no_value = || crate::protocol::NO_DATA.to_owned();
    match helper {
        HelperView::Number { value, unit, .. } => stepper(
            k,
            dark,
            format!("number-{path}"),
            &value.map_or_else(no_value, |v| helper_number_text(v, unit.as_deref())),
            name,
            128.0_f32.min(slot_w),
            busy || value.is_none(),
            send(path, DeviceAction::NumberStep { up: false }),
            send(path, DeviceAction::NumberStep { up: true }),
        ),
        HelperView::Choice { option, options } if !options.is_empty() && options.len() <= 4 => {
            let segments = options
                .iter()
                .map(|choice| {
                    let mut seg = Segment::new(
                        crate::devices::model::humanize_word(choice),
                        option.as_deref() == Some(choice.as_str()),
                        send(path, DeviceAction::ChooseOption(choice.clone())),
                    );
                    seg.disabled = busy;
                    seg
                })
                .collect();
            segmented(k, format!("choice-{path}"), name, segments)
        }
        HelperView::Choice { option, .. } => stepper(
            k,
            dark,
            format!("choice-{path}"),
            &option.as_deref().map_or_else(no_value, crate::devices::model::humanize_word),
            name,
            160.0_f32.min(slot_w),
            busy || option.is_none(),
            send(path, DeviceAction::ChooseStep { next: false }),
            send(path, DeviceAction::ChooseStep { next: true }),
        ),
        HelperView::Counter { value } => stepper(
            k,
            dark,
            format!("counter-{path}"),
            &value.map_or_else(no_value, |v| v.to_string()),
            name,
            128.0_f32.min(slot_w),
            busy || value.is_none(),
            send(path, DeviceAction::CountDown),
            send(path, DeviceAction::CountUp),
        ),
        HelperView::Timer { phase, .. } => {
            let mut r = row().key(format!("timer-actions-{path}")).center_y().gap(6.0);
            match phase.as_deref() {
                Some("active") => {
                    r = r
                        .child(button(k, dark, format!("timer-pause-{path}"), "Pause", false, busy, send(path, DeviceAction::TimerPause)))
                        .child(button(k, dark, format!("timer-cancel-{path}"), "Cancel", false, busy, send(path, DeviceAction::TimerCancel)));
                }
                Some("paused") => {
                    r = r
                        .child(button(k, dark, format!("timer-resume-{path}"), "Resume", true, busy, send(path, DeviceAction::TimerResume)))
                        .child(button(k, dark, format!("timer-cancel-{path}"), "Cancel", false, busy, send(path, DeviceAction::TimerCancel)));
                }
                _ => {
                    r = r.child(button(k, dark, format!("timer-start-{path}"), "Start", true, busy, send(path, DeviceAction::TimerStart)));
                }
            }
            r
        }
    }
}

/// The control-slot element for kinds this module owns, or `None` to use the original control.
pub(super) fn slot_control(
    s: &State,
    k: &Kit,
    dark: bool,
    thing: &ThingRecord,
    view: &DeviceView,
    name: &str,
    slot_w: f32,
) -> Option<El> {
    let path = thing.primary_path.as_str();
    let busy = s.devices.pending.contains_key(path);
    if !view.operable() {
        return Some(el().key(format!("slot-empty-{path}")).a11y_hidden());
    }
    let no_data = view.presence == Presence::NoData;
    match &view.detail {
        Detail::Switch { on: None } | Detail::Light(crate::devices::model::LightView { on: None, level: None, .. }) => {
            // Unknown power: offer both, assert neither.
            Some(
                row()
                    .key(format!("power-unknown-{path}"))
                    .gap(6.0)
                    .child(button(k, dark, format!("power-off-{path}"), "Off", false, busy, send(path, DeviceAction::TurnOff)))
                    .child(button(k, dark, format!("power-on-{path}"), "On", false, busy, send(path, DeviceAction::TurnOn))),
            )
        }
        Detail::Helper(helper) => Some(helper_control(k, dark, path, name, helper, busy, slot_w)),
        Detail::Lock(lock) if lock.locked.is_none() => Some(badge(
            k,
            dark,
            format!("lock-badge-{path}"),
            if lock.jammed { "Jammed" } else { "Unknown" },
            if lock.jammed { Tone::Warning } else { Tone::Neutral },
        )),
        Detail::Fan(fan) => {
            let speed = if fan.on == Some(false) { 0.0 } else { fan.speed.unwrap_or(0.0) };
            let level = |pct: f64| if pct <= 0.0 { 0 } else if pct <= 34.0 { 1 } else if pct <= 67.0 { 2 } else { 3 };
            let current = if fan.on.is_none() && fan.speed.is_none() { None } else { Some(level(speed)) };
            let opts = [("Off", 0.0), ("Low", 33.0), ("Med", 66.0), ("High", 100.0)]
                .into_iter()
                .enumerate()
                .map(|(i, (label, pct))| {
                    let mut seg = Segment::new(label, current == Some(i), send(path, DeviceAction::SetFanSpeed(pct)));
                    seg.disabled = busy;
                    seg
                })
                .collect();
            Some(segmented(k, format!("fan-speed-{path}"), &format!("{name} speed"), opts))
        }
        Detail::Thermostat(t) => {
            let unit = s.devices.unit;
            if no_data {
                return Some(el().key(format!("slot-empty-{path}")).a11y_hidden());
            }
            if t.mode == Some(ThermoMode::Off) {
                return Some(readout(k, dark, format!("thermo-readout-{path}"), "Off", Tone::Neutral));
            }
            if let Some((h, c)) = t.range {
                return Some(readout(
                    k,
                    dark,
                    format!("thermo-readout-{path}"),
                    &format!(
                        "{}–{}{}",
                        format::temp_number(h, unit),
                        format::temp_number(c, unit),
                        unit.suffix()
                    ),
                    Tone::Neutral,
                ));
            }
            let value = t
                .target_c
                .map(|c| format::temp(c, unit))
                .unwrap_or_else(|| crate::protocol::NO_DATA.to_owned());
            Some(stepper(
                k,
                dark,
                format!("thermo-target-{path}"),
                &value,
                &format!("{name} target temperature"),
                128.0_f32.min(slot_w),
                busy || t.target_c.is_none(),
                device_msg(DeviceMsg::StepThermostat { path: path.to_owned(), which: Setpoint::Target, steps: -1 }),
                device_msg(DeviceMsg::StepThermostat { path: path.to_owned(), which: Setpoint::Target, steps: 1 }),
            ))
        }
        Detail::Media(m) => {
            if !m.transport {
                let word = match m.state {
                    Some(MediaState::Off) => "Off",
                    Some(_) => "On",
                    None => crate::protocol::NO_DATA,
                };
                return Some(readout(k, dark, format!("media-readout-{path}"), word, Tone::Neutral));
            }
            let playing = m.state == Some(MediaState::Playing);
            let off = m.state == Some(MediaState::Off);
            Some(
                row()
                    .key(format!("media-transport-{path}"))
                    .center_y()
                    .gap(6.0)
                    .child(icon_button(k, dark, format!("media-prev-{path}"), "Previous track", &icons::CHEVRON_LEFT, busy || off, send(path, DeviceAction::MediaPrevious)))
                    .child(button(
                        k,
                        dark,
                        format!("media-play-{path}"),
                        if playing { "Pause" } else { "Play" },
                        false,
                        busy,
                        send(path, if playing { DeviceAction::MediaPause } else { DeviceAction::MediaPlay }),
                    ))
                    .child(icon_button(k, dark, format!("media-next-{path}"), "Next track", &icons::CHEVRON_RIGHT, busy || off, send(path, DeviceAction::MediaNext))),
            )
        }
        Detail::Vacuum(v) => {
            let state = v.state.as_deref();
            let mut r = row().key(format!("vacuum-actions-{path}")).center_y().gap(6.0);
            if state == Some("cleaning") {
                r = r.child(button(k, dark, format!("vacuum-pause-{path}"), "Pause", false, busy, send(path, DeviceAction::VacuumPause)));
            } else {
                r = r.child(button(k, dark, format!("vacuum-start-{path}"), if state == Some("paused") { "Resume" } else { "Start" }, false, busy || no_data, send(path, DeviceAction::VacuumStart)));
            }
            if !matches!(state, Some("docked" | "returning")) {
                r = r.child(button(k, dark, format!("vacuum-dock-{path}"), "Dock", false, busy || no_data, send(path, DeviceAction::VacuumDock)));
            }
            Some(r)
        }
        Detail::Valve(v) => {
            let confirming = s.devices.confirm.as_ref().is_some_and(|c| c.path == path);
            if v.open == Some(true) {
                return Some(button(k, dark, format!("valve-stop-{path}"), "Stop", false, busy || confirming, send(path, DeviceAction::ValveStop)));
            }
            let minutes = s.devices.valve_minutes(path);
            Some(button(
                k,
                dark,
                format!("valve-run-{path}"),
                &format!("Run {minutes} min"),
                false,
                busy || confirming,
                send(path, DeviceAction::ValveRun { minutes }),
            ))
        }
        Detail::Irrigation(i) => {
            if i.zones_running.unwrap_or(0) > 0 {
                return Some(button(k, dark, format!("irrigation-stop-{path}"), "Stop all", false, busy, send(path, DeviceAction::IrrigationStopAll)));
            }
            Some(el().key(format!("slot-empty-{path}")).a11y_hidden())
        }
        Detail::Alarm(a) => {
            // Armed, arming, pending or triggered: the one thing to do is disarm (two steps).
            // Disarmed: the arm modes sit in the strip beneath the row.
            let keypad_open = s.devices.keypad.as_ref().is_some_and(|kp| kp.path == path);
            // While its confirm is open, the answer is in the confirm, not another press here.
            let confirming = s.devices.confirm.as_ref().is_some_and(|c| c.path == path);
            match a.state {
                Some(state)
                    if state.is_armed_or_active()
                        && a.dialect != AlarmDialect::None
                        && !keypad_open =>
                {
                    Some(button(
                        k,
                        dark,
                        format!("alarm-disarm-{path}"),
                        "Disarm",
                        true,
                        busy || confirming,
                        send(path, DeviceAction::AlarmDisarm),
                    ))
                }
                _ => Some(el().key(format!("slot-empty-{path}")).a11y_hidden()),
            }
        }
        Detail::Printer(p) => {
            let state = p.state.as_deref();
            if matches!(state, Some("printing" | "paused" | "preparing")) {
                let paused = state == Some("paused");
                return Some(
                    row()
                        .key(format!("printer-actions-{path}"))
                        .gap(6.0)
                        .child(button(
                            k,
                            dark,
                            format!("printer-pause-{path}"),
                            if paused { "Resume" } else { "Pause" },
                            false,
                            busy,
                            send(path, if paused { DeviceAction::PrinterResume } else { DeviceAction::PrinterPause }),
                        ))
                        .child(button(
                            k,
                            dark,
                            format!("printer-cancel-{path}"),
                            "Cancel",
                            false,
                            busy || s.devices.confirm.as_ref().is_some_and(|c| c.path == path),
                            send(path, DeviceAction::PrinterCancel),
                        )),
                );
            }
            Some(el().key(format!("slot-empty-{path}")).a11y_hidden())
        }
        Detail::Camera(_) => Some(readout(
            k,
            dark,
            format!("camera-readout-{path}"),
            view.readout.as_deref().unwrap_or(""),
            Tone::Neutral,
        )),
        Detail::Sensor | Detail::None if matches!(view.kind, DeviceKind::Sensor | DeviceKind::Other) => {
            let tone = view.alert.as_ref().map_or(Tone::Neutral, |a| a.tone);
            Some(readout(
                k,
                dark,
                format!("readout-{path}"),
                view.readout.as_deref().unwrap_or(""),
                if tone == Tone::Danger { Tone::Danger } else { Tone::Neutral },
            ))
        }
        _ => None,
    }
}

/// Strips shown beneath a row: the alarm's actions, the critical confirm, the keypad, the
/// expanded details, and the last failure.
pub(super) fn strips(s: &State, k: &Kit, dark: bool, thing: &ThingRecord, view: &DeviceView, name: &str) -> Vec<El> {
    let path = thing.primary_path.as_str();
    let mut out = Vec::new();
    let keypad_open = s.devices.keypad.as_ref().is_some_and(|kp| kp.path == path);

    if let Detail::Alarm(a) = &view.detail
        && view.operable()
        && a.dialect != AlarmDialect::None
        && !keypad_open
        && a.state == Some(AlarmState::Disarmed)
    {
        out.push(alarm_actions(s, k, dark, path, name));
    }
    if let Some(confirm) = s.devices.confirm.as_ref().filter(|c| c.path == path)
        && let Some((question, confirm_label)) = confirm.action.confirm_copy(name)
    {
        out.push(confirm_strip(k, dark, path, &question, confirm_label, confirm.action.clone()));
    }
    if keypad_open && let Some(kp) = s.devices.keypad.as_ref() {
        out.push(keypad(k, dark, path, name, &kp.action, kp.digits.len()));
    }
    if s.devices.expanded.contains(path) {
        if has_details(view) {
            out.extend(details(s, k, dark, path, name, view));
        }
        if matches!(view.detail, Detail::Camera(_)) {
            out.push(camera_strip(s, k, dark, thing));
        } else if crate::devices::history::supports_history(view.kind, thing) {
            out.push(history_strip(s, k, dark, thing));
        }
        let editing_room_or_name = s.rooms.picker.as_ref().is_some_and(|p| p.path == path)
            || s.rooms.rename.as_ref().is_some_and(|r| r.path == path);
        let settings_open = !k.narrow || s.devices.settings_expanded.contains(path) || editing_room_or_name;
        if settings_open {
            out.push(super::rooms::device_strip(s, k, dark, thing));
        }
        if k.narrow {
            let toggle_path = path.to_owned();
            out.push(
                row()
                    .w_full()
                    .px(16.0)
                    .pb(10.0)
                    .justify_end()
                    .child(
                        pill_action_button_compact(
                            k,
                            dark,
                            format!("device-settings-toggle-{path}"),
                            if settings_open { "Done" } else { "Settings" },
                            if settings_open { None } else { Some(&icons::SETTINGS_GEAR) },
                            false,
                            false,
                            move |s: &mut State, tx| {
                                dispatch(s, Msg::Device(DeviceMsg::ToggleSettings(toggle_path.clone())), tx);
                            },
                        )
                        .label(if settings_open {
                            format!("Hide settings for {name}")
                        } else {
                            format!("Room and name settings for {name}")
                        }),
                    ),
            );
        }
    }
    if let Some(failure) = s.devices.failures.get(path) {
        out.push(failure_line(k, dark, path, failure));
    }
    out
}

fn chart_summary(chart: &crate::devices::history::Chart, unit: format::TempUnit) -> String {
    let number = |n| match chart.metric.as_str() {
        "celsius" | "current_celsius" | "current_temp" => format::temp(n, unit),
        "percent" => format::percent(n),
        "watts" | "power_watts" => format::power(n),
        "lux" => format::lux(n),
        "ppm" => format::ppm(n),
        "kwh" | "energy_kwh" | "grid_import_kwh" => format!("{n:.2} kWh"),
        _ => format!("{n:.2}"),
    };
    let mut summary = format!("Min {}   Max {}", number(chart.low), number(chart.high));
    if let Some(total) = chart.total {
        summary.push_str(&format!("   Total {}", number(total)));
    }
    summary
}

fn history_strip(s: &State, k: &Kit, dark: bool, thing: &ThingRecord) -> El {
    let path = &thing.primary_path;
    let history = s.statistics.get(path).filter(|h| h.device_id == thing.thing_id.id);
    let active = history.map_or("1h", |h| match &h.chart {
        Some(chart) if h.failed => chart.bucket,
        _ => h.bucket,
    });
    let options = [("24h", "1h"), ("7d", "1d")].into_iter().map(|(label, bucket)| {
        let path = path.clone();
        let mut option = Segment::new(label, bucket == active, move |s, tx| {
            dispatch(s, Msg::SelectHistory { path: path.clone(), bucket }, tx);
        });
        option.disabled = s.connection.is_demo() && history.is_none();
        option
    }).collect();
    let chart = history.and_then(|h| h.chart.as_ref()).filter(|c| c.bucket == active);
    let label = match chart.map(|c| c.metric.as_str()) {
        Some("current_temp" | "current_celsius" | "celsius") => "Temperature".to_owned(),
        Some("kwh" | "energy_kwh") => "Energy".to_owned(),
        Some("grid_import_kwh") => "Grid import".to_owned(),
        Some("power_watts" | "watts") => "Power".to_owned(),
        Some(metric) => crate::devices::model::humanize_word(metric),
        None => "History".to_owned(),
    };
    let body = strip(format!("history-{path}"), "Reading history")
        .child(row().w_full().center_y().gap(8.0)
            .child(text(label).font(ty_value()).color(k.c.text_base).min_w(0.0).grow(1.0).truncate())
            .child(segmented(k, format!("history-range-{path}"), "Time range", options)));
    let body = if let Some(h) = history.filter(|h| h.failed) {
        let range = if h.bucket == "1d" { "7 days" } else { "24 hours" };
        let message = format!("Couldn't load the last {range}.");
        let bucket = h.bucket;
        let path = path.clone();
        body.child(row().w_full().center_y().gap(8.0)
            .child(text(message).key(format!("history-error-{path}")).role("status")
                .font(ty_label()).color(k.c.text_base).min_w(0.0).grow(1.0).wrap())
            .child(button(k, dark, format!("history-retry-{path}"), "Retry", false, false,
                move |s, tx| dispatch(s, Msg::SelectHistory { path: path.clone(), bucket }, tx))))
    } else if chart.is_none() {
        let message = if history.is_some_and(|h| h.loading) { "Loading history…" } else { "No history available" };
        return body.child(text(message).font(ty_label()).color(k.c.text_muted));
    } else { body };
    let Some(chart) = chart else { return body };
    let summary = chart_summary(chart, s.devices.unit);
    let floor = if chart.total.is_some() { 0.0 } else { chart.low };
    let span = chart.high - floor;
    let thermo_val = (chart.metric == "current_celsius" || chart.metric == "current_temp")
        .then(|| s.latest_value(path, "thermostat@1"))
        .flatten();
    let hvac_mode = thermo_val
        .and_then(|v| v.get("hvac_action").or_else(|| v.get("action")).or_else(|| v.get("mode")).or_else(|| v.get("hvac_mode")))
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase);
    let heat_sp = thermo_val.and_then(|v| v.get("heat_setpoint_c").or_else(|| v.get("low_c")).or_else(|| v.get("target_celsius")).and_then(serde_json::Value::as_f64));
    let cool_sp = thermo_val.and_then(|v| v.get("cool_setpoint_c").or_else(|| v.get("high_c")).or_else(|| v.get("target_celsius")).and_then(serde_json::Value::as_f64));
    let cool_col = if dark { super::surface::srgba(96, 178, 255, 0.92) } else { super::surface::srgba(0, 118, 224, 0.88) };
    let heat_col = if dark { super::surface::srgba(255, 118, 86, 0.92) } else { super::surface::srgba(214, 68, 36, 0.88) };
    let mut bars = row().key(format!("history-chart-{path}")).role("img").label(summary.clone())
        .w_full().h(48.0).gap(3.0);
    for value in &chart.values {
        let mut slot = col().h(48.0).grow(1.0).min_w(0.0).justify_end().a11y_hidden();
        if let Some(n) = value {
            let fraction = if span > 0.0 { ((n - floor) / span).clamp(0.0, 1.0) as f32 }
                else if chart.total.is_some() { 0.0 } else { 0.5 };
            let bar_color = match hvac_mode.as_deref() {
                Some("cooling" | "cool") => cool_col,
                Some("heating" | "heat") => heat_col,
                Some("auto" | "heat_cool") => {
                    if cool_sp.is_some_and(|sp| *n >= sp + 0.3) {
                        cool_col
                    } else if heat_sp.is_some_and(|sp| *n <= sp - 0.3) {
                        heat_col
                    } else {
                        k.c.icon_base
                    }
                }
                _ => k.c.icon_base,
            };
            slot = slot.child(el().w_full().h(2.0 + 46.0 * fraction).radius(2.0).fill(bar_color));
        }
        bars = bars.child(slot);
    }
    let legend = match hvac_mode.as_deref() {
        Some("cooling" | "cool") => Some(("Cooling", cool_col)),
        Some("heating" | "heat") => Some(("Heating", heat_col)),
        _ => None,
    };
    let footer = row()
        .w_full()
        .center_y()
        .justify_between()
        .gap(8.0)
        .child(text(summary).font(ty_label()).color(k.c.text_muted).grow(1.0).min_w(0.0).wrap().a11y_hidden())
        .children(legend.map(|(lbl, col_c)| {
            row()
                .center_y()
                .gap(4.0)
                .a11y_hidden()
                .child(el().size(6.0, 6.0).radius(3.0).fill(col_c))
                .child(text(lbl).font(ty_label()).color(col_c).nowrap())
        }));
    body.child(bars).child(footer)
}

fn camera_strip(s: &State, k: &Kit, dark: bool, thing: &ThingRecord) -> El {
    let path = thing.primary_path.clone();
    let snapshot = s.snapshots.get(&path).filter(|entry| entry.device_id == thing.thing_id.id);
    let image = snapshot.and_then(|entry| entry.image.as_ref());
    let loading = snapshot.is_some_and(|entry| entry.loading)
        || image.is_some_and(|image| !image.is_ready() && image.error().is_none());
    let body = strip(format!("camera-{path}"), "Camera snapshot");
    let frame = image.filter(|i| i.error().is_none() && i.size().is_some());
    let body = if let Some(image) = frame {
        body.child(el().key(format!("camera-frame-{path}")).w_full().h(176.0).radius(k.radius.md)
            .role("img").label(format!("{} snapshot", s.device_name(&path)))
            .pixels_fit(image.pixels(), rune::SurfaceFit::Fit))
    } else { body };
    let label = match snapshot {
        _ if loading => "Loading snapshot…".to_owned(),
        Some(entry) if frame.is_some() => format!("Loaded at {}", s.clock_at_home_ms(entry.loaded_at_ms)),
        Some(_) => "Couldn't load the snapshot.".to_owned(),
        None if s.connection.is_demo() => "Snapshots aren't available in the demo.".to_owned(),
        None => "No snapshot available".to_owned(),
    };
    body.child(row().w_full().center_y().gap(8.0)
        .child(text(label).key(format!("camera-status-{path}")).role("status")
            .font(ty_label()).color(k.c.text_muted).min_w(0.0).grow(1.0).wrap())
        .child(button(k, dark, format!("camera-refresh-{path}"), "Refresh", false, loading || s.connection.is_demo(),
            move |s, tx| dispatch(s, Msg::RefreshCamera(path.clone()), tx))))
}

fn alarm_actions(s: &State, k: &Kit, dark: bool, path: &str, name: &str) -> El {
    let busy = s.devices.pending.contains_key(path);
    let mut r = row().w_full().center_y().gap(8.0).flex_wrap().justify_end();
    r = r.child(text("Arm").font(ty_label()).color(k.c.text_muted).grow(1.0));
    for mode in ArmMode::ALL {
        r = r.child(button(
            k,
            dark,
            format!("alarm-arm-{}-{path}", mode.label().to_ascii_lowercase()),
            mode.label(),
            false,
            busy,
            send(path, DeviceAction::AlarmArm(mode)),
        ));
    }
    strip(format!("alarm-actions-{path}"), &format!("{name} actions")).child(r)
}

/// The second step of a critical action, matching the lock and door confirm strips.
fn confirm_strip(k: &Kit, dark: bool, path: &str, question: &str, confirm_label: &str, action: DeviceAction) -> El {
    let p = path.to_owned();
    strip(format!("device-confirm-{path}"), question)
        .on_escape(device_msg(DeviceMsg::CancelConfirm))
        .child(
            text(question)
                .w_full()
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(8.0)
                .flex_wrap()
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("device-confirm-cancel-{path}"),
                    "Not now",
                    None,
                    false,
                    false,
                    device_msg(DeviceMsg::CancelConfirm),
                ))
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("device-confirm-yes-{path}"),
                    confirm_label,
                    Some(&icons::CHEVRON_RIGHT),
                    true,
                    false,
                    device_msg(DeviceMsg::Confirm { path: p, action }),
                )),
        )
}

/// The alarm keypad: masked code, digits, and the action it completes.
fn keypad(k: &Kit, dark: bool, path: &str, name: &str, action: &DeviceAction, entered: usize) -> El {
    let verb = match action {
        DeviceAction::AlarmDisarm => "Disarm".to_owned(),
        DeviceAction::AlarmArm(m) => format!("Arm {}", m.label().to_lowercase()),
        _ => "Continue".to_owned(),
    };
    let dots: String = if entered == 0 {
        format!("Enter your code to {}", verb.to_lowercase())
    } else {
        "•".repeat(entered)
    };
    let key_cell = |label: &str, msg: DeviceMsg, a11y: String| {
        el().key(format!("keypad-{}-{path}", label.to_ascii_lowercase()))
            .role("button")
            .label(a11y)
            .focusable(false)
            .w(56.0)
            .h(k.target_size(34.0))
            .radius(10.0)
            .center()
            .fill(if dark { k.c.layer_02 } else { k.c.white })
            .hover(k.c.hover)
            .press(k.c.pressed)
            .on_press(device_msg(msg))
            .child(text(label.to_owned()).font(ty_value()).color(k.c.text_base).a11y_hidden())
    };
    let mut grid = col().gap(6.0);
    for line in [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"]] {
        let mut r = row().gap(6.0);
        for d in line {
            let c = d.chars().next().unwrap_or('0');
            r = r.child(key_cell(d, DeviceMsg::KeypadDigit(c), d.to_owned()));
        }
        grid = grid.child(r);
    }
    grid = grid.child(
        row()
            .gap(6.0)
            .child(el().w(56.0).h(k.target_size(34.0)).a11y_hidden())
            .child(key_cell("0", DeviceMsg::KeypadDigit('0'), "0".to_owned()))
            .child(key_cell("⌫", DeviceMsg::KeypadBackspace, "Delete last digit".to_owned())),
    );

    strip(format!("keypad-{path}"), &format!("Code for {name}"))
        .focusable(true)
        .on_key(move |s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
            let msg = match &ev.key {
                Key::Text(t) => t.chars().next().filter(char::is_ascii_digit).map(DeviceMsg::KeypadDigit),
                Key::Backspace => Some(DeviceMsg::KeypadBackspace),
                Key::Enter => Some(DeviceMsg::KeypadSubmit),
                Key::Escape => Some(DeviceMsg::KeypadCancel),
                _ => None,
            };
            match msg {
                Some(m) => {
                    dispatch(s, Msg::Device(m), tx);
                    true
                }
                None => false,
            }
        })
        .child(
            row()
                .w_full()
                .center_y()
                .gap(12.0)
                .child(
                    text(dots)
                        .key(format!("keypad-code-{path}"))
                        .grow(1.0)
                        .font(if entered == 0 { k.ty.text_xsmall } else { TextStyle::new(16.0, 600.0).lh(20.0).tracking(2.0) })
                        .color(if entered == 0 { k.c.text_muted } else { k.c.text_base }),
                ),
        )
        .child(grid)
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(8.0)
                .flex_wrap()
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("keypad-cancel-{path}"),
                    "Cancel",
                    None,
                    false,
                    false,
                    device_msg(DeviceMsg::KeypadCancel),
                ))
                .child(pill_action_button_compact(
                    k,
                    dark,
                    format!("keypad-submit-{path}"),
                    &verb,
                    Some(&icons::CHEVRON_RIGHT),
                    true,
                    entered < 4,
                    device_msg(DeviceMsg::KeypadSubmit),
                )),
        )
}

pub(super) fn failure_line(k: &Kit, dark: bool, path: &str, message: &str) -> El {
    row()
        .key(format!("device-failure-{path}"))
        .role("alert")
        .label(message.to_owned())
        .w_full()
        .px(16.0)
        .pb(10.0)
        .center_y()
        .gap(8.0)
        .child(
            text(message.to_owned())
                .grow(1.0)
                .min_w(0.0)
                .font(k.ty.text_xsmall)
                .color(tone_color(k, dark, Tone::Danger))
                .wrap(),
        )
        .child(
            el().key(format!("device-failure-dismiss-{path}"))
                .role("button")
                .label("Dismiss message")
                .focusable(true)
                .size(k.target_size(22.0), k.target_size(22.0))
                .radius(k.target_size(22.0) / 2.0)
                .center()
                .hover(k.c.hover)
                .on_press(device_msg(DeviceMsg::DismissFailure(path.to_owned())))
                .child(icon(&icons::CLOSE_SMALL, 12.0).color(k.c.icon_base).a11y_hidden()),
        )
}

/// White temperatures offered on a tunable bulb.
const WHITES: [(&str, u32); 4] = [("Candle", 2200), ("Warm", 2700), ("Neutral", 4000), ("Daylight", 6500)];

/// Smooth continuous HSV circular colour wheel built from a GPU conic hue disc and a radial
/// white center diffuser, with a draggable thumb indicator.
fn color_wheel_control(
    k: &Kit,
    dark: bool,
    path: &str,
    name: &str,
    current: Option<(f64, f64)>,
    busy: bool,
) -> El {
    let diameter: f32 = if k.narrow { 176.0 } else { 148.0 };
    let radius = diameter / 2.0;
    let thumb: f32 = 22.0;
    let (cur_hue, cur_sat) = current
        .filter(|(_, s)| *s >= 0.02)
        .unwrap_or((36.0, 0.0));
    let angle = (cur_hue as f32).to_radians();
    let track_r = (radius - thumb * 0.5 - 2.0).max(1.0);
    let dist = (cur_sat.clamp(0.0, 1.0) as f32) * track_r;
    let tx_pos = radius + dist * angle.sin() - thumb * 0.5;
    let ty_pos = radius - dist * angle.cos() - thumb * 0.5;
    let thumb_fill = if cur_sat >= 0.02 {
        super::surface::hsv_to_color(cur_hue, cur_sat)
    } else {
        super::surface::srgba(255, 252, 245, 1.0)
    };
    let path_drag = path.to_owned();
    let path_key = path.to_owned();
    let desc = if cur_sat >= 0.02 {
        format!("{}, {}% saturation", crate::devices::model::color_name(cur_hue, cur_sat), (cur_sat * 100.0).round() as u32)
    } else {
        "White".to_owned()
    };
    let wheel_stops = [
        (0.0 / 12.0, super::surface::hsv_to_color(0.0, 1.0)),
        (1.0 / 12.0, super::surface::hsv_to_color(30.0, 1.0)),
        (2.0 / 12.0, super::surface::hsv_to_color(60.0, 1.0)),
        (3.0 / 12.0, super::surface::hsv_to_color(90.0, 1.0)),
        (4.0 / 12.0, super::surface::hsv_to_color(120.0, 1.0)),
        (5.0 / 12.0, super::surface::hsv_to_color(150.0, 1.0)),
        (6.0 / 12.0, super::surface::hsv_to_color(180.0, 1.0)),
        (7.0 / 12.0, super::surface::hsv_to_color(210.0, 1.0)),
        (8.0 / 12.0, super::surface::hsv_to_color(240.0, 1.0)),
        (9.0 / 12.0, super::surface::hsv_to_color(270.0, 1.0)),
        (10.0 / 12.0, super::surface::hsv_to_color(300.0, 1.0)),
        (11.0 / 12.0, super::surface::hsv_to_color(330.0, 1.0)),
        (1.0, super::surface::hsv_to_color(360.0, 1.0)),
    ];
    let mut disc = el()
        .key(format!("light-color-wheel-{path}"))
        .role("slider")
        .label(format!("{name} colour"))
        .description(desc)
        .focusable(!busy)
        .size(diameter, diameter)
        .radius(radius)
        .conic_gradient([0.5, 0.5], 0.0, wheel_stops)
        .box_shadow(rune::Shadow {
            x: 0.0,
            y: 2.0,
            blur: 5.0,
            spread: 0.0,
            color: super::surface::srgba(0, 0, 0, if dark { 0.45 } else { 0.14 }),
            inset: true,
        })
        .box_shadow(rune::Shadow {
            x: 0.0,
            y: 1.0,
            blur: 0.5,
            spread: 0.0,
            color: if dark { super::surface::srgba(255, 255, 255, 0.08) } else { super::surface::srgba(255, 255, 255, 0.9) },
            inset: false,
        })
        .child(
            el().absolute(0.0, 0.0)
                .size(diameter, diameter)
                .radius(radius)
                .radial_gradient(
                    [0.5, 0.5],
                    radius,
                    [
                        (0.0, super::surface::srgba(255, 255, 255, 1.0)),
                        (0.18, super::surface::srgba(255, 255, 255, 0.78)),
                        (1.0, Color::TRANSPARENT),
                    ],
                )
                .a11y_hidden(),
        )
        .child(
            el().key(format!("light-color-thumb-{path}"))
                .absolute(tx_pos, ty_pos)
                .size(thumb, thumb)
                .radius(thumb / 2.0)
                .fill(thumb_fill)
                .border(2.5, super::surface::srgba(255, 255, 255, 0.96))
                .box_shadow(rune::Shadow {
                    x: 0.0,
                    y: 2.0,
                    blur: 5.0,
                    spread: 0.0,
                    color: super::surface::srgba(0, 0, 0, 0.42),
                    inset: false,
                })
                .a11y_hidden(),
        );
    if !busy {
        disc = disc
            .on_drag(move |s: &mut State, d: &mut rune::Drag, tx: &mut Tx| {
                let cx = d.w.max(1.0) * 0.5;
                let cy = d.h.max(1.0) * 0.5;
                let dx = d.x - cx;
                let dy = d.y - cy;
                let max_r = (cx.min(cy) - thumb * 0.5 - 2.0).max(1.0);
                let hue = f64::from(dx.atan2(-dy).to_degrees()).rem_euclid(360.0);
                let sat = f64::from((dx * dx + dy * dy).sqrt() / max_r).clamp(0.0, 1.0);
                let key = (path_drag.clone(), "color@1".to_owned());
                match d.phase {
                    rune::Phase::Down => {
                        tx.instant();
                        s.drag_origin
                            .entry(key.clone())
                            .or_insert_with(|| s.values.get(&key).cloned());
                        s.values.insert(key, serde_json::json!({ "hue": hue, "saturation": sat }));
                    }
                    rune::Phase::Move => {
                        tx.instant();
                        s.values.insert(key, serde_json::json!({ "hue": hue, "saturation": sat }));
                    }
                    rune::Phase::Up => {
                        let prior = s.drag_origin.remove(&key);
                        if d.cancelled() {
                            if let Some(prev) = prior {
                                match prev {
                                    Some(val) => { s.values.insert(key, val); }
                                    None => { s.values.remove(&key); }
                                }
                            }
                        } else {
                            dispatch(
                                s,
                                Msg::Device(DeviceMsg::Run {
                                    path: path_drag.clone(),
                                    action: DeviceAction::SetColor { hue, saturation: sat },
                                }),
                                tx,
                            );
                        }
                    }
                }
            })
            .on_key(move |s: &mut State, ev: &rune::KeyEvent, tx: &mut Tx| {
                let next = match ev.key {
                    rune::Key::Right => Some(((cur_hue + 15.0).rem_euclid(360.0), cur_sat.max(0.25))),
                    rune::Key::Left => Some(((cur_hue - 15.0).rem_euclid(360.0), cur_sat.max(0.25))),
                    rune::Key::Up => Some((cur_hue, (cur_sat + 0.1).min(1.0))),
                    rune::Key::Down => Some((cur_hue, (cur_sat - 0.1).max(0.0))),
                    _ => None,
                };
                if let Some((hue, saturation)) = next {
                    dispatch(
                        s,
                        Msg::Device(DeviceMsg::Run {
                            path: path_key.clone(),
                            action: DeviceAction::SetColor { hue, saturation },
                        }),
                        tx,
                    );
                    true
                } else {
                    false
                }
            });
    }
    row()
        .key(format!("light-colors-{path}"))
        .w_full()
        .py(4.0)
        .center()
        .child(disc)
        .label(format!("{name} colour"))
}

fn details(s: &State, k: &Kit, dark: bool, path: &str, name: &str, view: &DeviceView) -> Vec<El> {
    let busy = s.devices.pending.contains_key(path);
    let unit = s.devices.unit;
    let mut body = strip(format!("device-details-{path}"), &format!("More controls for {name}"));
    match &view.detail {
        Detail::Light(l) => {
            if l.supports_ct {
                let in_white = l.color.is_none_or(|(_, sat)| sat < 0.05);
                let opts = WHITES
                    .iter()
                    .map(|(label, kelvin)| {
                        let active = in_white && l.kelvin.is_some_and(|k| (i64::from(k) - i64::from(*kelvin)).abs() < 150);
                        Segment::new(*label, active, send(path, DeviceAction::SetColorTemp(*kelvin)))
                    })
                    .collect();
                body = body.child(labeled(k, "White", segmented(k, format!("light-white-{path}"), &format!("{name} white"), opts)));
            }
            if l.supports_color {
                body = body.child(color_wheel_control(k, dark, path, name, l.color, busy));
            }
        }
        Detail::Thermostat(t) => {
            let modes = ThermoMode::ALL
                .iter()
                .map(|m| {
                    let mut seg = Segment::new(m.label(), t.mode == Some(*m), send(path, DeviceAction::SetThermostatMode(*m)));
                    seg.disabled = busy;
                    seg
                })
                .collect();
            body = body.child(labeled(k, "Mode", segmented(k, format!("thermo-mode-{path}"), &format!("{name} mode"), modes)));
            if let Some(eco) = t.eco {
                body = body.child(labeled(k, "Eco", button(k, dark, format!("thermo-eco-{path}"),
                    if eco { "Turn off" } else { "Turn on" }, eco, busy, send(path, DeviceAction::SetEco(!eco)))));
            }
            if let Some(running) = t.fan_timer_mode {
                body = body.child(labeled(k, if running { "Fan on" } else { "Fan" },
                    button(k, dark, format!("thermo-fan-{path}"), "Run for 15 min", false, busy,
                        send(path, DeviceAction::RunFan))));
            }
            if let Some((h, c)) = t.range {
                for (label, which, value) in [("Heat to", Setpoint::Heat, h), ("Cool to", Setpoint::Cool, c)] {
                    let slug = label.split(' ').next().unwrap_or("").to_ascii_lowercase();
                    body = body.child(labeled(
                        k,
                        label,
                        stepper(
                            k,
                            dark,
                            format!("thermo-{slug}-{path}"),
                            &format::temp(value, unit),
                            &format!("{name} {}", label.to_lowercase()),
                            128.0,
                            busy,
                            device_msg(DeviceMsg::StepThermostat { path: path.to_owned(), which, steps: -1 }),
                            device_msg(DeviceMsg::StepThermostat { path: path.to_owned(), which, steps: 1 }),
                        ),
                    ));
                }
            }
        }
        Detail::Media(m) => {
            if let Some(muted) = m.muted {
                body = body.child(labeled(k, "Sound", button(k, dark, format!("media-mute-{path}"),
                    if muted { "Unmute" } else { "Mute" }, false, busy, send(path, DeviceAction::MediaSetMuted(!muted)))));
            }
            if let Some(v) = m.volume {
                let pct = (v * 100.0).round();
                let step = |d: f64| send(path, DeviceAction::MediaSetVolume(((pct + d) / 100.0).clamp(0.0, 1.0)));
                body = body.child(labeled(
                    k,
                    "Volume",
                    stepper(k, dark, format!("media-volume-{path}"), &format::percent(pct), &format!("{name} volume"), 128.0, busy, step(-5.0), step(5.0)),
                ));
            }
            if !m.sources.is_empty() {
                let opts = m
                    .sources
                    .iter()
                    .map(|src| {
                        Segment::new(
                            src.label.clone(),
                            src.active,
                            send(path, DeviceAction::MediaSelectSource { id: src.id.clone(), label: src.label.clone() }),
                        )
                    })
                    .collect();
                body = body.child(labeled(k, "Source", segmented(k, format!("media-source-{path}"), &format!("{name} source"), opts)));
            }
        }
        Detail::Valve(_) => {
            let minutes = s.devices.valve_minutes(path);
            body = body.child(labeled(
                k,
                "Run for",
                stepper(
                    k,
                    dark,
                    format!("valve-minutes-{path}"),
                    &format!("{minutes} min"),
                    &format!("{name} run length"),
                    128.0,
                    false,
                    device_msg(DeviceMsg::StepValveMinutes { path: path.to_owned(), delta: -1 }),
                    device_msg(DeviceMsg::StepValveMinutes { path: path.to_owned(), delta: 1 }),
                ),
            ));
        }
        Detail::Printer(p) => {
            let pair = |now: Option<f64>, target: Option<f64>| match (now, target) {
                (Some(n), Some(t)) if t > 0.0 => format!("{} of {}", format::temp(n, unit), format::temp(t, unit)),
                (Some(n), _) => format::temp(n, unit),
                (None, Some(t)) => format!("Set to {}", format::temp(t, unit)),
                (None, None) => "No data".to_owned(),
            };
            body = body
                .child(labeled(k, "Nozzle", text(pair(p.nozzle_c, p.nozzle_target_c)).font(ty_value()).color(k.c.text_base)))
                .child(labeled(k, "Bed", text(pair(p.bed_c, p.bed_target_c)).font(ty_value()).color(k.c.text_base)));
            if let (Some(l), Some(t)) = (p.layer, p.total_layers) {
                body = body.child(labeled(k, "Layer", text(format!("{l} of {t}")).font(ty_value()).color(k.c.text_base)));
            }
        }
        _ => {}
    }
    if view.can_identify {
        let identifying = s.devices.is_identifying(path);
        let identified = s.devices.is_identified(path);
        let label = if identifying { "Identifying…" } else { "Identify" };
        let mut ctl = row().center_y().gap(8.0).child(button(
            k,
            dark,
            format!("device-identify-{path}"),
            label,
            false,
            busy,
            send(path, DeviceAction::Identify),
        ));
        if identified && !identifying {
            ctl = ctl.child(
                text("Identified")
                    .key(format!("device-identified-{path}"))
                    .role("status")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .nowrap(),
            );
        }
        body = body.child(labeled(k, "Locate", ctl));
    }
    vec![body]
}

/// The kinds whose disclosure label reads "More" rather than naming what is behind it.
pub(super) fn disclosure_label(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Light => "Colour",
        DeviceKind::Thermostat => "Mode",
        DeviceKind::MediaPlayer => "Sound",
        DeviceKind::Valve => "Run length",
        DeviceKind::Printer => "Temperatures",
        _ => "More",
    }
}
