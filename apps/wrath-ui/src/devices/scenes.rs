//! Headless snapshot scenes for every device control on Home.
//!
//! Each scene starts from the demo home and drives it only through the same messages a press
//! sends, so a scene shows what a person would actually see.

use rune::ColorScheme;
use serde_json::json;

use crate::devices::command::{ArmMode, DeviceAction};
use crate::devices::demo::paths;
use crate::devices::format::TempUnit;
use crate::devices::ui::DeviceMsg;
use crate::state::{HomeLayout, Msg, Section, State, update};

/// Scene name, colour scheme, window size and setup, for `lib.rs` and the snapshot runner.
pub type DeviceScene = (&'static str, bool, (u32, u32), fn(&mut State));

fn dev(s: &mut State, msg: DeviceMsg) {
    let _ = update(s, Msg::Device(msg));
}

fn home(s: &mut State, dark: bool, layout: HomeLayout, room: Option<&str>) {
    // Every scene starts from the demo home (what "Explore a demo home" opens), never from
    // whatever the machine running the snap has saved.
    *s = State::default();
    s.color_scheme = if dark { ColorScheme::Dark } else { ColorScheme::Light };
    s.section = Section::Home;
    s.home_layout = layout;
    s.selected_room = room.and_then(|r| s.room_key_for(r));
    // The approval banner has its own scenes; keep device scenes about devices.
    s.approvals.clear();
}

fn expand(s: &mut State, path: &str) {
    dev(s, DeviceMsg::ToggleExpanded(path.to_owned()));
}

const GARAGE: &str = "/home/garage/main-door";
const OBSTRUCTED: &str = "devices-narrow-obstructed-dark";

fn arm_away(s: &mut State) {
    dev(
        s,
        DeviceMsg::Run {
            path: paths::ALARM.to_owned(),
            action: DeviceAction::AlarmArm(ArmMode::Away),
        },
    );
}

fn triggered(s: &mut State) {
    arm_away(s);
    s.values.insert(
        (paths::ALARM.to_owned(), "security_system@1".to_owned()),
        json!({ "state": "triggered", "target_state": "armed_away", "mode": "triggered",
                "alarm_type": "intrusion", "sequence": 14 }),
    );
    s.values.insert(
        (paths::SINK_LEAK.to_owned(), "leak@1".to_owned()),
        json!({ "detected": true }),
    );
}

fn den(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::List, Some("Den"));
    expand(s, paths::FLOOR_LAMP);
    expand(s, paths::TV);
}

fn bedroom(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::List, Some("Bedroom"));
    expand(s, paths::UPSTAIRS);
}

fn hallway_keypad(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::List, Some("Hallway"));
    arm_away(s);
    let disarm = DeviceAction::AlarmDisarm;
    dev(s, DeviceMsg::Run { path: paths::ALARM.to_owned(), action: disarm.clone() });
    dev(s, DeviceMsg::Confirm { path: paths::ALARM.to_owned(), action: disarm });
    dev(s, DeviceMsg::KeypadDigit('2'));
    dev(s, DeviceMsg::KeypadDigit('5'));
}

/// Every device scene. Widths are window points; the runner renders at 2x.
pub const SCENES: &[DeviceScene] = &[
    ("devices-grid-dark", true, (1280, 800), |s| home(s, true, HomeLayout::Grid, None)),
    ("devices-grid-light", false, (1280, 800), |s| home(s, false, HomeLayout::Grid, None)),
    ("devices-list-dark", true, (1280, 800), |s| home(s, true, HomeLayout::List, None)),
    ("devices-hallway-alarm-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Hallway"))
    }),
    ("devices-hallway-armed-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Hallway"));
        arm_away(s);
    }),
    ("devices-hallway-disarm-confirm-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Hallway"));
        arm_away(s);
        dev(s, DeviceMsg::Run { path: paths::ALARM.to_owned(), action: DeviceAction::AlarmDisarm });
    }),
    ("devices-hallway-keypad-dark", true, (1280, 800), |s| hallway_keypad(s, true)),
    ("devices-triggered-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::Grid, None);
        triggered(s);
    }),
    ("devices-triggered-light", false, (1280, 800), |s| {
        home(s, false, HomeLayout::Grid, None);
        triggered(s);
    }),
    ("devices-den-dark", true, (1280, 800), |s| den(s, true)),
    ("devices-den-light", false, (1280, 800), |s| den(s, false)),
    ("devices-bedroom-dark", true, (1280, 800), |s| bedroom(s, true)),
    ("devices-bedroom-fahrenheit-light", false, (1280, 800), |s| {
        bedroom(s, false);
        let _ = update(s, Msg::SetTempUnit(TempUnit::Fahrenheit));
    }),
    ("devices-living-thermostat-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Living"));
        expand(s, "/home/living/thermostat");
    }),
    ("devices-garden-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Garden"));
        expand(s, paths::FRONT_LAWN);
    }),
    ("devices-laundry-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Laundry"))
    }),
    ("devices-workshop-cancel-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Workshop"));
        expand(s, paths::PRINTER);
        dev(s, DeviceMsg::Run { path: paths::PRINTER.to_owned(), action: DeviceAction::PrinterCancel });
    }),
    ("devices-porch-cameras-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Porch"))
    }),
    ("devices-pending-and-failure-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Den"));
        s.devices.mark_pending(paths::SPEAKER, DeviceAction::MediaPause);
        s.devices.failures.insert(
            paths::VACUUM.to_owned(),
            "Robot Vacuum didn't answer in time. Check that it's on and connected.".to_owned(),
        );
    }),
    ("devices-narrow-grid-dark", true, (420, 800), |s| home(s, true, HomeLayout::Grid, None)),
    ("devices-narrow-list-light", false, (420, 800), |s| home(s, false, HomeLayout::List, None)),
    (OBSTRUCTED, true, (390, 844), |s| {
        home(s, true, HomeLayout::List, Some("Garage"));
        s.values.insert(
            (GARAGE.to_owned(), "cover@1".to_owned()),
            json!({ "state": "closing", "position": 0.5, "obstruction": true }),
        );
    }),
    ("devices-narrow-keypad-dark", true, (420, 800), |s| hallway_keypad(s, true)),
    ("devices-narrow-den-light", false, (420, 800), |s| den(s, false)),
    ("devices-narrow-bedroom-dark", true, (420, 800), |s| bedroom(s, true)),
    ("devices-narrow-triggered-light", false, (420, 800), |s| {
        home(s, false, HomeLayout::List, None);
        triggered(s);
    }),
];

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn home_grid_gives_labels_the_space_beside_compact_or_missing_controls() {
        let mut s = State::default();
        home(&mut s, true, HomeLayout::Grid, None);
        let mut rt = Runtime::new(s, crate::view::view, (1080.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        rt.frame(1.0 / 60.0);
        let elements = rt.elements();
        let keyed = |key: &str| {
            elements.iter().find(|e| e.key.as_deref() == Some(key)).unwrap_or_else(|| panic!("missing {key}"))
        };
        for path in [paths::UPSTAIRS, paths::PATIO_LIGHTS] {
            let name = rt.state.device_name(path);
            let title = elements.iter().find(|e| e.text.as_deref() == Some(&name)).expect("device name");
            let subtitle = keyed(&format!("device-subtitle-{path}"));
            assert!(!title.text_cut, "{name} was truncated");
            assert!(!subtitle.text_cut, "{name}: {:?} was truncated", subtitle.text);
        }
        let range = keyed(&format!("thermo-readout-{}", paths::UPSTAIRS));
        assert!(range.rect[2] > 0.0 && !range.text_cut);
        assert_eq!(keyed(&format!("dimmer-{}", paths::FLOOR_LAMP)).rect[2], 184.0);
    }

    /// Renders every device scene at its own size and checks that no control spills out of
    /// the window, and no control in a row's slot spills out of that slot (it would be clipped).
    #[test]
    fn every_device_scene_keeps_its_controls_inside_the_window_and_their_slot() {
        for (name, dark, (w, h), setup) in SCENES {
            let mut s = State::default();
            setup(&mut s);
            let (w, h) = (*w as f32, *h as f32);
            let mut rt = Runtime::new(s, crate::view::view, (w, h), Env::new(*dark, 2.0));
            rt.frame(0.0);
            rt.frame(1.0 / 60.0);
            let elements = rt.elements();
            let rect_of = |key: &str| {
                elements
                    .iter()
                    .find(|e| e.key.as_deref() == Some(key))
                    .map(|e| e.rect)
            };
            if *name == OBSTRUCTED {
                let rect = |key: &str| rect_of(&format!("{key}-{GARAGE}")).expect("garage control");
                let slot = rect("device-slot");
                let subtitle = rect("device-subtitle");
                assert!(slot[1] >= subtitle[1] + subtitle[3], "controls must sit below the status");
                let mut right = slot[0];
                for key in ["cover-control-badge", "cover-btn-open", "cover-btn-close"] {
                    let [x, y, width, height] = rect(key);
                    assert!(width >= 60.0 && y + height <= h, "{key} must be visible");
                    assert!(
                        x >= right - 0.5 && x + width <= slot[0] + slot[2] + 0.5,
                        "{key} overlaps or clips: x={x}, width={width}, slot={slot:?}"
                    );
                    right = x + width;
                }
            }
            for e in &elements {
                let Some(key) = e.key.as_deref() else { continue };
                if !matches!(e.role, "button" | "radio" | "slider" | "group" | "radiogroup") {
                    continue;
                }
                let Some(at) = key.find("/home/") else { continue };
                let path = &key[at..];
                let [x, y, ew, eh] = e.rect;
                if ew <= 0.0 || y > h {
                    continue;
                }
                assert!(
                    x >= -0.5 && x + ew <= w + 0.5,
                    "{name}: {key} leaves the window: {:?}",
                    e.rect
                );
                // Row containers and the disclosure sit outside the slot by design.
                if key.starts_with("device-") {
                    continue;
                }
                let (Some(main), Some(slot)) = (
                    rect_of(&format!("device-row-main-{path}")),
                    rect_of(&format!("device-slot-{path}")),
                ) else {
                    continue;
                };
                let in_main_row = y >= main[1] - 0.5 && y + eh <= main[1] + main[3] + 0.5;
                if in_main_row {
                    assert!(
                        x >= slot[0] - 0.5 && x + ew <= slot[0] + slot[2] + 0.5,
                        "{name}: {key} is clipped by its control slot: {:?} in {slot:?}",
                        e.rect
                    );
                }
            }
        }
    }

    #[test]
    fn pressing_arm_away_then_disarm_goes_through_confirm_and_keypad() {
        let mut s = State::default();
        home(&mut s, true, HomeLayout::List, Some("Hallway"));
        let mut rt = Runtime::new(s, crate::view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        // A freshly shown control can need a second press in the headless runtime; every
        // control pressed here is idempotent or gone after the first press. Digits go through
        // the same message their keys send.
        let press = |rt: &mut Runtime<State>, key: &str| {
            for attempt in 0..2 {
                rt.invalidate();
                rt.frame(1.0 / 60.0);
                let Some((x, y)) = rt.find(key) else {
                    assert!(attempt > 0, "{key} should render");
                    break;
                };
                rt.pointer_down(x, y);
                rt.pointer_up(x, y);
                rt.frame(1.0 / 60.0);
            }
        };
        press(&mut rt, "alarm-arm-away-/home/hallway/alarm");
        assert_eq!(
            rt.state.latest_value(paths::ALARM, "security_system@1").unwrap()["mode"],
            json!("armed_away")
        );
        press(&mut rt, "alarm-disarm-/home/hallway/alarm");
        assert!(rt.state.devices.confirm.is_some(), "disarm must ask first");
        assert_eq!(
            rt.state.latest_value(paths::ALARM, "security_system@1").unwrap()["mode"],
            json!("armed_away")
        );
        press(&mut rt, "device-confirm-yes-/home/hallway/alarm");
        assert!(rt.state.devices.keypad.is_some(), "the panel asks for a code");
        for d in ['4', '3', '2', '1'] {
            let _ = update(&mut rt.state, Msg::Device(DeviceMsg::KeypadDigit(d)));
        }
        press(&mut rt, "keypad-submit-/home/hallway/alarm");
        assert_eq!(
            rt.state.latest_value(paths::ALARM, "security_system@1").unwrap()["mode"],
            json!("disarmed")
        );
    }

    #[test]
    fn every_scene_sets_up_without_panicking_and_names_are_unique() {
        let mut names = std::collections::BTreeSet::new();
        for (name, dark, _, setup) in SCENES {
            assert!(names.insert(*name), "duplicate scene {name}");
            let mut s = State::default();
            setup(&mut s);
            assert_eq!(s.color_scheme == ColorScheme::Dark, *dark, "{name}");
        }
    }
}
