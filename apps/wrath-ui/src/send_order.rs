//! One change at a time per device, in the order the person made them.
//!
//! Every press sends its own request. Two quick taps of a switch (off, then on) or three quick
//! steps of a thermostat (21.5, 22, 22.5) would otherwise travel side by side and could reach
//! the hub in either order, leaving the device on a value the person already moved past. So a
//! device's next change waits until the hub has answered the one before it (or the request
//! failed): the device ends where the person's last press put it. Devices never wait for each
//! other.
//!
//! The app's switch and steppers send the value the person sees and moves to ("off", "22 °C"),
//! never a step computed by the hub, so two people tapping the same switch each get what they
//! asked for; the command line's `toggle`, which names no value, is decided by the hub.

use std::collections::{BTreeMap, VecDeque};

use crate::state::Effect;

/// Requests waiting their turn, by device path. A device is in the map while one of its
/// requests is on its way; the queue holds the ones after it, oldest first.
pub type DeviceSends = BTreeMap<String, VecDeque<Effect>>;

/// Holds back each request for a device that already has one on its way.
pub fn order(sends: &mut DeviceSends, effects: Vec<Effect>) -> Vec<Effect> {
    if effects.iter().any(|effect| matches!(effect, Effect::Bootstrap)) {
        // A fresh connection: nothing from the old one is still on its way.
        sends.clear();
    }
    let mut out = Vec::with_capacity(effects.len());
    for effect in effects {
        let Effect::SendRequest { body, .. } = &effect else {
            out.push(effect);
            continue;
        };
        match sends.get_mut(&body.path) {
            Some(waiting) => waiting.push_back(effect),
            None => {
                sends.insert(body.path.clone(), VecDeque::new());
                out.push(effect);
            }
        }
    }
    out
}

/// The hub answered (or did not get) the request on its way for `path`: the next one goes.
pub fn settled(sends: &mut DeviceSends, path: &str) -> Option<Effect> {
    let waiting = sends.get_mut(path)?;
    match waiting.pop_front() {
        Some(next) => Some(next),
        None => {
            sends.remove(path);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::state::{update, ConnectionStatus, Effect, Msg, State};

    fn connected() -> State {
        State {
            connection: ConnectionStatus::Connected {
                bus_id: "bus-1".to_owned(),
                principal: "/principals/root".to_owned(),
                grant_epoch: 1,
            },
            preview_mode: false,
            ..State::default()
        }
    }

    fn sent(effects: &[Effect]) -> Vec<(String, serde_json::Value)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::SendRequest { body, .. } => Some((body.path.clone(), body.payload.clone())),
                _ => None,
            })
            .collect()
    }

    const LAMP: &str = "/home/kitchen/counter";
    const FAN: &str = "/home/den/fan";

    fn tap(state: &mut State, path: &str, on: bool) -> Vec<Effect> {
        update(state, Msg::ToggleSwitch { path: path.to_owned(), on })
    }

    #[test]
    fn quick_taps_of_one_switch_reach_the_hub_one_after_another() {
        let mut s = connected();
        assert_eq!(sent(&tap(&mut s, LAMP, false)), vec![(LAMP.to_owned(), json!({ "on": false }))]);
        // The second tap waits for the hub's answer to the first; another device does not.
        assert!(sent(&tap(&mut s, LAMP, true)).is_empty());
        assert_eq!(sent(&tap(&mut s, FAN, true)), vec![(FAN.to_owned(), json!({ "on": true }))]);
        let next = update(&mut s, Msg::RequestSettled { path: LAMP.to_owned() });
        assert_eq!(sent(&next), vec![(LAMP.to_owned(), json!({ "on": true }))]);
        assert!(sent(&update(&mut s, Msg::RequestSettled { path: LAMP.to_owned() })).is_empty());
        // Nothing is on its way any more: the next tap goes at once.
        assert_eq!(sent(&tap(&mut s, LAMP, false)).len(), 1);
    }

    #[test]
    fn home_step_ignores_off_range_and_missing_targets() {
        let path = "/home/living/thermostat".to_owned();
        let key = (path.clone(), "thermostat@1".to_owned());
        for report in [
            json!({"mode": "off", "target_celsius": 20.0}),
            json!({"target_mode": 0, "target_temp": 20.0}),
            json!({"mode": "auto", "heat_celsius": 18.0, "cool_celsius": 24.0}),
            json!({"mode": "heat", "heat_celsius": 18.0, "cool_celsius": 24.0}),
            json!({"mode": "heat", "current_celsius": 19.0}),
        ] {
            let mut s = connected();
            s.values.insert(key.clone(), report.clone());
            let effects = update(&mut s, Msg::StepThermostat { path: path.clone(), delta_c: 0.5 });
            assert!(effects.is_empty(), "{report}: {effects:?}");
            assert_eq!(s.values[&key], report);
        }
    }

    #[test]
    fn quick_thermostat_steps_arrive_in_the_order_they_were_pressed() {
        const PATH: &str = "/home/living/thermostat";
        let mut s = connected();
        s.values.insert((PATH.into(), "thermostat@1".into()), json!({"mode": "heat", "target_celsius": 21.0}));
        s.devices.unit = crate::devices::format::TempUnit::Celsius;
        let mut sends = Vec::new();
        for _ in 0..3 {
            sends.extend(sent(&update(&mut s, Msg::StepThermostat { path: PATH.to_owned(), delta_c: 0.5 })));
        }
        for _ in 0..3 {
            sends.extend(sent(&update(&mut s, Msg::RequestSettled { path: PATH.to_owned() })));
        }
        let targets: Vec<f64> = sends.iter().map(|(_, p)| p["target_celsius"].as_f64().unwrap()).collect();
        assert_eq!(targets, vec![21.5, 22.0, 22.5]);
    }
}
