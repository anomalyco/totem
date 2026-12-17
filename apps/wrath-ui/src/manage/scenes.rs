//! Headless snapshot scenes for Settings > Integrations.
//!
//! Each scene connects to a hub with nothing on it, then plays the hub's part by feeding the
//! documented answers through the same messages the transport delivers, so a scene shows
//! exactly what the app would show against a real hub.

use rune::{ColorScheme, TextEdit};
use serde_json::Value;

use crate::client::ConnectionConfig;
use crate::manage::wire::failure_from;
use crate::manage::{AdminOp, FormTarget, ManageMsg, samples};
use crate::state::{Msg, Section, State, SystemTab, update};

/// Scene name, dark, window size and setup, like `devices::scenes::DeviceScene`.
pub type ManageScene = (&'static str, bool, (u32, u32), fn(&mut State));

const WIDE: (u32, u32) = (1280, 800);
const PHONE: (u32, u32) = (390, 844);

fn connected(s: &mut State, dark: bool) {
    *s = State::new(
        Some(ConnectionConfig {
            base_url: crate::connection::DEFAULT_HUB_URL.to_owned(),
            token: Some("scene-token".to_owned()),
        }),
        None,
    );
    s.color_scheme = if dark { ColorScheme::Dark } else { ColorScheme::Light };
    s.persist_connection = false;
    let _ = update(s, Msg::SnapshotLoaded(Box::new(crate::empty_snapshot())));
    let _ = update(s, Msg::IntegrationsLoaded(samples::statuses(s.clock_ms)));
    s.section = Section::System;
    s.system_tab = SystemTab::Integrations;
    hub(s, AdminOp::Catalog, samples::catalog_json());
    hub(s, AdminOp::Found, samples::found_json());
}

fn manage(s: &mut State, msg: ManageMsg) {
    let _ = update(s, Msg::Manage(msg));
}

fn hub(s: &mut State, op: AdminOp, body: Value) {
    manage(s, ManageMsg::Answer { op, result: Ok(body) });
}

fn refuse(s: &mut State, op: AdminOp, status: u16, body: &str) {
    let failure = failure_from(status, body, String::new);
    manage(s, ManageMsg::Answer { op, result: Err(failure) });
}

fn type_in(s: &mut State, key: &str, value: &str) {
    *s.manage.edit_for(FormTarget::Add, key) = TextEdit::new(value);
}

fn list(s: &mut State, dark: bool) {
    connected(s, dark);
}

fn picker(s: &mut State, dark: bool) {
    connected(s, dark);
    manage(s, ManageMsg::OpenPicker);
}

fn form_error(s: &mut State, dark: bool) {
    connected(s, dark);
    manage(s, ManageMsg::OpenPicker);
    manage(s, ManageMsg::Choose("ha_bridge".to_owned()));
    type_in(s, "host", "ha.example.org");
    type_in(s, "token", "long-lived-token");
    manage(s, ManageMsg::Submit);
    refuse(
        s,
        AdminOp::Add("ha_bridge".to_owned()),
        422,
        r#"{"error":{"code":"host_not_local","message":"Enter an address on your home network, like 192.168.1.20.","field":"host"}}"#,
    );
}

fn pairing(s: &mut State, dark: bool) {
    connected(s, dark);
    manage(s, ManageMsg::AddFound("f-3c1a9e20".to_owned()));
    manage(s, ManageMsg::Submit);
    hub(s, AdminOp::StartPairing("hue".to_owned()), samples::pairing_waiting());
}

fn pairing_failed(s: &mut State, dark: bool) {
    pairing(s, dark);
    manage(s, ManageMsg::ContinuePairing);
    hub(
        s,
        AdminOp::ContinuePairing("p_7Hc2".to_owned()),
        serde_json::json!({ "pairing_id": "p_7Hc2", "status": "pairing" }),
    );
    hub(s, AdminOp::PollPairing("p_7Hc2".to_owned()), samples::pairing_failed());
}

fn added(s: &mut State, dark: bool) {
    pairing(s, dark);
    manage(s, ManageMsg::ContinuePairing);
    hub(
        s,
        AdminOp::ContinuePairing("p_7Hc2".to_owned()),
        serde_json::json!({ "pairing_id": "p_7Hc2", "status": "pairing" }),
    );
    hub(
        s,
        AdminOp::PollPairing("p_7Hc2".to_owned()),
        serde_json::json!({
            "pairing_id": "p_7Hc2", "status": "done",
            "integration": { "id": "hue", "name": "Philips Hue", "state": "starting",
              "since_ms": s.clock_ms }
        }),
    );
}

fn details(s: &mut State, dark: bool, id: &str) {
    connected(s, dark);
    manage(s, ManageMsg::OpenDetails(id.to_owned()));
    if let Some(body) = samples::settings_json(id) {
        hub(s, AdminOp::Settings(id.to_owned()), body);
    }
}

fn group_form(s: &mut State, dark: bool) {
    connected(s, dark);
    manage(s, ManageMsg::OpenPicker);
    manage(s, ManageMsg::Choose("shelly".to_owned()));
    type_in(s, "devices.0.name", "Kitchen");
    type_in(s, "devices.0.host", "192.0.2.40");
    manage(s, ManageMsg::AddItem { target: FormTarget::Add, key: "devices".to_owned() });
    type_in(s, "devices.1.name", "Porch light");
    type_in(s, "devices.1.host", "203.0.113.9");
    manage(s, ManageMsg::Submit);
    refuse(
        s,
        AdminOp::Add("shelly".to_owned()),
        422,
        r#"{"error":{"code":"host_not_local","message":"Enter an address on your home network, like 192.168.1.20.","field":"devices.1.host"}}"#,
    );
}

/// Shelly's two saved devices, open for a change: the second keeps its saved password.
fn group_change(s: &mut State, dark: bool) {
    details(s, dark, "shelly");
    let _ = update(s, Msg::IntegrationsLoaded(vec![samples::shelly_partly(s.clock_ms)]));
    manage(s, ManageMsg::StartChange);
}

/// MQTT open for a change, its saved password to be forgotten on save.
fn forget_secret(s: &mut State, dark: bool) {
    details(s, dark, "mqtt");
    manage(s, ManageMsg::StartChange);
    manage(s, ManageMsg::ForgetSecret { target: FormTarget::Change, key: "password".to_owned() });
}

/// The camera form with two cameras, each with its own name and sign-in.
fn two_cameras_form(s: &mut State, dark: bool) {
    connected(s, dark);
    manage(s, ManageMsg::OpenPicker);
    manage(s, ManageMsg::Choose("camera".to_owned()));
    type_in(s, "devices.0.name", "Porch");
    type_in(s, "devices.0.host", "192.0.2.80");
    type_in(s, "devices.0.username", "viewer");
    manage(s, ManageMsg::AddItem { target: FormTarget::Add, key: "devices".to_owned() });
    type_in(s, "devices.1.name", "Garden");
    type_in(s, "devices.1.host", "192.0.2.81");
}

/// The list with two cameras added, one of which has stopped answering.
fn cameras_health(s: &mut State, dark: bool) {
    connected(s, dark);
    let _ = update(
        s,
        Msg::IntegrationsLoaded(vec![serde_json::json!({
            "id": "camera", "name": "Cameras", "state": "running",
            "message": "1 of 2 devices is not answering: the device could not be reached",
            "since_ms": s.clock_ms.saturating_sub(60_000)
        })]),
    );
}

fn serial_ports(s: &mut State, dark: bool, found: bool) {
    connected(s, dark);
    if found {
        hub(s, AdminOp::Catalog, samples::catalog_with_serial_port_json());
    }
    manage(s, ManageMsg::OpenPicker);
    manage(s, ManageMsg::Choose("insteon".to_owned()));
}

fn lutron_pairing(s: &mut State, dark: bool) {
    connected(s, dark);
    manage(s, ManageMsg::OpenPicker);
    manage(s, ManageMsg::Choose("lutron".to_owned()));
    type_in(s, "host", "192.0.2.12");
    manage(s, ManageMsg::Submit);
    hub(s, AdminOp::StartPairing("lutron".to_owned()), samples::lutron_waiting());
}

/// The list with every health word, from the states and messages the hub sends.
fn health(s: &mut State, dark: bool) {
    connected(s, dark);
    let now = s.clock_ms;
    let _ = update(
        s,
        Msg::IntegrationsLoaded(vec![
            serde_json::json!({ "id": "zigbee", "name": "Zigbee", "state": "retrying",
                "message": "Could not connect: nothing is answering at that address", "retry_at_ms": now + 45_000 }),
            samples::shelly_partly(now),
            serde_json::json!({ "id": "hue", "name": "Philips Hue", "state": "starting" }),
            serde_json::json!({ "id": "sun", "name": "Sunrise and sunset", "state": "stopped" }),
            serde_json::json!({ "id": "lutron", "name": "Lutron Caseta", "state": "running" }),
        ]),
    );
}

fn apple_home(s: &mut State, dark: bool) {
    connected(s, dark);
    manage(s, ManageMsg::OpenPicker);
    manage(s, ManageMsg::Choose("homekit".to_owned()));
    manage(s, ManageMsg::Submit);
    hub(
        s,
        AdminOp::Add("homekit".to_owned()),
        serde_json::json!({ "integration": { "id": "homekit", "name": "Apple Home", "state": "starting" } }),
    );
    hub(s, AdminOp::Homekit, samples::homekit_json());
}

/// Every Settings > Integrations scene.
pub const SCENES: &[ManageScene] = &[
    ("integrations-list-dark", true, WIDE, |s| list(s, true)),
    ("narrow-integrations-list-dark", true, PHONE, |s| list(s, true)),
    ("integrations-picker-dark", true, WIDE, |s| picker(s, true)),
    ("integrations-picker-light", false, WIDE, |s| picker(s, false)),
    ("narrow-integrations-picker-dark", true, PHONE, |s| picker(s, true)),
    ("integrations-search-empty-dark", true, WIDE, |s| {
        picker(s, true);
        s.manage.search = TextEdit::new("doorbell");
    }),
    ("integrations-form-error-dark", true, WIDE, |s| form_error(s, true)),
    ("integrations-form-error-light", false, WIDE, |s| form_error(s, false)),
    ("narrow-integrations-form-error-dark", true, PHONE, |s| form_error(s, true)),
    ("integrations-pairing-dark", true, WIDE, |s| pairing(s, true)),
    ("integrations-pairing-failed-dark", true, WIDE, |s| pairing_failed(s, true)),
    ("integrations-added-dark", true, WIDE, |s| added(s, true)),
    ("integrations-details-dark", true, WIDE, |s| details(s, true, "mqtt")),
    ("integrations-remove-confirm-dark", true, WIDE, |s| {
        details(s, true, "mqtt");
        manage(s, ManageMsg::ArmRemove);
    }),
    ("integrations-read-only-dark", true, WIDE, |s| details(s, true, "lutron")),
    ("integrations-cloud-dark", true, WIDE, |s| {
        picker(s, true);
        manage(s, ManageMsg::Choose("nest".to_owned()));
    }),
    ("integrations-apple-home-dark", true, WIDE, |s| apple_home(s, true)),
    ("narrow-integrations-apple-home-dark", true, PHONE, |s| apple_home(s, true)),
    ("integrations-health-dark", true, WIDE, |s| health(s, true)),
    ("integrations-health-light", false, WIDE, |s| health(s, false)),
    ("integrations-picker-file-only-dark", true, WIDE, |s| {
        picker(s, true);
        s.manage.search = TextEdit::new("presence");
    }),
    ("integrations-group-dark", true, WIDE, |s| group_form(s, true)),
    ("integrations-group-light", false, WIDE, |s| group_form(s, false)),
    ("narrow-integrations-group-dark", true, PHONE, |s| group_form(s, true)),
    ("integrations-group-change-dark", true, WIDE, |s| group_change(s, true)),
    ("integrations-change-forget-dark", true, WIDE, |s| forget_secret(s, true)),
    ("integrations-two-cameras-dark", true, WIDE, |s| two_cameras_form(s, true)),
    ("integrations-cameras-health-dark", true, WIDE, |s| cameras_health(s, true)),
    ("narrow-integrations-group-change-dark", true, PHONE, |s| group_change(s, true)),
    ("integrations-lutron-pairing-dark", true, WIDE, |s| lutron_pairing(s, true)),
    ("integrations-serial-ports-dark", true, WIDE, |s| serial_ports(s, true, true)),
    ("integrations-serial-none-dark", true, WIDE, |s| serial_ports(s, true, false)),
    ("connect-local-hub-dark", true, WIDE, |s| {
        *s = State::new(None, None);
        s.color_scheme = ColorScheme::Dark;
        let _ = update(s, Msg::LocalHubFound(crate::connection::DEFAULT_HUB_URL.to_owned()));
    }),
    ("connect-local-hub-light", false, WIDE, |s| {
        *s = State::new(None, None);
        s.color_scheme = ColorScheme::Light;
        let _ = update(s, Msg::LocalHubFound(crate::connection::DEFAULT_HUB_URL.to_owned()));
    }),
    ("connect-web-dark", true, WIDE, |s| {
        *s = State::new(None, None);
        s.color_scheme = ColorScheme::Dark;
        s.connect.fixed_address = true;
    }),
];

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::manage::{AddingScreen, ManagePage};
    use rune::{Env, Runtime};

    fn render(setup: fn(&mut State), size: (u32, u32), dark: bool) -> Runtime<State> {
        let mut s = State::default();
        setup(&mut s);
        let mut rt = Runtime::new(
            s,
            crate::view::view,
            (size.0 as f32, size.1 as f32),
            Env::new(dark, 2.0),
        );
        rt.frame(0.0);
        rt
    }

    #[test]
    fn every_scene_renders_its_state() {
        let expect: &[(&str, &str)] = &[
            ("integrations-list-dark", "found-f-3c1a9e20"),
            ("integrations-picker-dark", "picker-entry-hue"),
            ("narrow-integrations-picker-dark", "integrations-search"),
            ("integrations-search-empty-dark", "picker-no-match"),
            ("integrations-form-error-dark", "field-error-host"),
            ("narrow-integrations-form-error-dark", "field-error-host"),
            ("integrations-pairing-dark", "pairing-message"),
            ("integrations-pairing-failed-dark", "pairing-retry"),
            ("integrations-added-dark", "added-title"),
            ("integrations-details-dark", "details-remove"),
            ("integrations-remove-confirm-dark", "remove-yes"),
            ("integrations-read-only-dark", "details-read-only-text"),
            ("integrations-cloud-dark", "add-not-here-text"),
            ("integrations-apple-home-dark", "apple-home-qr"),
            ("connect-web-dark", "connect-token"),
            ("connect-local-hub-dark", "connect-local-submit"),
            ("integrations-health-dark", "integration-state-shelly"),
            ("integrations-picker-file-only-dark", "picker-entry-room_presence"),
            ("integrations-group-dark", "group-add-devices"),
            ("integrations-group-dark", "group-remove-devices.1"),
            ("integrations-group-dark", "field-error-devices.1.host"),
            ("integrations-group-change-dark", "field-input-devices.1.password"),
            ("integrations-group-change-dark", "field-saved-devices.1.password"),
            ("integrations-group-change-dark", "field-replace-devices.1.password"),
            ("integrations-group-change-dark", "field-forget-devices.1.password"),
            ("integrations-change-forget-dark", "field-keep-password"),
            ("integrations-two-cameras-dark", "group-item-devices.1"),
            ("integrations-two-cameras-dark", "group-add-devices"),
            ("integrations-cameras-health-dark", "integration-state-camera"),
            ("integrations-lutron-pairing-dark", "pairing-continue"),
            ("integrations-serial-ports-dark", "field-choice-serial_port-/dev/ttyACM0"),
            ("integrations-serial-none-dark", "field-reload-serial_port"),
            ("integrations-serial-ports-dark", "field-reload-serial_port"),
        ];
        for (name, key) in expect {
            let (_, dark, size, setup) = SCENES
                .iter()
                .find(|(n, ..)| n == name)
                .unwrap_or_else(|| panic!("scene {name}"));
            let rt = render(*setup, *size, *dark);
            assert!(rt.find(key).is_some(), "{name} should show {key}");
        }
    }

    #[test]
    fn retry_reopens_the_failed_settings_or_pairing_request() {
        let mut rt = render(|s| {
            connected(s, true);
            manage(s, ManageMsg::OpenDetails("mqtt".to_owned()));
            refuse(s, AdminOp::Settings("mqtt".to_owned()), 503, "");
        }, PHONE, true);
        let (x, y) = rt.find("details-retry").expect("settings retry");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.find("details-loading").is_some());
        assert!(rt.find("details-retry").is_none());

        manage(&mut rt.state, ManageMsg::OpenAppleHome);
        refuse(&mut rt.state, AdminOp::Homekit, 503, "");
        rt.invalidate();
        rt.frame(2.0 / 60.0);
        let (x, y) = rt.find("apple-home-retry").expect("pairing retry");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(3.0 / 60.0);
        assert!(rt.find("apple-home-loading").is_some());
        assert!(rt.find("apple-home-retry").is_none());
    }

    #[test]
    fn the_read_only_and_web_scenes_offer_nothing_they_cannot_do() {
        let find = |name: &str| SCENES.iter().find(|(n, ..)| *n == name).copied().unwrap();
        let (_, dark, size, setup) = find("integrations-read-only-dark");
        let rt = render(setup, size, dark);
        assert!(rt.find("details-remove").is_none());
        assert!(rt.find("details-enable").is_none());
        assert!(rt.find("details-change").is_none());

        let (_, dark, size, setup) = find("connect-web-dark");
        let rt = render(setup, size, dark);
        assert!(rt.find("connect-address").is_none(), "the hub's own page asks only for the token");

        let (_, dark, size, setup) = find("integrations-cloud-dark");
        let rt = render(setup, size, dark);
        assert!(rt.find("add-submit").is_none(), "no dead form for a cloud sign-in");
    }

    #[test]
    fn the_scenes_reach_the_states_they_are_named_for() {
        let mut s = State::default();
        added(&mut s, true);
        assert!(matches!(s.manage.adding().unwrap().screen, AddingScreen::Added(_)));
        apple_home(&mut s, true);
        assert!(matches!(s.manage.page, ManagePage::AppleHome { .. }));
    }
}
