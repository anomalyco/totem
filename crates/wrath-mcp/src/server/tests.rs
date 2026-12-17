use super::control_device::*;
use super::routines::*;
#[test]
fn a_door_the_hub_stopped_waiting_for_may_still_be_moving() {
    use super::{control_rejection, DeviceKind, RejectionReason};
    assert_eq!(
        control_rejection(&RejectionReason::Timeout, "Opening Garage Door", "Garage Door", DeviceKind::GarageDoor),
        ("not_confirmed", "Garage Door may still be moving. Check it before trying again.".to_owned())
    );
    assert_eq!(
        control_rejection(&RejectionReason::Timeout, "Unlocking Front Door", "Front Door", DeviceKind::Lock),
        ("not_confirmed", "Front Door may still be changing. Check it before trying again.".to_owned())
    );
    // A lamp keeps the ordinary words, and a refusal is still a refusal.
    assert_eq!(
        control_rejection(&RejectionReason::Timeout, "Turning on Lamp", "Lamp", DeviceKind::Light).0,
        "timeout"
    );
    assert_eq!(
        control_rejection(&RejectionReason::NoRoute, "Opening Garage Door", "Garage Door", DeviceKind::GarageDoor).0,
        "no_route"
    );
}

use super::*;

#[test]
fn every_listed_action_parses_and_settings_need_a_value() {
    for word in CONTROL_ACTIONS {
        // A choice takes one of its options; a thermostat's mode one of its modes; set_color takes a color.
        let option = if word == "set_mode" { "heat" } else { "away" };
        let color = if word == "set_color" { Some("#FF6A00") } else { None };
        let parsed = control_action(word, Some(40.0), Some(option), color, Some(15));
        assert!(parsed.is_ok(), "{word}");
    }
    assert!(control_action("set_mode", None, Some("warm"), None, None).unwrap_err().contains("heat, cool, auto or off"));
    assert!(control_action("set_brightness", None, None, None, None).is_err());
    assert!(control_action("set_color", None, None, None, None).is_err());
    assert!(control_action("set_color", None, None, Some("#FF6A00"), None).is_ok());
    assert!(control_action("set_color", None, Some("orange"), None, None).is_ok());
    assert!(control_action("set_color", None, None, Some("not-a-color"), None).is_err());
    assert_eq!(control_action("unlock", None, None, None, None), Ok(Action::Unlock));
    assert_eq!(control_action("identify", None, None, None, None), Ok(Action::Identify { seconds: None }));
    assert_eq!(control_action("identify", None, None, None, Some(15)), Ok(Action::Identify { seconds: Some(15) }));
    assert!(control_action("identify", None, None, None, Some(0)).is_err());
    assert!(control_action("identify", None, None, None, Some(61)).is_err());
    assert!(control_action("explode", None, None, None, None).unwrap_err().contains("turn_on"));
}

#[test]
fn numbers_choices_counters_and_timers_in_the_hub_can_be_changed() {
    use wrath_client::home::control::{Count, TimerCommand};
    assert_eq!(control_action("set_value", Some(40.0), None, None, None), Ok(Action::SetValue(40.0)));
    assert!(control_action("set_value", None, None, None, None).unwrap_err().contains("'value'"));
    assert_eq!(control_action("choose_option", None, Some("away"), None, None), Ok(Action::Choose("away".into())));
    assert!(control_action("choose_option", None, None, None, None).unwrap_err().contains("'option'"));
    assert_eq!(control_action("count_up", None, None, None, None), Ok(Action::Count(Count::Up)));
    assert_eq!(control_action("count_down", None, None, None, None), Ok(Action::Count(Count::Down)));
    assert_eq!(control_action("reset_count", None, None, None, None), Ok(Action::Count(Count::Reset)));
    assert_eq!(control_action("start_timer", None, None, None, None), Ok(Action::Timer(TimerCommand::Start(None))));
    assert_eq!(control_action("start_timer", Some(300.0), None, None, None), Ok(Action::Timer(TimerCommand::Start(Some(300.0)))));
    assert_eq!(control_action("pause_timer", None, None, None, None), Ok(Action::Timer(TimerCommand::Pause)));
    assert_eq!(control_action("resume_timer", None, None, None, None), Ok(Action::Timer(TimerCommand::Resume)));
    assert_eq!(control_action("cancel_timer", None, None, None, None), Ok(Action::Timer(TimerCommand::Cancel)));
}

#[test]
fn messages_are_words_not_paths_or_debug_text() {
    let path = Path::new("/home/hall/front-door").unwrap();
    assert_eq!(device_words(&path), "front door");
    let text = rejection_message(&RejectionReason::NoRoute, "Unlocking Front Door");
    assert!(text.starts_with("Unlocking Front Door could not be done"), "{text}");
    let pending = pending_result(Uuid::nil(), "Unlocking Front Door");
    let body = pending["content"][0]["text"].as_str().unwrap();
    assert!(body.contains("needs a person's approval"), "{body}");
    assert!(!body.contains("wrath approvals"), "no ready-made approval command: {body}");
    assert_eq!(display_name(&json!({"id": "scene-movie-night"})), "Movie Night");
}

#[test]
fn a_scene_counts_each_device_once() {
    // A switch that lives in the hub is kept as a switch and as a helper; a light as on
    // and brightness. A person counts each device once.
    let scene = json!({"id": "scene-1", "name": "Evening", "entries": [
        {"target_path": "/helpers/porch", "schema": "switch@1"},
        {"target_path": "/helpers/porch", "schema": "helper.boolean@1"},
        {"target_path": "/home/den/lamp", "schema": "switch@1"},
        {"target_path": "/home/den/lamp", "schema": "brightness@1"},
    ]});
    assert_eq!(scene_devices(&scene), 2);
    let text = |value: Value| -> Value {
        serde_json::from_str(value["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    let body = text(scene_result(&scene, &json!({"requested": 3, "confirmed": 3}), &name_from_path));
    assert_eq!(body["devices"], 2);
    assert_eq!(body["message"], "Activated Evening: 2 devices set.");
}

#[test]
fn a_scene_that_changed_nothing_is_not_reported_as_activated() {
    let text = |value: Value| -> (bool, Value) {
        (
            value["isError"].as_bool().unwrap(),
            serde_json::from_str(value["content"][0]["text"].as_str().unwrap()).unwrap(),
        )
    };
    let porch = json!({"name": "Porch scene", "entries": []});
    let (failed, body) = text(scene_result(&porch, &json!({"requested": 0, "confirmed": 0}), &name_from_path));
    assert!(failed);
    assert_eq!(body["status"], "nothing_changed");
    assert!(!body["message"].as_str().unwrap().contains("Activated"));
    let evening = json!({"name": "Evening", "entries": [
        {"target_path": "/a"}, {"target_path": "/b"}, {"target_path": "/c"}
    ]});
    let (failed, body) = text(scene_result(&evening, &json!({"requested": 3, "confirmed": 1, "rejected": 2}), &name_from_path));
    assert!(!failed);
    assert_eq!(body["status"], "partly_done");
    let (failed, body) = text(scene_result(&evening, &json!({"requested": 3, "confirmed": 3}), &name_from_path));
    assert!(!failed);
    assert_eq!(body["message"], "Activated Evening: 3 devices set.");
}

#[test]
fn a_scene_counts_the_devices_it_sets_not_the_settings_it_keeps() {
    // A switch held in the hub is kept as two settings of one device.
    let entries: Vec<Value> = ["/helpers/porch-light", "/helpers/desk-fan"]
        .iter()
        .flat_map(|path| {
            [
                json!({"target_path": path, "schema": "switch@1", "payload": {"on": true}}),
                json!({"target_path": path, "schema": "helper.boolean@1", "payload": {"on": true}}),
            ]
        })
        .collect();
    let scene = json!({"id": "scene-1", "name": "Evening", "entries": entries});
    assert_eq!(scene_devices(&scene), 2);

    let result = |value: Value| -> Value {
        serde_json::from_str(value["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    let done = result(scene_result(&scene, &json!({"requested": 4, "confirmed": 4}), &name_from_path));
    assert_eq!(done["devices"], 2, "{done}");
    assert_eq!(done["message"], "Activated Evening: 2 devices set.");
    let partly = result(scene_result(
        &scene,
        &json!({"requested": 4, "confirmed": 3, "rejected": 1, "refused_paths": ["/helpers/desk-fan"]}),
        &name_from_path,
    ));
    assert_eq!(partly["status"], "partly_done");
    assert_eq!(partly["devices"], 2);
    assert_eq!(partly["devices_not_confirmed"], 1);
    assert!(partly["message"].as_str().unwrap().contains("1 of its 2 devices"), "{partly}");
}

/// For every kind of device: each action it says it can do is one `control_device` plans,
/// each other action is refused with a message listing the same actions.
#[test]
fn what_every_kind_of_device_says_it_can_do_is_what_it_takes() {
    use wrath_protocol::DeviceKind;
    let kinds: [(DeviceKind, &[&str], &[&str]); 21] = [
        (DeviceKind::Light, &["switch@1", "brightness@1", "color_temp@1"], &["turn_on", "set_brightness", "set_color_temperature"]),
        (DeviceKind::Light, &["switch@1", "brightness@1", "color@1", "color_temp@1"], &["turn_on", "set_brightness", "set_color", "set_color_temperature"]),
        (DeviceKind::Light, &["switch@1", "identify.request@1"], &["turn_on", "turn_off", "toggle", "identify"]),
        (DeviceKind::Switch, &["switch@1", "helper.boolean@1", "switch.toggle.request@1"], &["turn_on", "turn_off", "toggle"]),
        (DeviceKind::Outlet, &["outlet@1"], &["turn_on", "toggle"]),
        (DeviceKind::Lock, &["lock@1"], &["lock", "unlock"]),
        (DeviceKind::Cover, &["cover@1"], &["open", "close", "set_position"]),
        (DeviceKind::Cover, &["blind@1"], &["open", "set_position"]),
        (DeviceKind::GarageDoor, &["garage_door@1"], &["open", "close"]),
        (DeviceKind::Thermostat, &["thermostat@1"], &["set_temperature", "set_mode"]),
        (DeviceKind::Fan, &["fan@1"], &["turn_on", "set_speed"]),
        (DeviceKind::MediaPlayer, &["media_player@1"], &["set_volume"]),
        (DeviceKind::Valve, &["valve@1"], &["turn_on", "open", "close"]),
        (DeviceKind::Alarm, &["alarm.control@1"], &["arm_away", "disarm"]),
        (DeviceKind::Alarm, &["security_system@1"], &["arm_home", "disarm"]),
        (DeviceKind::Sensor, &["temperature@1"], &[]),
        (DeviceKind::Other, &["helper.number@1", "helper.number.request@1"], &["set_value"]),
        (DeviceKind::Other, &["helper.select@1", "helper.select.request@1"], &["choose_option"]),
        (DeviceKind::Other, &["helper.counter@1", "helper.counter.request@1"], &["count_up", "count_down", "reset_count"]),
        (DeviceKind::Other, &["helper.timer@1", "helper.timer.request@1"], &["start_timer", "pause_timer", "resume_timer", "cancel_timer", "finish_timer"]),
        (DeviceKind::Switch, &["group.switch@1", "switch@1"], &["turn_on", "turn_off", "toggle"]),
    ];
    for (kind, accepted, some) in kinds {
        let accepted: Vec<String> = accepted.iter().map(|s| (*s).to_owned()).collect();
        let device = Device {
            id: Uuid::nil(),
            path: Path::new("/home/thing").unwrap(),
            name: "Thing".to_owned(),
            user_name: None,
            own_name: String::new(),
            room: None,
            room_id: None,
            room_source: None,
            integration: String::new(),
            kind,
            available: true,
            summary: String::new(),
            not_answering_since_ms: None,
            state: serde_json::Map::new(),
            capabilities: Vec::new(),
        };
        use wrath_core::safety::{ActuationPlan, ActionGate, HazardClass, StateRevision};
        use wrath_protocol::{CommandPolicy, DevicePolicy, DevicesResponse};
        let commands = accepted.iter().map(|name| CommandPolicy {
            schema:SchemaName::parse(name).unwrap(),
            plan:ActuationPlan {
                revision:StateRevision { thing_id:wrath_core::ThingId { id:device.id,generation:1 },state_rev:0 },
                gate:ActionGate::Allow,hazard:HazardClass::Normal,protected:false,active_override:None,
                rate_remaining:None,clamps:vec![],now_ms:0,
            },
        }).collect();
        let inventory = crate::index::Inventory::new(DevicesResponse {
            devices:vec![device.clone()],
            integration_scenes:vec![],
            policies:vec![DevicePolicy { readings:Default::default(),retained:None,id:device.id,hazard:HazardClass::Normal,active_override:None,commands }],
        }).unwrap();
        let can = inventory.actions(&device);
        for word in some {
            assert!(can.contains(word), "{accepted:?} says it cannot {word}: {can:?}");
        }
        for word in CONTROL_ACTIONS {
            let (value, option, color) = sample_for(word, &device);
            let action = control_action(word, value, option, color, None).unwrap();
            match control::plan(&device, &accepted, action.clone()) {
                Ok(_) => assert!(can.contains(&word), "{accepted:?} takes {word} but does not say so: {can:?}"),
                Err(cannot) => {
                    assert!(!can.contains(&word), "{accepted:?} says it can {word} but refuses it");
                    let words = cannot_words(&cannot.0, &can);
                    assert!(words.ends_with('.'), "{words}");
                    for listed in &can {
                        assert!(words.contains(listed), "{accepted:?} {word}: {words}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_scene_names_each_device_it_left_out_with_why_and_sets_the_rest() {
    let scene = json!({"id": "scene-1", "name": "Evening", "entries": [
        {"target_path": "/helpers/porch-light", "schema": "switch@1"},
        {"target_path": "/helpers/old-switch", "schema": "switch@1"},
        {"target_path": "/home/front-door", "schema": "lock@1"},
    ]});
    let name_of = |path: &str| match path {
        "/home/front-door" => "Front door".to_owned(),
        other => name_from_path(other),
    };
    let answer = scene_result(
        &scene,
        &json!({
            "requested": 2, "confirmed": 1, "rejected": 1,
            "unresolved_paths": ["/helpers/old-switch"],
            "refused_paths": ["/home/front-door"],
            "refused": [{"path": "/home/front-door", "reason": "not allowed for the one who activated the scene"}],
        }),
        &name_of,
    );
    let body: Value = serde_json::from_str(answer["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["status"], "partly_done", "{body}");
    assert_eq!(
        body["left_out"],
        json!([
            {"device": "Old switch", "reason": "it is no longer in the hub"},
            {"device": "Front door", "reason": "this assistant may not change it directly either"},
        ]),
        "{body}"
    );
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("2 of its 3 devices did not change"), "{message}");
    assert!(message.contains("Old switch (it is no longer in the hub)"), "{message}");

    // Every other device set: still not "Activated" while one is gone.
    let only_gone = scene_result(
        &scene,
        &json!({"requested": 2, "confirmed": 2, "unresolved_paths": ["/helpers/old-switch"]}),
        &name_of,
    );
    let body: Value = serde_json::from_str(only_gone["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["status"], "partly_done", "{body}");
    assert!(body["message"].as_str().unwrap().contains("Old switch"), "{body}");
}

#[test]
fn a_listed_scene_says_which_of_its_devices_are_no_longer_in_the_hub() {
    let gone = json!({"scene-1": ["/helpers/old-switch"]});
    assert_eq!(gone_paths(&gone, &json!({"id": "scene-1"})), ["/helpers/old-switch"]);
    assert!(gone_paths(&gone, &json!({"id": "scene-2"})).is_empty());
    assert_eq!(name_from_path("/helpers/old-switch"), "Old switch");
}

#[test]
fn a_refusal_names_what_was_asked_in_words_and_never_guesses_a_person_said_no() {
    let denied = RejectionReason::Denied { detail: "no matching grant (default deny)".to_owned() };
    let flow = Path::new("/adapters/flow").unwrap();
    let message = rejection_message(&denied, &format!("This request to {}", device_words(&flow)));
    assert!(!message.contains(" flow "), "{message}");
    assert!(!message.contains("a person said no"), "{message}");
    assert!(message.contains("routines"), "{message}");
    let run = refusal_for(&flow, &SchemaName::parse("flow.run.request@1").unwrap(), &denied);
    assert!(run.is_some_and(|words| words.contains("may see routines but not run them")));
}

#[test]
fn routines_are_listed_by_their_stored_name_or_the_name_their_id_carries() {
    let stored = json!({"id": "flow-anna-s-lamp", "name": "Anna's lamp"});
    assert_eq!(display_name(&stored), "Anna's lamp");
    // A routine saved before names were stored reads as the app and `wrath routines` show it.
    assert_eq!(display_name(&json!({"id": "flow-garage-motion"})), "Garage motion");
    assert_eq!(display_name(&json!({"id": "flow-porch-light-at-10-30-pm"})), "Porch light at 10:30 PM");
}

#[tokio::test(start_paused = true)]
async fn offline_stdio_retries_verification_while_idle_and_stops_on_eof() {
    use tokio::time::{timeout, Duration};
    use wrath_client::client::local::Exchange;

    let mut server = McpServer::new("http://simulation.invalid", "test");
    let mut requests = server.client.isolate();
    let (input, reader) = tokio::io::duplex(128);
    let task = tokio::spawn(Arc::new(server).serve(tokio::io::BufReader::new(reader), tokio::io::sink()));
    for _ in 0..2 {
        let request = timeout(Duration::from_secs(1), requests.recv()).await.unwrap();
        let Some(Exchange::Json { path, reply, .. }) = request else { panic!("expected verification") };
        assert_eq!(path, "/v1/grants");
        reply.send(Err(ClientError::Timeout(String::new()))).unwrap();
    }
    drop(input);
    timeout(Duration::from_secs(1), task).await.unwrap().unwrap().unwrap();
    assert!(timeout(Duration::from_secs(1), requests.recv()).await.unwrap().is_none());
}

#[tokio::test]
async fn resource_reads_keep_http_timeouts_without_exposing_request_details() {
    use wrath_client::client::local::Exchange;

    let mut server = McpServer::new("http://simulation.invalid", "test");
    let mut requests = server.client.isolate();
    let read = server.handle_resources_read(json!(1), Some(json!({"uri":"wrath://home/access"})));
    let (response, ()) = tokio::join!(read, async {
        let Some(Exchange::Json { reply, .. }) = requests.recv().await else { panic!("expected grants") };
        reply.send(Err(ClientError::Timeout("request details".into()))).unwrap();
    });
    let error = response.error.unwrap();
    assert_eq!(error.message, TransportCause::Timeout.message(server.client.base_url()));
    assert_eq!(error.data.unwrap(), json!({"code":"hub_unavailable","cause":{"kind":"timeout"}}));
}

#[tokio::test]
async fn resource_reads_keep_the_device_stream_transport_cause() {
    let server = McpServer::new("http://simulation.invalid", "test");
    let cause = TransportCause::HostUnreachable { os_code: Some(65) };
    server.index.invalidate(crate::index::Invalidation::Disconnected(Some(cause)));
    for uri in ["wrath://home/devices", "wrath://device/home/lamp"] {
        let reply = server.handle_resources_read(json!(1), Some(json!({"uri":uri}))).await;
        let error = reply.error.unwrap();
        assert_eq!(error.message, cause.message(server.client.base_url()));
        assert_eq!(error.data.unwrap(), json!({"code":"hub_unavailable","cause":cause}));
    }
}

#[tokio::test]
async fn offline_discovery_cannot_negotiate_or_activate_a_session() {
    let server = McpServer::new("http://127.0.0.1:0", "test");
    let reply = server.handle_raw_message(r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#).await;
    assert!(reply.is_some());
    assert!(!server.modern());
    let session = SessionEvents::new(mpsc::channel(1).0);
    assert!(server.activate(Some(&session), true, true).is_none());
    assert!(session.active().is_none());
    assert!(matches!(server.auth.borrow().as_ref(), McpAuth::Unverified));
    server.auth.send_replace(Arc::new(McpAuth::Revoked));
    assert_eq!(server.authenticate(false).await, Err(AuthRefused::AgentRequired));
    assert!(server.activate(Some(&session), true, true).is_none());
    assert!(!server.modern());
}
