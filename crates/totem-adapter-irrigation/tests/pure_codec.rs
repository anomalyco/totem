//! Pure-codec tests for `totem-adapter-irrigation`, exercised through the public API.
//!
//! Nothing here opens a socket, reads a clock or needs a credential: recorded controller documents
//! go in, and the exact effects the shell would perform come out. The assertions that matter are
//! the ones a hostile or broken controller could break — key construction, request targets,
//! duration bounds and the retry paths for a Fact the host could not publish.

use serde_json::{json, Value};
use totem_adapter_irrigation::http::is_safe_target;
use totem_adapter_irrigation::{
    controller_key, controller_payload, is_critical_schema_tag, is_md5_hex,
    looks_like_opensprinkler, md5_hex, parse_probe_response, parse_valve_payload, parse_zone_key,
    valve_payload, zone_key, CommandPatch, CommandPlan, IrrigationCodec, IrrigationEffect,
    IrrigationInput, IrrigationState, RequestPurpose, ValveCommand, WireRequest,
    DEFAULT_MAX_RUN_SECS, DEFAULT_RUN_SECS, HARD_MAX_RUN_SECS, IRRIGATION_CONTROL_SCHEMA_TAG,
    IRRIGATION_STATUS_SCHEMA_TAG, MAX_STATIONS, MAX_STATION_INDEX, VALVE_REQUEST_SCHEMA_TAG,
    VALVE_SCHEMA_TAG,
};
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};

const STATION_STATUS: &str = r#"{"sn":[1,0,0,0,0,0,0,0],"nstations":8}"#;
const CONTROLLER: &str = r#"{"devt":1700000000,"nbrd":1,"en":1,"sn1":1,"rd":1,"rdst":1700003600,
    "pq":0,"nq":1,"dname":"Garden","ps":[[99,120,1699999940,0],[0,0,0,0],[0,0,0,0],[0,0,0,0],
    [0,0,0,0],[0,0,0,0],[0,0,0,0],[0,0,0,0]]}"#;
const STATION_NAMES: &str = r#"{"snames":["Front Lawn","Back Lawn","S03","S04","S05","S06","S07",
    "S08"],"stn_dis":[0],"maxlen":32}"#;
const OPTIONS: &str = r#"{"wl":85,"sn1t":1,"mas":0,"mas2":0,"ipas":0}"#;

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("valid test key")
}

fn schema(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("valid test tag")
}

fn poll(
    codec: &IrrigationCodec,
    state: &IrrigationState,
    purpose: RequestPurpose,
    body: &str,
) -> (IrrigationState, Vec<IrrigationEffect>) {
    codec.reduce(
        state,
        IrrigationInput::Poll {
            purpose,
            body: body.as_bytes().to_vec(),
        },
    )
}

/// Folds a complete four-document poll, as the shell would.
fn full_poll(codec: &IrrigationCodec) -> (IrrigationState, Vec<IrrigationEffect>) {
    let mut state = IrrigationState::default();
    let mut effects = Vec::new();
    for (purpose, body) in [
        (RequestPurpose::StationStatus, STATION_STATUS),
        (RequestPurpose::ControllerVariables, CONTROLLER),
        (RequestPurpose::StationNames, STATION_NAMES),
        (RequestPurpose::Options, OPTIONS),
    ] {
        let (next, produced) = poll(codec, &state, purpose, body);
        state = next;
        effects.extend(produced);
    }
    (state, effects)
}

fn fact<'a>(effects: &'a [IrrigationEffect], wanted: &str) -> Option<&'a Value> {
    effects.iter().find_map(|effect| match effect {
        IrrigationEffect::EmitFact { key, payload, .. } if key.as_str() == wanted => Some(payload),
        _ => None,
    })
}

/// The most recent Fact for `wanted`: a full poll publishes a zone several times as each document
/// adds what it knows, so the settled value is the last one.
fn last_fact<'a>(effects: &'a [IrrigationEffect], wanted: &str) -> Option<&'a Value> {
    effects.iter().rev().find_map(|effect| match effect {
        IrrigationEffect::EmitFact { key, payload, .. } if key.as_str() == wanted => Some(payload),
        _ => None,
    })
}

fn plan_of(effects: &[IrrigationEffect]) -> Option<CommandPlan> {
    effects.iter().find_map(|effect| match effect {
        IrrigationEffect::SendRequest { plan } => Some(plan.clone()),
        _ => None,
    })
}

fn rejection(effects: &[IrrigationEffect]) -> Option<(&'static str, String)> {
    effects.iter().find_map(|effect| match effect {
        IrrigationEffect::Rejected { code, message } => Some((*code, message.clone())),
        _ => None,
    })
}

fn targets(requests: &[WireRequest]) -> Vec<String> {
    requests.iter().map(WireRequest::target).collect()
}

#[test]
fn a_recorded_poll_replays_to_the_same_effects_every_time() {
    let codec = IrrigationCodec::new();
    let first = full_poll(&codec);
    let second = full_poll(&codec);
    assert_eq!(first, second, "the reducer must be deterministic");
    assert_eq!(first.0, second.0);
}

#[test]
fn every_zone_and_the_controller_are_mounted_with_the_right_schemas() {
    let codec = IrrigationCodec::new();
    let (_, effects) = full_poll(&codec);

    let mut mounts: Vec<(String, Vec<String>, Vec<String>)> = effects
        .iter()
        .filter_map(|effect| match effect {
            IrrigationEffect::MountThing {
                key,
                emitted,
                accepted,
            } => Some((
                key.as_str().to_string(),
                emitted.iter().map(|tag| tag.as_str().to_string()).collect(),
                accepted
                    .iter()
                    .map(|tag| tag.as_str().to_string())
                    .collect(),
            )),
            _ => None,
        })
        .collect();
    mounts.sort_by(|left, right| left.0.cmp(&right.0));

    assert_eq!(mounts.len(), MAX_STATIONS.min(8) + 1);
    let controller = mounts
        .iter()
        .find(|(key, _, _)| key == "controller")
        .expect("the controller is mounted");
    assert_eq!(controller.1, vec![IRRIGATION_STATUS_SCHEMA_TAG.to_string()]);
    assert_eq!(
        controller.2,
        vec![IRRIGATION_CONTROL_SCHEMA_TAG.to_string()]
    );

    let zone = mounts
        .iter()
        .find(|(key, _, _)| key == "zones/0")
        .expect("zone 0 is mounted");
    assert_eq!(zone.1, vec![VALVE_SCHEMA_TAG.to_string()]);
    assert_eq!(
        zone.2,
        vec![
            VALVE_SCHEMA_TAG.to_string(),
            VALVE_REQUEST_SCHEMA_TAG.to_string()
        ]
    );
}

#[test]
fn a_zone_fact_carries_the_normalized_valve_fields_and_the_bridge_mirrors() {
    let codec = IrrigationCodec::new();
    let (_, effects) = full_poll(&codec);
    let zone = last_fact(&effects, "zones/0").expect("a zone fact");

    assert_eq!(zone["active"], json!(true));
    assert_eq!(zone["in_use"], json!(true));
    assert_eq!(zone["valve_type"], json!("irrigation"));
    assert_eq!(zone["remaining_duration_secs"], json!(120));
    assert_eq!(zone["set_duration_secs"], json!(180));
    assert_eq!(zone["zone_name"], json!("Front Lawn"));

    // HomeKit Bridge parity: one valve@1 Thing projects both Valve (D0) and Irrigation System (CF).
    for (mirror, expected) in [
        ("on", json!(true)),
        ("kind", json!("irrigation")),
        ("set_duration", json!(180)),
        ("remaining_duration", json!(120)),
        ("program_mode", json!("active")),
        ("system_active", json!(true)),
        ("system_in_use", json!(true)),
        ("system_remaining_duration", json!(120)),
    ] {
        assert_eq!(zone[mirror], expected, "mirror {mirror}");
    }
}

#[test]
fn the_controller_fact_carries_rain_delay_rain_sensor_and_water_level() {
    let codec = IrrigationCodec::new();
    let (_, effects) = full_poll(&codec);
    let controller = last_fact(&effects, "controller").expect("a controller fact");

    assert_eq!(controller["rain_delay"], json!(true));
    assert_eq!(controller["rain_delay_remaining_secs"], json!(3_600));
    assert_eq!(controller["rain_sensor"], json!(true));
    assert_eq!(controller["sensor_active"], json!(true));
    assert_eq!(controller["water_level_pct"], json!(85));
    assert_eq!(controller["zones_running"], json!(1));
    assert_eq!(controller["device_name"], json!("Garden"));
}

#[test]
fn a_rain_sensor_is_only_reported_once_the_sensor_type_is_known() {
    let codec = IrrigationCodec::new();
    let (state, effects) = poll(
        &codec,
        &IrrigationState::default(),
        RequestPurpose::ControllerVariables,
        CONTROLLER,
    );
    let controller = fact(&effects, "controller").expect("a controller fact");
    assert_eq!(controller["sensor_active"], json!(true));
    assert!(
        controller.get("rain_sensor").is_none(),
        "the sensor type is unknown until /jo is read"
    );

    let (_, effects) = poll(&codec, &state, RequestPurpose::Options, OPTIONS);
    let controller = fact(&effects, "controller").expect("an updated controller fact");
    assert_eq!(controller["rain_sensor"], json!(true));
}

#[test]
fn a_hostile_document_cannot_escape_the_owned_prefix_or_inject_a_target() {
    let codec = IrrigationCodec::new();
    let hostile_status = r#"{"sn":[1,0],"nstations":2}"#;
    let hostile_names = r#"{"snames":["../../etc/passwd","a&b=c?d#e","x\r\ny"],"stn_dis":[0]}"#;
    let hostile_controller = r#"{"devt":1,"en":1,"ps":[[99,10,1,0],[0,0,0,0]],"dname":"a\r\nb"}"#;

    let (state, _) = poll(
        &codec,
        &IrrigationState::default(),
        RequestPurpose::StationStatus,
        hostile_status,
    );
    let (state, names_effects) = poll(&codec, &state, RequestPurpose::StationNames, hostile_names);
    let (_, controller_effects) = poll(
        &codec,
        &state,
        RequestPurpose::ControllerVariables,
        hostile_controller,
    );

    // Keys are built from a fixed segment plus a parsed index, never from a device string.
    for effect in names_effects.iter().chain(controller_effects.iter()) {
        match effect {
            IrrigationEffect::MountThing { key, .. } | IrrigationEffect::EmitFact { key, .. } => {
                assert!(
                    key.as_str() == "controller" || parse_zone_key(key).is_ok(),
                    "unexpected key {}",
                    key.as_str()
                );
            }
            _ => {}
        }
    }

    // Device text is sanitized before it reaches a payload.
    let zone = fact(&names_effects, "zones/0").expect("a zone fact");
    let name = zone["zone_name"].as_str().expect("a sanitized name");
    assert!(!name.contains('\n') && !name.contains('\r'));
    let controller = fact(&controller_effects, "controller").expect("a controller fact");
    let device = controller["device_name"]
        .as_str()
        .expect("a sanitized name");
    assert!(!device.contains('\n') && !device.contains('\r'));

    // A command still builds a target from literals and numbers only.
    let (state, _) = full_poll(&codec);
    let (_, effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: key("zones/1"),
            schema: schema(VALVE_SCHEMA_TAG),
            payload: json!({ "active": true, "set_duration_secs": 60 }),
        },
    );
    let plan = plan_of(&effects).expect("a request plan");
    assert_eq!(plan.request.target(), "/cm?sid=1&en=1&t=60");
    assert!(
        is_safe_target(&plan.request.target()),
        "the target alphabet must stay narrow"
    );
}

#[test]
fn a_zone_index_beyond_the_bound_is_never_projected() {
    let codec = IrrigationCodec::new();
    let long = format!(
        "{{\"sn\":[{}],\"nstations\":500}}",
        vec!["1"; 500].join(",")
    );
    let (state, effects) = poll(
        &codec,
        &IrrigationState::default(),
        RequestPurpose::StationStatus,
        &long,
    );
    assert_eq!(state.zones.len(), MAX_STATIONS);
    assert!(state.zones.contains_key(&MAX_STATION_INDEX));
    assert!(!state.zones.contains_key(&(MAX_STATION_INDEX + 1)));
    assert!(effects.iter().all(|effect| match effect {
        IrrigationEffect::MountThing { key, .. } | IrrigationEffect::EmitFact { key, .. } =>
            key.as_str() == "controller" || parse_zone_key(key).is_ok(),
        _ => true,
    }));
}

#[test]
fn a_run_above_the_cap_is_clamped_and_diagnosed() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);
    let (_, effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: key("zones/1"),
            schema: schema(VALVE_SCHEMA_TAG),
            payload: json!({ "active": true, "set_duration_secs": 86_400 }),
        },
    );
    let plan = plan_of(&effects).expect("a request plan");
    assert_eq!(
        plan.request.target(),
        format!("/cm?sid=1&en=1&t={DEFAULT_MAX_RUN_SECS}")
    );
    assert!(effects.iter().any(|effect| matches!(
        effect,
        IrrigationEffect::Diagnostic {
            code: "duration_capped",
            ..
        }
    )));
}

#[test]
fn a_configured_cap_cannot_exceed_the_hard_ceiling() {
    let codec = IrrigationCodec::new().with_max_run_secs(u32::MAX);
    assert_eq!(codec.max_run_secs(), HARD_MAX_RUN_SECS);
    let (state, _) = full_poll(&codec);
    let (_, effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: key("zones/1"),
            schema: schema(VALVE_SCHEMA_TAG),
            payload: json!({ "active": true, "set_duration_secs": u32::MAX }),
        },
    );
    let plan = plan_of(&effects).expect("a request plan");
    assert_eq!(
        plan.request.target(),
        format!("/cm?sid=1&en=1&t={HARD_MAX_RUN_SECS}")
    );
}

#[test]
fn a_request_without_a_duration_runs_for_the_bounded_default() {
    let codec = IrrigationCodec::new().with_max_run_secs(900);
    let (state, _) = full_poll(&codec);
    let (_, effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: key("zones/2"),
            schema: schema(VALVE_REQUEST_SCHEMA_TAG),
            payload: json!({ "active": true }),
        },
    );
    let plan = plan_of(&effects).expect("a request plan");
    assert_eq!(plan.request.target(), "/cm?sid=2&en=1&t=600");
    assert_eq!(codec.default_run_secs(), DEFAULT_RUN_SECS);
}

#[test]
fn a_duration_only_write_arms_the_run_and_never_opens_a_valve() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);
    let (next, effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: key("zones/1"),
            schema: schema(VALVE_REQUEST_SCHEMA_TAG),
            payload: json!({ "set_duration": 900 }),
        },
    );
    assert!(
        plan_of(&effects).is_none(),
        "no request may reach the controller"
    );
    assert_eq!(
        next.zones.get(&1).and_then(|zone| zone.set_duration_secs),
        Some(900)
    );
    let responded = effects.iter().any(|effect| {
        matches!(effect, IrrigationEffect::Respond { schema, payload, .. }
            if schema.as_str() == VALVE_SCHEMA_TAG
                && payload["set_duration_secs"] == json!(900)
                && payload["in_use"] == json!(false))
    });
    assert!(
        responded,
        "the answer must report the armed duration and a closed valve"
    );
}

#[test]
fn the_homekit_bridge_field_names_are_accepted() {
    let max = DEFAULT_MAX_RUN_SECS;
    assert_eq!(
        parse_valve_payload(&json!({ "active": true, "set_duration": 60 }), max, 600),
        Ok(ValveCommand::Open {
            secs: 60,
            capped: false
        })
    );
    assert_eq!(
        parse_valve_payload(&json!({ "system_active": 1, "duration": 60 }), max, 600),
        Ok(ValveCommand::Open {
            secs: 60,
            capped: false
        })
    );
    assert_eq!(
        parse_valve_payload(&json!({ "on": false }), max, 600),
        Ok(ValveCommand::Close)
    );
}

#[test]
fn an_acknowledged_open_projects_the_zone_and_answers_under_valve_1() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);
    let (_, effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: key("zones/1"),
            schema: schema(VALVE_SCHEMA_TAG),
            payload: json!({ "active": true, "set_duration_secs": 300 }),
        },
    );
    let plan = plan_of(&effects).expect("a request plan");

    let (next, reply) = codec.reduce(
        &state,
        IrrigationInput::CommandReply {
            plan,
            body: br#"{"result":1}"#.to_vec(),
        },
    );
    let zone = next.zones.get(&1).expect("the zone");
    assert_eq!(zone.open, Some(true));
    assert_eq!(zone.remaining_secs, Some(300));
    assert_eq!(zone.set_duration_secs, Some(300));

    let response = reply
        .iter()
        .find_map(|effect| match effect {
            IrrigationEffect::Respond {
                schema, payload, ..
            } => Some((schema.as_str().to_string(), payload.clone())),
            _ => None,
        })
        .expect("a response");
    assert_eq!(response.0, VALVE_SCHEMA_TAG);
    assert_eq!(response.1["in_use"], json!(true));
    assert_eq!(response.1["remaining_duration_secs"], json!(300));
}

#[test]
fn a_controller_refusal_becomes_a_stable_rejection_code() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);
    let (_, effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: key("zones/1"),
            schema: schema(VALVE_SCHEMA_TAG),
            payload: json!({ "active": true }),
        },
    );
    let plan = plan_of(&effects).expect("a request plan");

    for (body, expected) in [
        (r#"{"result":2}"#, "device_unauthorized"),
        (r#"{"result":17}"#, "device_rejected"),
        (r#"{"result":48}"#, "device_rejected"),
    ] {
        let (next, reply) = codec.reduce(
            &state,
            IrrigationInput::CommandReply {
                plan: plan.clone(),
                body: body.as_bytes().to_vec(),
            },
        );
        assert_eq!(next, state, "a refusal must not change state");
        let (code, message) = rejection(&reply).expect("a rejection");
        assert_eq!(code, expected);
        assert!(!message.is_empty());
    }
}

#[test]
fn stop_all_and_rain_delay_are_encoded_and_projected() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);

    let (_, stop_effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: controller_key(),
            schema: schema(IRRIGATION_CONTROL_SCHEMA_TAG),
            payload: json!({ "action": "stop_all" }),
        },
    );
    let stop = plan_of(&stop_effects).expect("a request plan");
    assert_eq!(stop.request.target(), "/cv?rsn=1");
    assert!(matches!(
        stop.patch,
        CommandPatch::Controller { stop_all: true, .. }
    ));

    let (next, reply) = codec.reduce(
        &state,
        IrrigationInput::CommandReply {
            plan: stop,
            body: br#"{"result":1}"#.to_vec(),
        },
    );
    assert!(next.zones.values().all(|zone| zone.open == Some(false)));
    assert!(next.zones.values().all(|zone| zone.queued == Some(false)));
    assert!(reply.iter().any(|effect| matches!(
        effect,
        IrrigationEffect::Respond { schema, .. } if schema.as_str() == IRRIGATION_CONTROL_SCHEMA_TAG
    )));

    let (_, delay_effects) = codec.reduce(
        &state,
        IrrigationInput::Command {
            key: controller_key(),
            schema: schema(IRRIGATION_CONTROL_SCHEMA_TAG),
            payload: json!({ "action": "rain_delay", "hours": 24 }),
        },
    );
    let delay = plan_of(&delay_effects).expect("a request plan");
    assert_eq!(delay.request.target(), "/cv?rd=24");
}

#[test]
fn a_control_action_the_adapter_does_not_implement_is_refused() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);
    for payload in [
        json!({ "action": "reboot" }),
        json!({ "action": "rain_delay" }),
        json!({ "action": "rain_delay", "hours": -1 }),
        json!({}),
    ] {
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: controller_key(),
                schema: schema(IRRIGATION_CONTROL_SCHEMA_TAG),
                payload,
            },
        );
        let (code, _) = rejection(&effects).expect("a rejection");
        assert_eq!(code, "invalid_payload");
        assert!(plan_of(&effects).is_none());
    }
}

#[test]
fn a_fact_the_host_could_not_publish_is_published_again() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);
    let (after, effects) = codec.reduce(
        &state,
        IrrigationInput::EmitFailed {
            key: key("zones/3"),
            schema: schema(VALVE_SCHEMA_TAG),
        },
    );
    assert!(effects.iter().any(|effect| matches!(
        effect,
        IrrigationEffect::Diagnostic {
            code: "fact_not_published",
            ..
        }
    )));
    let (_, again) = poll(
        &codec,
        &after,
        RequestPurpose::StationStatus,
        STATION_STATUS,
    );
    assert!(fact(&again, "zones/3").is_some());
}

#[test]
fn a_thing_the_host_could_not_mount_is_offered_again() {
    let codec = IrrigationCodec::new();
    let (state, _) = full_poll(&codec);
    let (after, _) = codec.reduce(
        &state,
        IrrigationInput::MountFailed {
            key: key("zones/4"),
        },
    );
    let (_, again) = poll(
        &codec,
        &after,
        RequestPurpose::StationStatus,
        STATION_STATUS,
    );
    assert!(again.iter().any(|effect| matches!(
        effect,
        IrrigationEffect::MountThing { key, .. } if key.as_str() == "zones/4"
    )));
}

#[test]
fn poll_requests_cover_the_two_fast_documents_and_the_slow_refresh() {
    let codec = IrrigationCodec::new();
    assert_eq!(
        targets(&codec.poll_requests(&IrrigationState::default())),
        vec!["/js", "/jc", "/jn", "/jo"]
    );
    let (state, _) = full_poll(&codec);
    assert_eq!(
        targets(&codec.poll_requests(&state)),
        vec!["/js", "/jc"],
        "names and options are refreshed on a slower cadence"
    );
}

#[test]
fn a_password_is_only_ever_appended_as_a_lowercase_md5_digest() {
    let request = totem_adapter_irrigation::station_status_request();
    let digest = md5_hex(b"sprinkler");
    assert_eq!(digest, "e0ff85143dfa717536cbb668cc8f8e8b");
    assert!(is_md5_hex(&digest));
    assert_eq!(
        request.target_with_password(&digest).unwrap(),
        "/js?pw=e0ff85143dfa717536cbb668cc8f8e8b"
    );
    for bad in ["sprinkler", "E0FF85143DFA717536CBB668CC8F8E8B", "abc", ""] {
        assert!(request.target_with_password(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_probe_confirms_a_controller_and_refuses_anything_else() {
    let probed = parse_probe_response(CONTROLLER.as_bytes()).expect("a controller");
    assert_eq!(probed.device_name.as_deref(), Some("Garden"));
    assert_eq!(probed.board_count, Some(1));
    assert_eq!(probed.implied_station_count, Some(8));
    assert_eq!(probed.rain_delay, Some(true));

    let document: Value = serde_json::from_str(CONTROLLER).unwrap();
    assert!(looks_like_opensprinkler(&document));
    assert!(parse_probe_response(br#"{"result":2}"#).is_err());
    assert!(parse_probe_response(br#"{"lights":[]}"#).is_err());
}

#[test]
fn the_payload_builders_are_total_and_omit_what_is_unknown() {
    assert!(valve_payload(&totem_adapter_irrigation::ZoneState::default()).is_none());
    let controller = controller_payload(&totem_adapter_irrigation::ControllerState::default());
    assert_eq!(controller["zones_running"], json!(0));
    assert_eq!(controller["zones_queued"], json!(0));
    for field in [
        "enabled",
        "rain_delay",
        "rain_sensor",
        "water_level_pct",
        "device_name",
    ] {
        assert!(
            controller.get(field).is_none(),
            "{field} must be absent while unknown"
        );
    }
}

#[test]
fn every_actuatable_tag_is_classified_critical() {
    for tag in [
        VALVE_SCHEMA_TAG,
        VALVE_REQUEST_SCHEMA_TAG,
        IRRIGATION_CONTROL_SCHEMA_TAG,
    ] {
        assert!(is_critical_schema_tag(tag), "{tag}");
    }
    assert!(!is_critical_schema_tag(IRRIGATION_STATUS_SCHEMA_TAG));
}

#[test]
fn zone_keys_round_trip() {
    for index in [0u32, 1, 7, MAX_STATION_INDEX] {
        let built = zone_key(index).expect("a valid zone key");
        assert_eq!(built.as_str(), format!("zones/{index}"));
        assert_eq!(parse_zone_key(&built).expect("a parsed index"), index);
    }
    assert!(zone_key(MAX_STATION_INDEX + 1).is_err());
    assert!(parse_zone_key(&key("zones/01")).is_err());
    assert!(parse_zone_key(&key("zones/1/extra")).is_err());
    assert!(parse_zone_key(&key("valves/1")).is_err());
}
