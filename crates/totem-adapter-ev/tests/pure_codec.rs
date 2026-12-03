//! Pure-codec tests for `totem-adapter-ev`, exercised through the public API.
//!
//! Nothing here opens a socket, reads a clock or spawns a task: every test feeds recorded charger
//! traffic into [`EvCodec::reduce`] and asserts on the values that come out. That is the property
//! the pure core exists for, so it is asserted directly: a recorded exchange replays to exactly the
//! same state and the same effects, in the same order.

use serde_json::{json, Value};
use totem_adapter_ev::codec::{
    self, ChargerState, ConnectorState, EvCodec, EvEffect, EvInput, EvState, EvTransport, Limit,
    OcppOutcome, WirePurpose,
};
use totem_adapter_ev::ocpp::{self, OcppFrame};
use totem_adapter_ev::openevse::{self, EvseState};
use totem_adapter_ev::{discovery, ws};
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};

const NOW: &str = "2026-01-15T10:30:00Z";

fn ocpp() -> EvCodec {
    EvCodec::new(EvTransport::Ocpp16j).with_id_tag("totem")
}

fn openevse() -> EvCodec {
    EvCodec::new(EvTransport::OpenEvse)
}

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("a valid key")
}

fn schema(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("a valid schema tag")
}

fn call(id: &str, action: &str, payload: Value) -> EvInput {
    EvInput::OcppMessage {
        text: ocpp::encode_frame(&ocpp::call(id, action, payload)),
        now: NOW.to_string(),
    }
}

fn opened(codec: &EvCodec) -> EvState {
    let (state, _) = codec.reduce(
        &EvState::default(),
        EvInput::OcppSessionOpened {
            charge_point_id: "CP-001".to_string(),
        },
    );
    state
}

fn facts(effects: &[EvEffect], tag: &str) -> Vec<Value> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            EvEffect::EmitFact {
                schema, payload, ..
            } if schema.as_str() == tag => Some(payload.clone()),
            _ => None,
        })
        .collect()
}

fn fact_keys(effects: &[EvEffect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            EvEffect::EmitFact { key, schema, .. } => {
                Some(format!("{}|{}", key.as_str(), schema.as_str()))
            }
            _ => None,
        })
        .collect()
}

fn frames(effects: &[EvEffect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            EvEffect::SendOcppFrame { text } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

fn rejections(effects: &[EvEffect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            EvEffect::Rejected { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect()
}

fn diagnostics(effects: &[EvEffect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            EvEffect::Diagnostic { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect()
}

/// One full charge-point session, as recorded traffic.
fn session_script() -> Vec<EvInput> {
    vec![
        call(
            "1",
            ocpp::BOOT_NOTIFICATION,
            json!({ "chargePointVendor": "VendorX", "chargePointModel": "SingleSocket", "firmwareVersion": "1.2.3" }),
        ),
        call("2", ocpp::HEARTBEAT, json!({})),
        call(
            "3",
            ocpp::STATUS_NOTIFICATION,
            json!({ "connectorId": 1, "errorCode": "NoError", "status": "Preparing" }),
        ),
        call(
            "4",
            ocpp::START_TRANSACTION,
            json!({ "connectorId": 1, "idTag": "ABC12345", "meterStart": 15_000, "timestamp": NOW }),
        ),
        call(
            "5",
            ocpp::METER_VALUES,
            json!({
                "connectorId": 1,
                "transactionId": 1,
                "meterValue": [{
                    "timestamp": NOW,
                    "sampledValue": [
                        { "value": "16250", "measurand": ocpp::MEASURAND_ENERGY_REGISTER, "unit": "Wh" },
                        { "value": "16", "measurand": ocpp::MEASURAND_CURRENT, "unit": "A" },
                        { "value": "230", "measurand": ocpp::MEASURAND_VOLTAGE, "unit": "V" }
                    ]
                }]
            }),
        ),
        call(
            "6",
            ocpp::STATUS_NOTIFICATION,
            json!({ "connectorId": 1, "errorCode": "NoError", "status": "Charging" }),
        ),
    ]
}

fn replay(codec: &EvCodec, state: &EvState, script: &[EvInput]) -> (EvState, Vec<EvEffect>) {
    let mut state = state.clone();
    let mut effects = Vec::new();
    for input in script {
        let (next, produced) = codec.reduce(&state, input.clone());
        state = next;
        effects.extend(produced);
    }
    (state, effects)
}

#[test]
fn a_recorded_session_replays_to_identical_state_and_effects() {
    let codec = ocpp();
    let start = opened(&codec);
    let (state_a, effects_a) = replay(&codec, &start, &session_script());
    let (state_b, effects_b) = replay(&codec, &start, &session_script());

    assert_eq!(
        state_a, state_b,
        "the same traffic must reduce to the same state"
    );
    assert_eq!(
        effects_a, effects_b,
        "the same traffic must produce the same effects, in the same order"
    );
}

#[test]
fn a_full_session_mounts_once_and_publishes_every_surface() {
    let codec = ocpp();
    let (state, effects) = replay(&codec, &opened(&codec), &session_script());

    let mut mounts: Vec<&str> = effects
        .iter()
        .filter_map(|effect| match effect {
            EvEffect::MountThing { key, .. } => Some(key.as_str()),
            _ => None,
        })
        .collect();
    mounts.sort_unstable();
    assert_eq!(
        mounts,
        vec!["charger/1", "charger/1/energy", "charger/1/power"],
        "every thing is mounted exactly once"
    );

    let keys = fact_keys(&effects);
    assert!(keys.contains(&"charger/1|ev_charger@1".to_string()));
    assert!(keys.contains(&"charger/1|switch@1".to_string()));
    assert!(keys.contains(&"charger/1/power|power@1".to_string()));
    assert!(keys.contains(&"charger/1/energy|energy@1".to_string()));

    let connector = &state.connectors[&1];
    assert_eq!(connector.state, Some(ChargerState::Charging));
    assert_eq!(connector.transaction_active, Some(true));
    assert_eq!(connector.current_amps, Some(16.0));
    assert_eq!(connector.total_kwh, Some(16.25));
    assert_eq!(connector.power_watts, Some(3680.0));

    // Every charge-point message was answered, and nothing was refused.
    assert_eq!(frames(&effects).len(), 6);
    assert!(rejections(&effects).is_empty());
}

#[test]
fn the_ocpp_answers_are_well_formed_and_carry_the_supplied_time() {
    let codec = ocpp();
    let (_, effects) = replay(&codec, &opened(&codec), &session_script());
    for text in frames(&effects) {
        let frame = ocpp::parse_frame(&text).expect("every answer must be a valid OCPP-J frame");
        match frame {
            OcppFrame::CallResult { id, payload } => {
                assert!(!id.is_empty());
                assert!(payload.is_object(), "a confirmation payload is an object");
            }
            other => panic!("a charge-point CALL is answered with a CALLRESULT, got {other:?}"),
        }
    }
    assert!(frames(&effects)[0].contains(NOW));
}

#[test]
fn an_unchanged_status_notification_emits_nothing() {
    let codec = ocpp();
    let state = opened(&codec);
    let input = call(
        "1",
        ocpp::STATUS_NOTIFICATION,
        json!({ "connectorId": 1, "errorCode": "NoError", "status": "Available" }),
    );
    let (state, first) = codec.reduce(&state, input.clone());
    let (_, second) = codec.reduce(&state, input);
    assert!(!facts(&first, codec::EV_CHARGER_SCHEMA_TAG).is_empty());
    assert!(
        facts(&second, codec::EV_CHARGER_SCHEMA_TAG).is_empty(),
        "an unchanged status must not re-emit"
    );
}

#[test]
fn a_command_and_its_answer_are_correlated_by_message_id() {
    let codec = ocpp();
    let state = opened(&codec);
    let (state, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::SWITCH_SCHEMA_TAG),
            payload: json!({ "on": true }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendOcppCall { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("a call plan");
    assert_eq!(state.pending.len(), 1);
    assert!(state.pending.contains_key(&plan.id));

    let (state, effects) = codec.reduce(
        &state,
        EvInput::OcppCommandResult {
            id: plan.id.clone(),
            outcome: OcppOutcome::Result(json!({ "status": "Accepted" })),
        },
    );
    assert!(state.pending.is_empty());
    assert!(effects.iter().any(|effect| matches!(
        effect,
        EvEffect::Respond { schema, payload, .. }
            if schema.as_str() == codec::SWITCH_SCHEMA_TAG && payload == &json!({ "on": true })
    )));
}

#[test]
fn a_second_answer_to_the_same_call_is_reported_not_applied_twice() {
    let codec = ocpp();
    let state = opened(&codec);
    let (state, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::SWITCH_SCHEMA_TAG),
            payload: json!({ "on": true }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendOcppCall { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("a call plan");

    let (state, _) = codec.reduce(
        &state,
        EvInput::OcppCommandResult {
            id: plan.id.clone(),
            outcome: OcppOutcome::Result(json!({ "status": "Accepted" })),
        },
    );
    let (_, effects) = codec.reduce(
        &state,
        EvInput::OcppCommandResult {
            id: plan.id,
            outcome: OcppOutcome::Result(json!({ "status": "Accepted" })),
        },
    );
    assert_eq!(
        diagnostics(&effects),
        vec!["unknown_command_result".to_string()]
    );
}

#[test]
fn an_accepted_remote_start_never_claims_the_connector_is_charging() {
    let codec = ocpp();
    let state = opened(&codec);
    let (state, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::SWITCH_SCHEMA_TAG),
            payload: json!({ "on": true }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendOcppCall { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("a call plan");
    let (state, effects) = codec.reduce(
        &state,
        EvInput::OcppCommandResult {
            id: plan.id,
            outcome: OcppOutcome::Result(json!({ "status": "Accepted" })),
        },
    );

    assert_eq!(state.connectors[&1].state, None);
    assert_eq!(state.connectors[&1].enabled, Some(true));
    for payload in facts(&effects, codec::EV_CHARGER_SCHEMA_TAG) {
        assert_ne!(
            payload["state"],
            json!("charging"),
            "only a charge-point message may claim charging"
        );
    }
}

#[test]
fn a_limit_is_installed_as_a_relative_single_period_profile() {
    let codec = ocpp().with_amp_bounds(6, 32);
    let state = opened(&codec);
    let (_, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::EV_CHARGER_SCHEMA_TAG),
            payload: json!({ "max_amps": 16 }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendOcppCall { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("a call plan");
    let frame = ocpp::parse_frame(&plan.text).expect("a valid frame");
    let OcppFrame::Call {
        action, payload, ..
    } = frame
    else {
        panic!("a limit is installed with a CALL");
    };
    assert_eq!(action, ocpp::SET_CHARGING_PROFILE);
    assert_eq!(payload["connectorId"], json!(1));
    let profile = &payload["csChargingProfiles"];
    assert_eq!(
        profile["chargingProfileId"],
        json!(codec::PROFILE_ID_BASE + 1)
    );
    assert_eq!(profile["chargingProfileKind"], json!("Relative"));
    assert_eq!(profile["chargingProfilePurpose"], json!("TxDefaultProfile"));
    assert!(profile["chargingSchedule"].get("startSchedule").is_none());
    let periods = profile["chargingSchedule"]["chargingSchedulePeriod"]
        .as_array()
        .expect("a period array");
    assert_eq!(periods.len(), 1);
    assert_eq!(periods[0]["startPeriod"], json!(0));
    assert_eq!(periods[0]["limit"], json!(16.0));
}

#[test]
fn a_running_transaction_gets_a_tx_profile_with_its_transaction_id() {
    let codec = ocpp().with_amp_bounds(6, 32);
    let (state, _) = replay(&codec, &opened(&codec), &session_script());
    let transaction_id = state.connectors[&1].transaction_id.expect("a transaction");
    let (_, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::EV_CHARGER_SCHEMA_TAG),
            payload: json!({ "max_amps": 10 }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendOcppCall { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("a call plan");
    let OcppFrame::Call { payload, .. } = ocpp::parse_frame(&plan.text).expect("a valid frame")
    else {
        panic!("a limit is installed with a CALL");
    };
    assert_eq!(
        payload["csChargingProfiles"]["chargingProfilePurpose"],
        json!("TxProfile")
    );
    assert_eq!(
        payload["csChargingProfiles"]["transactionId"],
        json!(transaction_id)
    );
}

#[test]
fn a_remote_start_carries_the_installed_limit_without_a_transaction_id() {
    let codec = ocpp().with_amp_bounds(6, 32);
    let state = opened(&codec);
    let (state, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::EV_CHARGER_SCHEMA_TAG),
            payload: json!({ "max_amps": 12 }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendOcppCall { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("a call plan");
    let (state, _) = codec.reduce(
        &state,
        EvInput::OcppCommandResult {
            id: plan.id,
            outcome: OcppOutcome::Result(json!({ "status": "Accepted" })),
        },
    );

    let (_, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::SWITCH_SCHEMA_TAG),
            payload: json!({ "on": true }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendOcppCall { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("a call plan");
    let OcppFrame::Call { payload, .. } = ocpp::parse_frame(&plan.text).expect("a valid frame")
    else {
        panic!("a remote start is a CALL");
    };
    assert_eq!(payload["idTag"], json!("totem"));
    let profile = &payload["chargingProfile"];
    assert_eq!(profile["chargingProfilePurpose"], json!("TxProfile"));
    assert_eq!(
        profile["chargingSchedule"]["chargingSchedulePeriod"][0]["limit"],
        json!(12.0)
    );
    assert!(
        profile.get("transactionId").is_none(),
        "a profile inside RemoteStartTransaction must not name a transaction"
    );
}

#[test]
fn the_limit_envelope_is_the_same_on_both_transports() {
    for codec in [
        ocpp().with_amp_bounds(6, 32),
        openevse().with_amp_bounds(6, 32),
    ] {
        let state = if codec.transport() == EvTransport::Ocpp16j {
            opened(&codec)
        } else {
            EvState::default()
        };
        for payload in [
            json!({ "max_amps": 5 }),
            json!({ "max_amps": 33 }),
            json!({ "limit_watts": 10.0 }),
            json!({}),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                EvInput::Command {
                    key: key("charger/1"),
                    schema: schema(codec::EV_CHARGER_SCHEMA_TAG),
                    payload: payload.clone(),
                },
            );
            assert!(
                !rejections(&effects).is_empty(),
                "{:?} must refuse {payload}",
                codec.transport()
            );
            assert!(
                !effects.iter().any(|effect| matches!(
                    effect,
                    EvEffect::SendOcppCall { .. } | EvEffect::SendHttp { .. }
                )),
                "a refused limit must never reach the wire"
            );
        }
    }
}

#[test]
fn an_openevse_poll_and_its_command_reply_reduce_to_the_same_thing_every_time() {
    let codec = openevse();
    let body = br#"{"state":3,"status":"active","vehicle":1,"amp":16000,"voltage":230,
        "max_current":32,"session_energy":25034,"total_energy":998,"power":3686}"#
        .to_vec();
    let input = EvInput::OpenEvseStatus { body };

    let (first_state, first_effects) = codec.reduce(&EvState::default(), input.clone());
    let (second_state, second_effects) = codec.reduce(&EvState::default(), input);
    assert_eq!(first_state, second_state);
    assert_eq!(first_effects, second_effects);

    let payload = &facts(&first_effects, codec::EV_CHARGER_SCHEMA_TAG)[0];
    assert_eq!(payload["state"], json!("charging"));
    assert_eq!(payload["current_amps"], json!(16.0));
    assert_eq!(payload["max_amps"], json!(32));
    assert_eq!(payload["session_kwh"], json!(25.034));
    assert_eq!(payload["vehicle_connected"], json!(true));
    assert_eq!(payload["raw_status"], json!("charging"));
}

#[test]
fn an_openevse_limit_survives_a_poll_that_reports_no_limit() {
    let codec = openevse().with_amp_bounds(6, 32);
    let (state, effects) = codec.reduce(
        &EvState::default(),
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::EV_CHARGER_SCHEMA_TAG),
            payload: json!({ "max_amps": 16 }),
        },
    );
    let plan = effects
        .iter()
        .find_map(|effect| match effect {
            EvEffect::SendHttp { plan } => Some(plan.clone()),
            _ => None,
        })
        .expect("an http plan");
    assert_eq!(plan.purpose, WirePurpose::SetLimit);

    let (state, _) = codec.reduce(
        &state,
        EvInput::OpenEvseReply {
            plan,
            status: 200,
            body: br#"{"cmd":"$SC 16","ret":"$OK"}"#.to_vec(),
        },
    );
    assert_eq!(
        state.connectors[&1].limit,
        Some(Limit {
            value: 16.0,
            unit: ocpp::RateUnit::Amps
        })
    );

    // A later poll reports the charger's own maximum but says nothing about the limit, so the
    // commanded limit stays in the payload.
    let (_, effects) = codec.reduce(
        &state,
        EvInput::OpenEvseStatus {
            body: br#"{"state":2,"max_current":32}"#.to_vec(),
        },
    );
    let payload = &facts(&effects, codec::EV_CHARGER_SCHEMA_TAG)[0];
    assert_eq!(payload["limit_amps"], json!(16.0));
    assert_eq!(payload["max_amps"], json!(32));
}

#[test]
fn openevse_energy_spellings_are_read_in_their_documented_units() {
    let modern =
        openevse::parse_status(br#"{"state":3,"session_energy":25034,"total_energy":998}"#)
            .unwrap();
    assert_eq!(modern.session_kwh, Some(25.034));
    assert_eq!(modern.total_kwh, Some(998.0));

    let legacy =
        openevse::parse_status(br#"{"state":3,"wattsec":3600000,"watthour":2500}"#).unwrap();
    assert_eq!(legacy.session_kwh, Some(1.0));
    assert_eq!(legacy.total_kwh, Some(2.5));

    let current = openevse::parse_status(br#"{"state":3,"amp":16000,"voltage":230}"#).unwrap();
    assert_eq!(current.charge_current_amps, Some(16.0));
    assert_eq!(current.state, EvseState::Charging);
}

#[test]
fn payload_builders_produce_the_documented_shapes() {
    let connector = ConnectorState {
        state: Some(ChargerState::Charging),
        current_amps: Some(16.0),
        max_amps: Some(32),
        session_kwh: Some(12.3456),
        limit: Some(Limit {
            value: 16.0,
            unit: ocpp::RateUnit::Amps,
        }),
        vehicle_connected: Some(true),
        transaction_active: Some(true),
        raw_status: Some("Charging".to_string()),
        ..ConnectorState::default()
    };
    let payload = codec::ev_charger_payload(&connector);
    assert_eq!(payload["state"], json!("charging"));
    assert_eq!(payload["current_amps"], json!(16.0));
    assert_eq!(payload["max_amps"], json!(32));
    assert_eq!(payload["session_kwh"], json!(12.346));
    assert_eq!(payload["limit_amps"], json!(16.0));
    assert!(payload.get("limit_watts").is_none());

    let power = codec::power_payload(3680.0, Some(230.0));
    assert_eq!(power["watts"], json!(3680.0));
    assert_eq!(power["volts"], json!(230.0));
    assert_eq!(power["role"], json!(codec::ENERGY_ROLE));

    let energy = codec::energy_payload(1.5);
    assert_eq!(energy["kwh"], json!(1.5));
    assert_eq!(energy["cumulative"], json!(true));
    assert_eq!(energy["role"], json!(codec::ENERGY_ROLE));
}

#[test]
fn keys_round_trip_and_refuse_anything_else() {
    for id in 1..=codec::MAX_CONNECTOR_ID {
        let connector = codec::connector_key(id).unwrap();
        assert_eq!(connector.as_str(), format!("charger/{id}"));
        assert_eq!(codec::parse_connector_key(&connector).unwrap(), id);
        assert_eq!(
            codec::power_key(id).unwrap().as_str(),
            format!("charger/{id}/power")
        );
        assert_eq!(
            codec::energy_key(id).unwrap().as_str(),
            format!("charger/{id}/energy")
        );
    }
    assert!(codec::connector_key(0).is_err());
    assert!(codec::connector_key(codec::MAX_CONNECTOR_ID + 1).is_err());
    for bad in [
        "charger/0",
        "charger/01",
        "charger/x",
        "charger/1/power",
        "outlet/1",
        "charger",
    ] {
        assert!(
            codec::parse_connector_key(&key(bad)).is_err(),
            "{bad} must not be a connector key"
        );
    }
}

#[test]
fn a_websocket_handshake_and_frame_survive_a_round_trip() {
    let raw = b"GET /CP-001 HTTP/1.1\r\nHost: 192.168.1.10:8000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ocpp1.6\r\n\r\n";
    let upgrade = ws::parse_upgrade_request(raw).expect("a valid handshake");
    assert_eq!(upgrade.identity, "CP-001");
    assert_eq!(upgrade.protocol.as_deref(), Some("ocpp1.6"));

    let response = String::from_utf8(ws::handshake_response(&upgrade).unwrap()).unwrap();
    assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // A client frame is masked; the server's answer is not.
    let client = ws::encode_frame(
        &ws::Frame::text("[2,\"1\",\"Heartbeat\",{}]"),
        Some([1, 2, 3, 4]),
    )
    .unwrap();
    let (decoded, consumed) = ws::decode_frame(&client).unwrap().expect("a frame");
    assert_eq!(consumed, client.len());
    assert_eq!(decoded.as_text().unwrap(), "[2,\"1\",\"Heartbeat\",{}]");

    let server = ws::encode_frame(&ws::Frame::text("[3,\"1\",{}]"), None).unwrap();
    let (decoded, _) = ws::decode_server_frame(&server).unwrap().expect("a frame");
    assert_eq!(decoded.as_text().unwrap(), "[3,\"1\",{}]");
}

#[test]
fn a_fragmented_ocpp_message_is_reassembled_before_it_reaches_the_codec() {
    let text = ocpp::encode_frame(&ocpp::call("1", ocpp::HEARTBEAT, json!({})));
    let (head, tail) = text.split_at(text.len() / 2);
    let mut assembler = ws::Assembler::new();
    let first = ws::Frame {
        fin: false,
        opcode: ws::Opcode::Text,
        payload: head.as_bytes().to_vec(),
    };
    let last = ws::Frame {
        fin: true,
        opcode: ws::Opcode::Continuation,
        payload: tail.as_bytes().to_vec(),
    };
    assert_eq!(assembler.push(first).unwrap(), None);
    let complete = assembler.push(last).unwrap().expect("a complete message");

    let codec = ocpp();
    let state = opened(&codec);
    let (_, effects) = codec.reduce(
        &state,
        EvInput::OcppMessage {
            text: complete.as_text().unwrap(),
            now: NOW.to_string(),
        },
    );
    assert_eq!(frames(&effects).len(), 1);
}

#[test]
fn discovery_rules_name_only_what_this_adapter_can_reach() {
    let rules: Value = serde_json::from_str(&discovery::catalog_rules_json()).unwrap();
    let rules = rules.as_array().expect("an array");
    assert_eq!(rules.len(), 2);
    for rule in rules {
        assert_eq!(rule["adapter_id"], json!(discovery::ADAPTER_ID));
        assert_eq!(rule["transport"], json!("mdns"));
        assert_eq!(rule["third_party"], json!(false));
    }
    assert_eq!(rules[0]["service_type"], json!("_openevse._tcp"));
    assert!(discovery::SSDP_SERVICE_TYPES.is_empty());
}

#[test]
fn a_charger_announcement_is_read_without_trusting_it() {
    let mut properties = std::collections::BTreeMap::new();
    properties.insert("id".to_string(), "246f28a6d220".to_string());
    properties.insert("type".to_string(), "openevse_huzzah32".to_string());
    properties.insert("version".to_string(), "4.1.1".to_string());
    let charger = discovery::parse_txt(&properties).unwrap();
    assert_eq!(charger.id, "246f28a6d220");

    properties.insert("id".to_string(), "a b".to_string());
    assert!(discovery::parse_txt(&properties).is_err());
}

#[test]
fn a_poll_request_exists_for_openevse_and_not_for_ocpp() {
    assert!(ocpp().poll_request().is_none());
    let plan = openevse().poll_request().expect("a poll plan");
    assert_eq!(plan.purpose, WirePurpose::Status);
    assert_eq!(plan.request.method, "GET");
    assert_eq!(plan.request.target, "/status");
}

#[test]
fn a_closed_session_fails_nothing_silently_and_clears_the_pending_map() {
    let codec = ocpp();
    let state = opened(&codec);
    let (state, _) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::EV_CHARGER_SCHEMA_TAG),
            payload: json!({ "max_amps": 16 }),
        },
    );
    assert_eq!(state.pending.len(), 1);

    let (state, effects) = codec.reduce(
        &state,
        EvInput::OcppSessionClosed {
            reason: "peer closed".to_string(),
        },
    );
    assert!(state.pending.is_empty());
    assert!(!state.session_open);
    assert_eq!(diagnostics(&effects), vec!["session_closed".to_string()]);

    // A command after the session ended is refused rather than queued.
    let (_, effects) = codec.reduce(
        &state,
        EvInput::Command {
            key: key("charger/1"),
            schema: schema(codec::SWITCH_SCHEMA_TAG),
            payload: json!({ "on": true }),
        },
    );
    assert_eq!(rejections(&effects), vec!["charger_offline".to_string()]);
}

#[test]
fn transport_failures_are_reported_as_diagnostics_not_state_changes() {
    let codec = openevse();
    let before = EvState::default();
    let (after, effects) = codec.reduce(
        &before,
        EvInput::TransportFailed {
            message: "connect to 192.168.0.20:80 timed out".to_string(),
        },
    );
    assert_eq!(
        after, before,
        "a transport failure must not change what is known"
    );
    assert_eq!(diagnostics(&effects), vec!["transport_failed".to_string()]);
}

#[test]
fn every_diagnostic_and_rejection_message_is_bounded_and_printable() {
    let codec = ocpp();
    let state = opened(&codec);
    let hostile = "x\u{1b}[31m\u{0}".repeat(400);
    let (_, effects) = codec.reduce(
        &state,
        EvInput::OcppMessage {
            text: format!("[2,\"{hostile}\",\"Heartbeat\",{{}}]"),
            now: NOW.to_string(),
        },
    );
    for effect in &effects {
        let message = match effect {
            EvEffect::Diagnostic { message, .. } | EvEffect::Rejected { message, .. } => message,
            _ => continue,
        };
        assert!(message.len() <= 200, "a message must stay bounded");
        assert!(
            !message.chars().any(char::is_control),
            "a message must not carry control bytes"
        );
    }
}
