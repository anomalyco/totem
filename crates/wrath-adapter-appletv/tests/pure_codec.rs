//! Pure-codec tests: the whole protocol surface, with no network, no clock and no credential.
//!
//! Every test here feeds values in and reads values out, which is the property the adapter's
//! design rests on: a recorded reply replays through the same functions a live device would feed,
//! and the same input always produces the same output.

use wrath_adapter_appletv::airplay::{
    parse_info, parse_scrub_response, parse_status, AirPlayError, AirPlayInfo, AirPlayRequest,
    ScrubPosition, INFO_PATH, RATE_PATH, SCRUB_PATH, STOP_PATH,
};
use wrath_adapter_appletv::bplist::{self, BplistError, Value};
use wrath_adapter_appletv::codec::{
    self, AppleTvCodec, AppleTvInput, AppleTvState, DeviceState, NowPlayingUpdate, PlanContext,
    PlannedCall, PowerState, RemoteCommand, MAX_DEVICES,
};
use wrath_adapter_appletv::companion::{
    CompanionError, CompanionFrame, CompanionMessage, RemoteKey, WireIds,
};
use wrath_adapter_appletv::discovery::{
    airplay_txt, device_id_from_txt, is_apple_tv, mdns_query, parse_txt_records, AIRPLAY_SERVICE,
    COMPANION_LINK_SERVICE, MDNS_SERVICE_TYPES, MEDIA_REMOTE_TV_SERVICE,
};
use wrath_adapter_appletv::endpoint::{self, EndpointError};
use wrath_adapter_appletv::frame::{self, FrameError};
use wrath_adapter_appletv::pairing::{PairingError, PairingHandle, PairingState};
use wrath_adapter_appletv::schema;
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, ThingDelta, ThingKey};

const DEVICE: &str = "AABBCCDDEEFF";
const SESSION: &str = "session-1";

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("test key")
}

fn ids() -> WireIds {
    WireIds::default()
}

fn plan() -> PlanContext {
    PlanContext::new(ids(), SESSION, 1)
}

fn paired_state() -> AppleTvState {
    let mut state = AppleTvState::default();
    state.devices.insert(
        DEVICE.to_owned(),
        DeviceState {
            id: DEVICE.to_owned(),
            paired: true,
            reachable: true,
            ..DeviceState::default()
        },
    );
    state
}

/// One `/info` reply, as a device would send it.
fn info_body() -> Vec<u8> {
    bplist::encode(&Value::dict([
        ("deviceID", Value::string(DEVICE)),
        ("model", Value::string("AppleTV6,2")),
        ("name", Value::string("Living Room")),
        ("features", Value::Integer(0x38F)),
        ("statusFlags", Value::Integer(0x204)),
        ("volume", Value::Real(0.5)),
        ("sourceVersion", Value::string("377.40.00")),
    ]))
    .expect("info body encodes")
}

#[test]
fn a_realistic_control_message_round_trips_through_every_codec() {
    let ids = ids();
    for message in [
        CompanionMessage::LaunchApp {
            bundle_id: "com.example.player".to_owned(),
        },
        CompanionMessage::RemoteKey {
            key: RemoteKey::PlayPause,
        },
        CompanionMessage::Power { on: true },
        CompanionMessage::NowPlaying {
            title: Some("Example Title".to_owned()),
            artist: Some("Example Artist".to_owned()),
            app: Some("Example App".to_owned()),
            state: Some("playing".to_owned()),
            volume: Some(0.25),
            muted: Some(false),
        },
        CompanionMessage::PairingState { paired: true },
        CompanionMessage::Ping,
    ] {
        let original = CompanionFrame::control(&ids, 9, message.clone());
        let bytes = original.encode(&ids).expect("frame encodes");

        // The frame header is one type byte and a 24-bit length.
        assert_eq!(bytes[0], ids.frame_type_control);
        let declared =
            (usize::from(bytes[1]) << 16) | (usize::from(bytes[2]) << 8) | usize::from(bytes[3]);
        assert_eq!(declared, bytes.len() - 4);

        let (frames, consumed) = companion_decode(&ids, &bytes);
        assert_eq!(consumed, bytes.len());
        assert_eq!(frames, vec![original], "{message:?}");
    }
}

/// Decodes a frame stream, panicking on anything unexpected.
fn companion_decode(ids: &WireIds, bytes: &[u8]) -> (Vec<CompanionFrame>, usize) {
    wrath_adapter_appletv::companion::decode_frames(ids, bytes).expect("stream decodes")
}

#[test]
fn a_stream_split_at_arbitrary_points_decodes_to_the_same_frames() {
    let ids = ids();
    let mut stream =
        CompanionFrame::control(&ids, 1, CompanionMessage::RemoteKey { key: RemoteKey::Up })
            .encode(&ids)
            .expect("first");
    stream.extend_from_slice(
        &CompanionFrame::control(&ids, 2, CompanionMessage::Power { on: false })
            .encode(&ids)
            .expect("second"),
    );

    let (whole, consumed) = companion_decode(&ids, &stream);
    assert_eq!(whole.len(), 2);
    assert_eq!(consumed, stream.len());

    // Feeding the same bytes in two chunks, keeping the tail, produces the same frames.
    let split = stream.len() / 2;
    let (mut collected, mut offset) = (Vec::new(), 0usize);
    let mut buffer: Vec<u8> = Vec::new();
    for chunk in [&stream[..split], &stream[split..]] {
        buffer.extend_from_slice(chunk);
        let (frames, used) = companion_decode(&ids, &buffer);
        collected.extend(frames);
        buffer.drain(..used);
        offset += used;
    }
    assert_eq!(collected, whole);
    assert_eq!(offset, stream.len());
    assert!(buffer.is_empty());
}

#[test]
fn a_hostile_frame_header_is_refused_before_any_allocation() {
    let ids = ids();
    let mut stream = CompanionFrame::control(&ids, 1, CompanionMessage::Ping)
        .encode(&ids)
        .expect("frame");
    stream.extend_from_slice(&[0x02, 0xFF, 0xFF, 0xFF]);
    assert!(matches!(
        frame::decode_frames(&stream),
        Err(FrameError::PayloadTooLarge { .. })
    ));

    let payload = bplist::encode(&Value::Integer(1)).expect("encodes");
    assert_eq!(
        frame::encode_frame(1, &vec![0u8; frame::MAX_FRAME_PAYLOAD + 1]),
        Err(FrameError::PayloadTooLarge {
            limit: frame::MAX_FRAME_PAYLOAD,
            declared: frame::MAX_FRAME_PAYLOAD + 1
        })
    );
    assert!(frame::encode_frame(1, &payload).is_ok());
}

#[test]
fn a_property_list_document_is_bounded_and_deterministic() {
    let document = Value::dict([
        ("_i", Value::string("appletv.now_playing")),
        ("_p", Value::dict([("title", Value::string("Café"))])),
    ]);
    let first = bplist::encode(&document).expect("encodes");
    let second = bplist::encode(&document).expect("encodes again");
    assert_eq!(first, second, "encoding is a function of the value");
    assert_eq!(bplist::decode(&first).expect("decodes"), document);

    assert!(matches!(
        bplist::decode(&vec![0u8; bplist::MAX_DOCUMENT_BYTES + 1]),
        Err(BplistError::DocumentTooLarge { .. })
    ));
    assert!(matches!(
        bplist::encode(&Value::array(
            (0..=bplist::MAX_CONTAINER_ITEMS).map(|index| Value::Integer(index as i64))
        )),
        Err(BplistError::TooManyItems { .. })
    ));
    assert_eq!(
        bplist::encode(&Value::Real(f64::NAN)),
        Err(BplistError::NonFiniteReal)
    );
}

#[test]
fn airplay_requests_are_values_a_shell_can_perform() {
    assert_eq!(
        AirPlayRequest::info(SESSION).expect("info").target,
        INFO_PATH
    );
    assert_eq!(
        AirPlayRequest::rate(SESSION, 1.0).expect("rate").target,
        format!("{RATE_PATH}?value=1")
    );
    assert_eq!(
        AirPlayRequest::scrub(SESSION, 30.0).expect("scrub").target,
        format!("{SCRUB_PATH}?position=30")
    );
    assert_eq!(
        AirPlayRequest::stop(SESSION).expect("stop").target,
        STOP_PATH
    );

    let play = AirPlayRequest::play(SESSION, "http://192.168.1.20/audio.flac", 0.0).expect("play");
    assert_eq!(
        String::from_utf8(play.body).expect("utf-8"),
        "Content-Location: http://192.168.1.20/audio.flac\nStart-Position: 0\n"
    );

    // Every refusal is a refusal before a socket is opened.
    assert_eq!(
        AirPlayRequest::rate(SESSION, 9.0),
        Err(AirPlayError::BadRate)
    );
    assert_eq!(
        AirPlayRequest::play(SESSION, "http://8.8.8.8/a", 0.0),
        Err(AirPlayError::BadUri)
    );
    assert_eq!(
        AirPlayRequest::info("bad session"),
        Err(AirPlayError::BadSession)
    );
    assert!(parse_status(200).is_ok());
    assert_eq!(parse_status(455), Err(AirPlayError::Status { status: 455 }));
}

#[test]
fn an_info_reply_becomes_a_media_player_fact() {
    let info = parse_info(&info_body()).expect("info parses");
    assert_eq!(info.device_id.as_deref(), Some(DEVICE));
    assert_eq!(info.model.as_deref(), Some("AppleTV6,2"));
    assert_eq!(info.volume, Some(0.5));

    let codec = AppleTvCodec::new();
    let (state, deltas) = codec.step(
        &AppleTvState::default(),
        codec::input_from_info(DEVICE, info),
    );
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].key().as_str(), "devices/AABBCCDDEEFF");

    let payload = match &deltas[0] {
        ThingDelta::Upsert { state, .. } => state.clone(),
        other => panic!("an upsert was expected, got {other:?}"),
    };
    assert_media_player_payload(&payload);
    assert_eq!(payload["state"], "idle");
    assert_eq!(payload["muted"], false);
    assert_eq!(payload["volume"], 0.5);
    assert_eq!(state.devices[DEVICE].model.as_deref(), Some("AppleTV6,2"));
}

/// Checks one payload against the state branch of the shared `media_player@1` schema.
fn assert_media_player_payload(payload: &serde_json::Value) {
    let document = schema::media_player_json_schema();
    let state_branch = &document["oneOf"][0];
    let properties = state_branch["properties"]
        .as_object()
        .expect("the state branch documents properties");

    for field in state_branch["required"].as_array().expect("required list") {
        assert!(
            payload.get(field.as_str().expect("field name")).is_some(),
            "the payload must carry {field}: {payload}"
        );
    }
    for (field, _) in payload.as_object().expect("an object") {
        assert!(
            properties.contains_key(field),
            "the payload must not name {field}, which the schema does not document: {payload}"
        );
    }
    assert_eq!(state_branch["additionalProperties"], false);
}

#[test]
fn a_now_playing_report_completes_the_picture() {
    let codec = AppleTvCodec::new();
    let (state, _) = codec.step(
        &AppleTvState::default(),
        codec::input_from_info(DEVICE, parse_info(&info_body()).expect("info")),
    );
    let (state, deltas) = codec.step(
        &state,
        codec::input_from_companion(
            DEVICE,
            &CompanionMessage::NowPlaying {
                title: Some("Example Title".to_owned()),
                artist: Some("Example Artist".to_owned()),
                app: Some("Example App".to_owned()),
                state: Some("playing".to_owned()),
                volume: Some(0.75),
                muted: Some(false),
            },
        )
        .expect("now playing carries state"),
    );

    assert_eq!(deltas.len(), 1);
    let payload = match &deltas[0] {
        ThingDelta::Upsert { state, .. } => state.clone(),
        other => panic!("an upsert was expected, got {other:?}"),
    };
    assert_media_player_payload(&payload);
    assert_eq!(payload["state"], "playing");
    assert_eq!(payload["title"], "Example Title");
    assert_eq!(payload["artist"], "Example Artist");
    assert_eq!(payload["app"], "Example App");
    assert_eq!(payload["volume"], 0.75);
    assert_eq!(state.devices[DEVICE].playback.as_str(), "playing");
}

#[test]
fn a_scrub_reply_folds_a_position() {
    let codec = AppleTvCodec::new();
    let position = parse_scrub_response(b"duration: 201.0\nposition: 12.5\n").expect("scrub reply");
    assert_eq!(
        position,
        ScrubPosition {
            position: 12.5,
            duration: Some(201.0)
        }
    );

    let (state, deltas) = codec.step(&paired_state(), codec::input_from_scrub(DEVICE, position));
    assert_eq!(state.devices[DEVICE].position, Some(12.5));
    assert_eq!(state.devices[DEVICE].duration, Some(201.0));
    assert_eq!(deltas.len(), 1);
}

#[test]
fn folding_the_same_inputs_twice_produces_the_same_state_and_deltas() {
    let inputs = vec![
        codec::input_from_info(DEVICE, parse_info(&info_body()).expect("info")),
        AppleTvInput::Pairing {
            device: DEVICE.to_owned(),
            paired: true,
        },
        AppleTvInput::Power {
            device: DEVICE.to_owned(),
            on: true,
        },
        codec::input_from_companion(
            DEVICE,
            &CompanionMessage::NowPlaying {
                title: Some("Example".to_owned()),
                artist: None,
                app: None,
                state: Some("paused".to_owned()),
                volume: Some(0.1),
                muted: Some(true),
            },
        )
        .expect("now playing"),
        AppleTvInput::PollSucceeded,
    ];

    let codec = AppleTvCodec::new();
    let mut first_state = AppleTvState::default();
    let mut first_deltas = Vec::new();
    for input in inputs.clone() {
        let (next, produced) = codec.step(&first_state, input);
        first_state = next;
        first_deltas.extend(produced);
    }

    let mut second_state = AppleTvState::default();
    let mut second_deltas = Vec::new();
    for input in inputs {
        let (next, produced) = codec.step(&second_state, input);
        second_state = next;
        second_deltas.extend(produced);
    }

    assert_eq!(first_state, second_state, "the reducer is a function");
    assert_eq!(first_deltas, second_deltas);
    assert!(!first_deltas.is_empty());
}

#[test]
fn the_status_payload_matches_its_own_schema() {
    let mut state = paired_state();
    let codec = AppleTvCodec::new();
    for _ in 0..2 {
        state = codec.step(&state, AppleTvInput::PollFailed { device: None }).0;
    }
    let payload = codec::status_payload(&state);

    let document = schema::status_json_schema();
    assert_eq!(document["additionalProperties"], false);
    for field in document["required"].as_array().expect("required list") {
        assert!(
            payload.get(field.as_str().expect("field name")).is_some(),
            "the status payload must carry {field}: {payload}"
        );
    }
    for (field, value) in payload.as_object().expect("an object") {
        assert!(
            document["properties"].get(field).is_some(),
            "the status payload must not name {field}: {payload}"
        );
        assert!(
            value.is_number() || value.is_boolean() || value.is_null(),
            "{field} must be a count or a flag: {value}"
        );
    }
    assert_eq!(payload["devices"], 1);
    assert_eq!(payload["paired_devices"], 1);
    assert_eq!(payload["reachable_devices"], 1);
    assert_eq!(payload["consecutive_failures"], 2);
    assert_eq!(payload["last_poll_ok"], false);
    assert_eq!(payload["degraded"], true);
}

#[test]
fn planned_media_commands_are_exactly_the_airplay_requests() {
    let state = paired_state();
    let device = codec::device_key(DEVICE).expect("key");
    let plan = plan();

    for (raw, target) in [
        (r#"{"action":"play"}"#, "/rate?value=1"),
        (r#"{"action":"pause"}"#, "/rate?value=0"),
        (r#"{"action":"stop"}"#, "/stop"),
    ] {
        let command = serde_json::from_str(raw).expect("command parses");
        let calls = codec::plan_media_command(&state, &device, &command, &plan).expect("plan");
        assert_eq!(calls.len(), 1);
        let PlannedCall::AirPlay(request) = &calls[0] else {
            panic!("an AirPlay call was expected");
        };
        assert_eq!(request.target, target, "{raw}");
    }
}

#[test]
fn a_media_command_the_transport_cannot_perform_is_refused() {
    let state = paired_state();
    let device = codec::device_key(DEVICE).expect("key");
    for raw in [
        r#"{"action":"next"}"#,
        r#"{"action":"previous"}"#,
        r#"{"action":"set_volume","volume":0.5}"#,
        r#"{"action":"mute"}"#,
        r#"{"action":"unmute"}"#,
        r#"{"action":"select_source","source":"hdmi-1"}"#,
    ] {
        let command = serde_json::from_str(raw).expect("command parses");
        let err = codec::plan_media_command(&state, &device, &command, &plan())
            .expect_err("must be refused");
        assert!(
            matches!(err, AlgebraError::UnsupportedCommand { .. }),
            "{raw}: {err:?}"
        );
    }
}

#[test]
fn planned_remote_commands_encode_back_to_the_same_message() {
    let state = paired_state();
    let device = codec::device_key(DEVICE).expect("key");
    let ids = ids();
    let plan = plan();

    for (raw, expected) in [
        (
            r#"{"action":"press","key":"select"}"#,
            CompanionMessage::RemoteKey {
                key: RemoteKey::Select,
            },
        ),
        (
            r#"{"action":"press","key":"volume_up"}"#,
            CompanionMessage::RemoteKey {
                key: RemoteKey::VolumeUp,
            },
        ),
        (
            r#"{"action":"launch_app","bundle_id":"com.example.player"}"#,
            CompanionMessage::LaunchApp {
                bundle_id: "com.example.player".to_owned(),
            },
        ),
        (r#"{"action":"wake"}"#, CompanionMessage::Power { on: true }),
        (
            r#"{"action":"sleep"}"#,
            CompanionMessage::Power { on: false },
        ),
    ] {
        let command: RemoteCommand = serde_json::from_str(raw).expect("command parses");
        let calls = codec::plan_remote_command(&state, &device, &command, &plan).expect("plan");
        let PlannedCall::Companion(frame) = &calls[0] else {
            panic!("a companion call was expected for {raw}");
        };
        assert_eq!(frame.message, expected, "{raw}");

        let bytes = frame.encode(&ids).expect("frame encodes");
        let (decoded, _) = companion_decode(&ids, &bytes);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].message, expected, "{raw}");
    }
}

#[test]
fn every_remote_key_word_is_accepted_by_the_codec_and_the_schema() {
    let document = schema::remote_json_schema();
    let enumerated = document["properties"]["key"]["enum"]
        .as_array()
        .expect("the key enumeration")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert_eq!(enumerated.len(), RemoteKey::ALL.len());

    for word in enumerated {
        let key = RemoteKey::from_word(word).unwrap_or_else(|| panic!("{word} must be a key"));
        assert_eq!(key.as_str(), word);
        let raw = format!(r#"{{"action":"press","key":"{word}"}}"#);
        let command: RemoteCommand = serde_json::from_str(&raw).expect("command parses");
        assert_eq!(command, RemoteCommand::Press { key }, "{word}");
    }
}

#[test]
fn a_poll_plans_info_and_a_keepalive_only_for_a_paired_device() {
    let plan = plan();
    let unpaired = codec::plan_poll(false, &plan).expect("plan");
    assert_eq!(unpaired.len(), 1);
    assert!(matches!(unpaired[0], PlannedCall::AirPlay(_)));

    let paired = codec::plan_poll(true, &plan).expect("plan");
    assert_eq!(paired.len(), 2);
    let PlannedCall::Companion(frame) = &paired[1] else {
        panic!("a keepalive was expected");
    };
    assert_eq!(frame.message, CompanionMessage::Ping);
    assert_eq!(frame.frame_type, ids().frame_type_keepalive);
}

#[test]
fn an_unpaired_device_is_never_actuated() {
    let device = codec::device_key(DEVICE).expect("key");
    let mut state = paired_state();
    state.devices.get_mut(DEVICE).expect("device").paired = false;

    assert!(codec::plan_media_command(
        &state,
        &device,
        &serde_json::from_str(r#"{"action":"play"}"#).expect("command"),
        &plan()
    )
    .is_err());
    assert!(codec::plan_remote_command(&state, &device, &RemoteCommand::Wake, &plan()).is_err());
}

#[test]
fn only_local_locations_are_ever_built() {
    for host in [
        "127.0.0.1",
        "192.168.1.20",
        "10.0.0.4",
        "172.16.0.9",
        "::1",
        "fd00::1",
        "appletv",
        "appletv.local",
    ] {
        assert!(
            endpoint::airplay_url(host, 7000, "/info").is_ok(),
            "{host} must be local"
        );
        assert!(endpoint::companion_address(host, 49_152).is_ok(), "{host}");
    }
    for host in [
        "8.8.8.8",
        "1.1.1.1",
        "169.254.169.254",
        "metadata.google.internal",
        "fe80::1",
        "example.com",
    ] {
        assert_eq!(
            endpoint::validate_host(host),
            Err(if host == "169.254.169.254" || host == "fe80::1" {
                EndpointError::LinkLocal
            } else if host == "metadata.google.internal" {
                EndpointError::MetadataHost
            } else {
                EndpointError::PublicAddress
            }),
            "{host}"
        );
        assert!(
            endpoint::airplay_url(host, 7000, "/info").is_err(),
            "{host}"
        );
        assert!(endpoint::companion_address(host, 49_152).is_err(), "{host}");
    }
    assert!(endpoint::validate_http_uri("http://192.168.1.20:7000/info").is_ok());
    assert!(endpoint::validate_http_uri("http://user:pw@192.168.1.20/info").is_err());
    assert!(endpoint::validate_bundle_id("com.example.app").is_ok());
    assert!(endpoint::validate_bundle_id("player").is_err());
    assert!(endpoint::validate_device_id(DEVICE).is_ok());
    assert!(endpoint::validate_device_id("../etc").is_err());
}

#[test]
fn discovery_names_the_three_service_types_and_reads_txt_records() {
    assert_eq!(MDNS_SERVICE_TYPES.len(), 3);
    assert!(MDNS_SERVICE_TYPES.contains(&AIRPLAY_SERVICE));
    assert!(MDNS_SERVICE_TYPES.contains(&COMPANION_LINK_SERVICE));
    assert!(MDNS_SERVICE_TYPES.contains(&MEDIA_REMOTE_TV_SERVICE));

    let mut record: Vec<u8> = Vec::new();
    for entry in [
        "deviceid=AABBCCDDEEFF",
        "model=AppleTV6,2",
        "features=0x38F",
        "flags=0x204",
        "srcvers=377.40.00",
    ] {
        record.push(entry.len() as u8);
        record.extend_from_slice(entry.as_bytes());
    }

    let parsed = parse_txt_records(&record).expect("record parses");
    let txt = airplay_txt(&parsed);
    assert_eq!(txt.device_id.as_deref(), Some(DEVICE));
    assert_eq!(txt.model.as_deref(), Some("AppleTV6,2"));
    assert_eq!(txt.features.as_deref(), Some("0x38F"));
    assert_eq!(txt.flags.as_deref(), Some("0x204"));
    assert_eq!(txt.source_version.as_deref(), Some("377.40.00"));
    assert!(is_apple_tv(&parsed));
    assert_eq!(device_id_from_txt(&parsed).as_deref(), Some(DEVICE));

    for service in MDNS_SERVICE_TYPES {
        let packet = mdns_query(service).expect("query builds");
        assert_eq!(&packet[..12], &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&packet[packet.len() - 4..], &[0x00, 0x0C, 0x00, 0x01]);
    }
    assert!(mdns_query("not a service").is_err());
}

#[test]
fn a_pairing_credential_is_only_ever_a_handle() {
    let handle = PairingHandle::parse("appletv-living-room").expect("handle");
    assert_eq!(handle.name(), "appletv-living-room");
    assert!(handle.reference().ends_with("appletv-living-room"));

    for bad in ["", "apple tv", "apple/tv", "../etc"] {
        assert!(PairingHandle::parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(PairingHandle::parse(""), Err(PairingError::Empty));
    assert!(PairingState::Paired.may_actuate());
    assert!(!PairingState::Unpaired.may_actuate());
    assert_eq!(PairingState::from_report(true), PairingState::Paired);
}

#[test]
fn an_unknown_or_hostile_control_message_is_refused() {
    let ids = ids();
    let unknown = bplist::encode(&Value::dict([
        (
            ids.identifier_key.as_str(),
            Value::string("appletv.teleport"),
        ),
        (ids.transaction_key.as_str(), Value::Integer(1)),
    ]))
    .expect("payload encodes");
    assert_eq!(
        CompanionFrame::decode(&ids, 1, &unknown),
        Err(CompanionError::UnknownIdentifier)
    );

    let no_params = bplist::encode(&Value::dict([(
        ids.identifier_key.as_str(),
        Value::string(ids.remote_key.clone()),
    )]))
    .expect("payload encodes");
    assert!(matches!(
        CompanionFrame::decode(&ids, 1, &no_params),
        Err(CompanionError::MissingParameter(_))
    ));

    assert!(matches!(
        CompanionFrame::decode(&ids, 1, b"not a property list"),
        Err(CompanionError::Bplist(_))
    ));
}

#[test]
fn a_device_budget_and_an_unsafe_identifier_never_become_a_thing() {
    let codec = AppleTvCodec::with_max_devices(1);
    let (state, _) = codec.step(
        &AppleTvState::default(),
        codec::input_from_info("A", AirPlayInfo::default()),
    );
    let (state, deltas) = codec.step(&state, codec::input_from_info("B", AirPlayInfo::default()));
    assert_eq!(state.devices.len(), 1);
    assert!(deltas.is_empty(), "a device past the budget is not a thing");

    let codec = AppleTvCodec::new();
    assert_eq!(codec.max_devices(), MAX_DEVICES);
    for bad in ["", "..", "../etc", "a/b", "a b"] {
        let (state, deltas) = codec.step(
            &AppleTvState::default(),
            codec::input_from_info(bad, AirPlayInfo::default()),
        );
        assert!(state.devices.is_empty(), "{bad:?}");
        assert!(deltas.is_empty(), "{bad:?}");
    }
}

#[test]
fn keys_and_schema_lists_are_the_declared_ones() {
    let device = codec::device_key(DEVICE).expect("key");
    assert_eq!(device.as_str(), format!("devices/{DEVICE}"));
    assert_eq!(codec::device_id_of(&device), Some(DEVICE));
    assert_eq!(codec::device_id_of(&key("status")), None);
    assert_eq!(codec::status_key().expect("key").as_str(), "status");

    assert_eq!(
        codec::device_schemas().expect("schemas")[0].as_str(),
        schema::MEDIA_PLAYER_SCHEMA_TAG
    );
    assert_eq!(
        codec::status_schemas().expect("schemas")[0].as_str(),
        schema::STATUS_SCHEMA_TAG
    );
    assert_eq!(codec::accepted_schemas().expect("schemas").len(), 2);
    assert_eq!(schema::all_json_schemas().len(), 3);

    assert_eq!(PowerState::Awake.as_str(), "awake");
    assert_eq!(
        codec::require_device(&paired_state(), &device)
            .expect("device")
            .id,
        DEVICE
    );
    assert!(codec::require_device(&AppleTvState::default(), &device).is_err());
}

#[test]
fn a_now_playing_update_can_be_folded_field_by_field() {
    let codec = AppleTvCodec::new();
    let (state, _) = codec.step(
        &paired_state(),
        AppleTvInput::NowPlaying {
            device: DEVICE.to_owned(),
            update: NowPlayingUpdate {
                title: Some("Example Title".to_owned()),
                volume: Some(0.25),
                ..NowPlayingUpdate::default()
            },
        },
    );
    let (state, deltas) = codec.step(
        &state,
        AppleTvInput::NowPlaying {
            device: DEVICE.to_owned(),
            update: NowPlayingUpdate {
                state: Some("paused".to_owned()),
                ..NowPlayingUpdate::default()
            },
        },
    );

    let device = &state.devices[DEVICE];
    assert_eq!(device.title.as_deref(), Some("Example Title"));
    assert_eq!(device.volume, Some(0.25));
    assert_eq!(device.playback.as_str(), "paused");
    assert_eq!(deltas.len(), 1, "the playback change is a fact");
}
