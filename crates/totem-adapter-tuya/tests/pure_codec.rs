//! Pure-codec tests that cross module boundaries.
//!
//! The unit tests inside `src/` cover each module on its own. These tests exercise the seams that
//! matter for correctness and safety:
//!
//! - a request document the codec builds survives the framing and session layers for all three
//!   revisions, and a device reply survives the trip back;
//! - a hostile status document cannot escape the adapter's owned prefix, reach a key or change a
//!   command target;
//! - replaying a recorded exchange produces exactly the same effects.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
use totem_adapter_tuya::{
    aes, command, dps, frame, mapping, session, DpBinding, DpField, DpMap, DpScale, DpValue,
    Integrity, NegotiationIntegrity, RequestPurpose, SessionKeys, TotemSurface, TuyaCodec,
    TuyaEffect, TuyaInput, TuyaState, TuyaVersion,
};

fn map() -> DpMap {
    DpMap::new(vec![
        DpBinding {
            dp: 1,
            surface: TotemSurface::Switch,
            field: None,
            channel: 0,
            scale: None,
            invert: false,
        },
        DpBinding {
            dp: 2,
            surface: TotemSurface::Brightness,
            field: None,
            channel: 0,
            scale: Some(DpScale::Percent { min: 10, max: 1000 }),
            invert: false,
        },
        DpBinding {
            dp: 5,
            surface: TotemSurface::Color,
            field: None,
            channel: 0,
            scale: None,
            invert: false,
        },
        DpBinding {
            dp: 18,
            surface: TotemSurface::Power,
            field: Some(DpField::Watts),
            channel: 0,
            scale: Some(DpScale::Scaled { divisor: 10.0 }),
            invert: false,
        },
    ])
    .expect("a valid mapping")
}

fn local_key() -> [u8; 16] {
    [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ]
}

fn session_keys(version: TuyaVersion) -> SessionKeys {
    match version {
        TuyaVersion::V33 => SessionKeys::new(local_key()),
        _ => SessionKeys::with_session_key(local_key(), [0x5au8; 16]),
    }
}

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("valid test key")
}

fn schema(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("valid test tag")
}

fn poll(codec: &TuyaCodec, state: &TuyaState, body: &str) -> (TuyaState, Vec<TuyaEffect>) {
    codec.reduce(
        state,
        TuyaInput::Poll {
            purpose: RequestPurpose::Status,
            body: body.as_bytes().to_vec(),
        },
    )
}

#[test]
fn a_codec_request_survives_every_revision_and_opens_again() {
    for version in TuyaVersion::ALL {
        let codec = TuyaCodec::new(version, map())
            .with_device_id("abc123")
            .expect("a valid identifier");
        let keys = session_keys(version);
        let iv = [0x11u8; session::IV_LEN];

        for request in codec.poll_requests(1_700_000_000) {
            let sealed = session::seal_request(
                version,
                &keys,
                1,
                request.command,
                &request.payload,
                Some(&iv),
            )
            .expect("the request seals");
            let opened = session::open_frame(version, &keys, &sealed, false).expect("it opens");
            assert_eq!(
                opened.payload, request.payload,
                "{version} query round trip"
            );
            assert_eq!(opened.command, request.command);
        }

        // A control document the codec produced, sealed and opened again.
        let (state, _) = poll(&codec, &TuyaState::default(), r#"{"dps":{"1":true}}"#);
        let (_, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: key("channel/0"),
                schema: schema("switch@1"),
                payload: json!({ "on": false }),
                now_s: 1_700_000_000,
            },
        );
        let plan = match &effects[0] {
            TuyaEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        let sealed = session::seal_request(
            version,
            &keys,
            2,
            plan.request.command,
            &plan.request.payload,
            Some(&iv),
        )
        .expect("the control document seals");
        let opened = session::open_frame(version, &keys, &sealed, false).expect("it opens");
        let document: Value = serde_json::from_slice(&opened.payload).unwrap();
        assert_eq!(document["dps"], json!({ "1": false }), "{version}");
    }
}

#[test]
fn a_device_reply_the_shell_would_open_reduces_to_the_same_effects() {
    for version in TuyaVersion::ALL {
        let codec = TuyaCodec::new(version, map());
        let keys = session_keys(version);
        let iv = [0x22u8; session::IV_LEN];

        let body = r#"{"devId":"abc123","dps":{"1":true,"2":505,"18":304}}"#;
        let reply = device_reply(version, &keys, 7, command::DP_QUERY, 0, body, &iv);
        let opened = session::open_frame(version, &keys, &reply, true).expect("the reply opens");
        assert_eq!(opened.retcode, 0, "{version}");

        let (state, effects) = codec.reduce(
            &TuyaState::default(),
            TuyaInput::Poll {
                purpose: RequestPurpose::Status,
                body: opened.payload,
            },
        );
        assert!(state.polled);
        assert_eq!(state.channels[&0].on, Some(true));
        assert_eq!(state.channels[&0].level, Some(50));
        assert_eq!(state.channels[&0].watts, Some(30.4));

        let mut emitted: Vec<(String, String)> = effects
            .iter()
            .filter_map(|effect| match effect {
                TuyaEffect::EmitFact { key, schema, .. } => {
                    Some((key.as_str().to_string(), schema.as_str().to_string()))
                }
                _ => None,
            })
            .collect();
        emitted.sort();
        assert_eq!(
            emitted,
            vec![
                ("channel/0".to_string(), "brightness@1".to_string()),
                ("channel/0".to_string(), "switch@1".to_string()),
                ("channel/0/power".to_string(), "power@1".to_string()),
            ],
            "{version}"
        );
    }
}

#[test]
fn a_recorded_exchange_replays_to_identical_effects() {
    let codec = TuyaCodec::new(TuyaVersion::V34, map());
    let steps: Vec<TuyaInput> = vec![
        TuyaInput::Poll {
            purpose: RequestPurpose::Status,
            body: br#"{"dps":{"1":true,"2":100}}"#.to_vec(),
        },
        TuyaInput::Poll {
            purpose: RequestPurpose::Status,
            body: br#"{"dps":{"1":false}}"#.to_vec(),
        },
        TuyaInput::Command {
            key: key("channel/0"),
            schema: schema("brightness@1"),
            payload: json!({ "level": 0.5 }),
            now_s: 42,
        },
    ];

    let mut state = TuyaState::default();
    let mut transcript = Vec::new();
    for step in &steps {
        let (next, effects) = codec.reduce(&state, step.clone());
        transcript.push((state.clone(), step.clone(), next.clone(), effects));
        state = next;
    }

    // Replaying the same inputs from the same states is the same function.
    for (before, step, expected_state, expected_effects) in &transcript {
        let (state, effects) = codec.reduce(before, step.clone());
        assert_eq!(&state, expected_state);
        assert_eq!(&effects, expected_effects);
    }
}

#[test]
fn a_hostile_status_document_cannot_escape_the_owned_prefix() {
    let codec = TuyaCodec::new(TuyaVersion::V33, map());
    let hostile = r#"{"devId":"../../etc/passwd","dps":{
        "1":true,
        "2":"../../escape",
        "5":"\u0000\u001b[31mred",
        "18":304,
        "9999":1,
        "../1":true,
        "1.0":true
    }}"#;

    let (state, effects) = poll(&codec, &TuyaState::default(), hostile);
    assert_eq!(state.device_id.as_deref(), Some("../../etc/passwd"));

    for effect in &effects {
        match effect {
            TuyaEffect::MountThing { key, .. }
            | TuyaEffect::EmitFact { key, .. }
            | TuyaEffect::RemoveThing { key } => {
                let text = key.as_str();
                assert!(
                    text == "channel/0" || text == "channel/0/power",
                    "a device document produced the key {text}"
                );
                assert!(!text.contains(".."));
            }
            TuyaEffect::Diagnostic { message, .. } => {
                assert!(!message.contains('\n'));
                assert!(!message.contains('\u{1b}'));
            }
            other => panic!("unexpected effect {other:?}"),
        }
    }

    // The unbindable data points were counted, not folded in.
    assert!(effects.iter().any(|effect| matches!(
        effect,
        TuyaEffect::Diagnostic { code, .. } if *code == "unusable_dp_keys"
    )));
    assert!(state.dps.keys().all(|id| (1..=255).contains(id)));
}

#[test]
fn a_hostile_command_target_is_refused_before_anything_is_encoded() {
    let codec = TuyaCodec::new(TuyaVersion::V33, map());
    let (state, _) = poll(&codec, &TuyaState::default(), r#"{"dps":{"1":true}}"#);

    for (raw, expected) in [
        ("../channel/0", "unknown_thing"),
        ("channel/99", "unknown_thing"),
        ("channel/1", "unsupported_schema"),
        ("channel/0/power", "unsupported_schema"),
    ] {
        let target = match ThingKey::new(raw) {
            Ok(target) => target,
            // A key the algebra refuses never reaches this adapter at all.
            Err(_) => continue,
        };
        let (_, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: target,
                schema: schema("switch@1"),
                payload: json!({ "on": true }),
                now_s: 1,
            },
        );
        assert!(
            matches!(&effects[0], TuyaEffect::Rejected { code, .. } if *code == expected),
            "{raw} produced {effects:?}"
        );
    }
}

#[test]
fn a_negotiated_session_key_carries_a_whole_exchange() {
    for version in [TuyaVersion::V34, TuyaVersion::V35] {
        let local = local_key();
        let client_nonce = [0x33u8; session::NONCE_LEN];
        let device_nonce = [0x44u8; session::NONCE_LEN];
        let iv = [0x55u8; session::IV_LEN];

        // The device answers START with its nonce and an HMAC of the client nonce.
        let mut response_payload = device_nonce.to_vec();
        response_payload.extend_from_slice(&frame::hmac_sha256(&local, &client_nonce));
        let response = session::seal_negotiation(
            version,
            &local,
            2,
            command::SESS_KEY_NEG_RESP,
            &response_payload,
            Some(&iv),
            NegotiationIntegrity::Crc32,
        )
        .expect("the device seals its reply");

        let opened =
            session::open_negotiation(version, &local, &response, NegotiationIntegrity::Crc32)
                .expect("the reply opens");
        let recovered =
            session::negotiation_device_nonce(&local, &client_nonce, &opened.payload).unwrap();
        assert_eq!(recovered, device_nonce);

        let keys = SessionKeys::with_session_key(
            local,
            session::derive_session_key(version, &local, &client_nonce, &recovered),
        );
        let codec = TuyaCodec::new(version, map());
        let request = &codec.poll_requests(1)[0];
        let sealed = session::seal_request(
            version,
            &keys,
            3,
            request.command,
            &request.payload,
            Some(&iv),
        )
        .expect("the query seals");
        let opened = session::open_frame(version, &keys, &sealed, false).expect("it opens");
        assert_eq!(opened.payload, request.payload, "{version}");
    }
}

#[test]
fn a_data_point_map_encodes_and_decodes_through_the_wire_form() {
    let mut dps = BTreeMap::new();
    dps.insert(1u16, DpValue::Bool(true));
    dps.insert(2, DpValue::Int(505));
    dps.insert(5, DpValue::Text("00ff00".to_string()));

    let encoded = dps::encode_dps_map(&dps);
    let (decoded, skipped) = dps::parse_dps_map(&encoded).unwrap();
    assert_eq!(decoded, dps);
    assert_eq!(skipped, 0);

    // The same map, framed and sealed, still decodes to the same values.
    let keys = SessionKeys::new(local_key());
    let payload = serde_json::to_vec(&json!({ "dps": encoded })).unwrap();
    let sealed =
        session::seal_request(TuyaVersion::V33, &keys, 1, command::CONTROL, &payload, None)
            .unwrap();
    let opened = session::open_frame(TuyaVersion::V33, &keys, &sealed, false).unwrap();
    let document: Value = serde_json::from_slice(&opened.payload).unwrap();
    let (decoded, skipped) = dps::parse_dps_map(&document["dps"]).unwrap();
    assert_eq!(decoded, dps);
    assert_eq!(skipped, 0);
}

#[test]
fn a_mapping_document_survives_a_round_trip_and_still_validates() {
    let map = map();
    let reparsed = DpMap::from_json(&map.to_json()).expect("the mapping round trips");
    assert_eq!(reparsed, map);
    assert_eq!(reparsed.bound_dps(), vec![1, 2, 5, 18]);

    // A mapping that binds a data point twice is refused rather than silently reordered.
    let duplicate = DpMap::new(vec![
        DpBinding {
            dp: 1,
            surface: TotemSurface::Switch,
            field: None,
            channel: 0,
            scale: None,
            invert: false,
        },
        DpBinding {
            dp: 1,
            surface: TotemSurface::Outlet,
            field: None,
            channel: 1,
            scale: None,
            invert: false,
        },
    ]);
    assert!(matches!(
        duplicate,
        Err(mapping::MapError::DuplicateDp { dp: 1 })
    ));

    // An empty mapping owns nothing.
    assert!(DpMap::default().bindings().is_empty());
    assert!(DpMap::from_json(r#"{"bindings":[]}"#).is_err());
}

/// Builds a device-to-client frame the way a real device would, retcode included.
fn device_reply(
    version: TuyaVersion,
    keys: &SessionKeys,
    sequence: u32,
    command: u32,
    retcode: u32,
    payload: &str,
    iv: &[u8; session::IV_LEN],
) -> Vec<u8> {
    let payload = payload.as_bytes();
    match version {
        TuyaVersion::V33 => {
            let ciphertext = aes::ecb_encrypt_padded(&keys.local_key, payload);
            let mut body = Vec::new();
            if !frame::skips_version_header(command) {
                body.extend_from_slice(&version.version_header());
            }
            body.extend_from_slice(&ciphertext);
            frame::encode_legacy(sequence, command, &body, Some(retcode), Integrity::Crc32)
        }
        TuyaVersion::V34 => {
            let session_key = keys.session_key.expect("a negotiated key");
            let mut plaintext = Vec::new();
            if !frame::skips_version_header(command) {
                plaintext.extend_from_slice(&version.version_header());
            }
            plaintext.extend_from_slice(payload);
            let ciphertext = aes::ecb_encrypt_padded(&session_key, &plaintext);
            frame::encode_legacy(
                sequence,
                command,
                &ciphertext,
                Some(retcode),
                Integrity::HmacSha256(&session_key),
            )
        }
        TuyaVersion::V35 => {
            let key = keys.payload_key();
            let mut plaintext = retcode.to_be_bytes().to_vec();
            if !frame::skips_version_header(command) {
                plaintext.extend_from_slice(&version.version_header());
            }
            plaintext.extend_from_slice(payload);
            let body_len = session::IV_LEN + plaintext.len() + aes::GCM_TAG_LEN;
            let aad = frame::modern_aad(sequence, command, body_len);
            let (ciphertext, tag) = aes::gcm_seal(&key, iv, &aad, &plaintext).unwrap();
            let mut body = iv.to_vec();
            body.extend_from_slice(&ciphertext);
            body.extend_from_slice(&tag);
            frame::encode_modern(sequence, command, &body)
        }
    }
}
