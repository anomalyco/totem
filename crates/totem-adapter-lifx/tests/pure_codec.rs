//! Pure-codec tests: the wire format and the reducer, exercised end to end with no socket.
//!
//! Everything here runs against values only. A frame is encoded, decoded, mapped onto a reducer
//! input and reduced; the effects that come back are re-decoded to prove the adapter only ever
//! puts well-formed, correctly addressed frames on the wire.

use totem_adapter_lifx::packet::{
    decode_packet, encode_packet, encode_packet_vec, CodecError, Hsbk, Label, LifxPayload,
    MacAddress, MessageType, PacketHeader, TargetField, HEADER_LEN, LIFX_UDP_PORT,
    MAX_DATAGRAM_LEN,
};
use totem_adapter_lifx::pure_codec::{
    hue_degrees_to_raw, input_from_frame, is_local_host, kelvin_to_mireds, observed_from_payload,
    raw_to_hue_degrees, raw_to_unit, reduce, slugify_segment, unit_to_raw, CommandFailure,
    CommandIntent, LifxEffect, LifxEndpoint, LifxFact, LifxInput, LifxReducer, LifxSchema,
    LifxState, LightState, ObservedState, ZoneState, CODE_NOT_FOUND, CODE_TIMEOUT,
    CODE_UNSUPPORTED, DEFAULT_TRANSITION_MS, KELVIN_MAX, KELVIN_MIN, MAX_DEVICES,
};
use totem_adapter_lifx::schemas::{color, ColorState};
use totem_adapter_sdk::schemas::{brightness, color_temp, switch, BrightnessState, ColorTempState, SwitchState};

const MAC: MacAddress = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x01]);

fn endpoint() -> LifxEndpoint {
    LifxEndpoint::new("192.168.7.42", LIFX_UDP_PORT)
}

fn reducer() -> LifxReducer {
    LifxReducer::new("/lifx", 0x544F_544D, DEFAULT_TRANSITION_MS)
}

fn ready() -> LifxReducer {
    let mut reducer = reducer();
    reducer.reduce(LifxInput::ServiceReply {
        mac: MAC,
        endpoint: endpoint(),
        service: 1,
        port: u32::from(LIFX_UDP_PORT),
    });
    reducer.reduce(LifxInput::LabelReply {
        mac: MAC,
        label: Label::from_text("Kitchen Lamp"),
    });
    reducer.reduce(LifxInput::StateReply {
        mac: MAC,
        state: LightState::new(Hsbk::new(32_768, 32_768, 32_768, 2_700), 65_535),
    });
    reducer
}

fn datagrams(effects: &[LifxEffect]) -> Vec<&[u8]> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            LifxEffect::SendDatagram { bytes, .. } => Some(bytes.as_slice()),
            _ => None,
        })
        .collect()
}

#[test]
fn every_message_this_adapter_models_has_a_stable_code() {
    let expected = [
        (MessageType::GetService, 2u16),
        (MessageType::StateService, 3),
        (MessageType::GetLabel, 23),
        (MessageType::StateLabel, 25),
        (MessageType::GetVersion, 32),
        (MessageType::StateVersion, 33),
        (MessageType::GetColor, 101),
        (MessageType::SetColor, 102),
        (MessageType::State, 107),
        (MessageType::SetPower, 117),
        (MessageType::StatePower, 118),
        (MessageType::SetColorZones, 501),
        (MessageType::GetColorZones, 502),
        (MessageType::StateZone, 503),
    ];
    for (message_type, code) in expected {
        assert_eq!(message_type.code(), code);
        assert_eq!(MessageType::from_code(code), message_type);
    }
}

#[test]
fn the_header_is_thirty_six_bytes_and_the_declared_size_matches() {
    let header = PacketHeader::request(1, TargetField::Mac(MAC), 1, MessageType::GetColor);
    let bytes = encode_packet_vec(&header, &LifxPayload::Empty).expect("encodes");
    assert_eq!(bytes.len(), HEADER_LEN);
    assert_eq!(HEADER_LEN, 36);
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]) as usize, HEADER_LEN);
}

#[test]
fn decoding_rejects_every_malformed_shape_with_a_value() {
    let good = encode_packet_vec(
        &PacketHeader::request(1, TargetField::Mac(MAC), 1, MessageType::StatePower),
        &LifxPayload::StatePower { level: 65_535 },
    )
    .expect("encodes");

    assert!(matches!(
        decode_packet(&good[..HEADER_LEN - 1]),
        Err(CodecError::Truncated { .. })
    ));

    let mut lying = good.clone();
    lying[0..2].copy_from_slice(&9_000u16.to_le_bytes());
    assert!(matches!(
        decode_packet(&lying),
        Err(CodecError::Truncated { .. })
    ));

    let mut tiny = good.clone();
    tiny[0..2].copy_from_slice(&10u16.to_le_bytes());
    assert!(matches!(
        decode_packet(&tiny),
        Err(CodecError::InvalidSize { .. })
    ));

    let mut foreign = good.clone();
    foreign[2..4].copy_from_slice(&0x4321u16.to_le_bytes());
    assert!(matches!(
        decode_packet(&foreign),
        Err(CodecError::UnsupportedProtocol { .. })
    ));

    let mut short_payload = good.clone();
    short_payload.truncate(HEADER_LEN + 1);
    short_payload[0..2].copy_from_slice(&((HEADER_LEN + 1) as u16).to_le_bytes());
    assert!(matches!(
        decode_packet(&short_payload),
        Err(CodecError::PayloadTooShort { .. })
    ));
}

#[test]
fn encoding_is_allocation_free_and_reports_the_bytes_written() {
    let mut buffer = [0u8; MAX_DATAGRAM_LEN];
    let written = encode_packet(
        &PacketHeader::request(1, TargetField::Mac(MAC), 3, MessageType::GetColorZones),
        &LifxPayload::GetColorZones { start: 0, end: 255 },
        &mut buffer,
    )
    .expect("encodes");
    assert_eq!(written, HEADER_LEN + 2);
    let decoded = decode_packet(&buffer[..written]).expect("decodes");
    assert_eq!(
        decoded.payload,
        LifxPayload::GetColorZones { start: 0, end: 255 }
    );

    let mut too_small = [0u8; HEADER_LEN];
    assert!(matches!(
        encode_packet(
            &PacketHeader::request(1, TargetField::Mac(MAC), 3, MessageType::GetColorZones),
            &LifxPayload::GetColorZones { start: 0, end: 255 },
            &mut too_small,
        ),
        Err(CodecError::BufferTooSmall { .. })
    ));
}

#[test]
fn hsbk_maps_cleanly_onto_the_totem_schemas() {
    let hsbk = Hsbk::new(
        hue_degrees_to_raw(210.0),
        unit_to_raw(0.5),
        unit_to_raw(0.25),
        2_700,
    );
    let mut reducer = ready();
    let effects = reducer.reduce(LifxInput::StateReply {
        mac: MAC,
        state: LightState::new(hsbk, 65_535),
    });

    let facts: Vec<LifxFact> = effects
        .iter()
        .filter_map(|effect| match effect {
            LifxEffect::EmitFact { fact, .. } => Some(fact.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(facts.len(), 4);
    assert_eq!(facts[0], LifxFact::Switch(SwitchState { on: true }));
    assert_eq!(
        facts[1],
        LifxFact::Brightness(BrightnessState {
            level: raw_to_unit(hsbk.brightness)
        })
    );
    match &facts[2] {
        LifxFact::Color(ColorState { hue, saturation }) => {
            assert!((hue - 210.0).abs() <= 0.01);
            assert!((saturation - 0.5).abs() <= 0.001);
        }
        other => panic!("expected a colour fact, got {other:?}"),
    }
    assert_eq!(
        facts[3],
        LifxFact::ColorTemp(ColorTempState {
            kelvin: 2_700,
            mireds: Some(kelvin_to_mireds(2_700))
        })
    );
    assert_eq!(color().as_str(), "color@1");
    assert_eq!(switch().as_str(), "switch@1");
    assert_eq!(brightness().as_str(), "brightness@1");
    assert_eq!(color_temp().as_str(), "color_temp@1");
}

#[test]
fn a_full_discovery_session_produces_one_mount_and_four_facts() {
    let mut reducer = reducer();
    let probe = reducer.reduce(LifxInput::Discover {
        endpoints: vec![LifxEndpoint::new("255.255.255.255", LIFX_UDP_PORT)],
    });
    assert_eq!(datagrams(&probe).len(), 1);
    let decoded = decode_packet(datagrams(&probe)[0]).expect("probe decodes");
    assert_eq!(decoded.header.message_type, MessageType::GetService);
    assert!(decoded.header.target.is_broadcast());

    let probes = reducer.reduce(LifxInput::ServiceReply {
        mac: MAC,
        endpoint: endpoint(),
        service: 1,
        port: u32::from(LIFX_UDP_PORT),
    });
    let types: Vec<MessageType> = datagrams(&probes)
        .iter()
        .map(|bytes| decode_packet(bytes).expect("decodes").header.message_type)
        .collect();
    assert_eq!(
        types,
        vec![
            MessageType::GetLabel,
            MessageType::GetVersion,
            MessageType::GetColor,
            MessageType::GetColorZones
        ]
    );

    let mount = reducer.reduce(LifxInput::LabelReply {
        mac: MAC,
        label: Label::from_text("Kitchen Lamp"),
    });
    let mounted = mount.iter().find_map(|effect| match effect {
        LifxEffect::MountThing { path, schemas } => Some((path.clone(), schemas.clone())),
        _ => None,
    });
    let (path, schemas) = mounted.expect("a mount");
    assert_eq!(path, "/lifx/kitchen-lamp");
    assert_eq!(
        schemas,
        vec![
            LifxSchema::Switch,
            LifxSchema::Brightness,
            LifxSchema::Color,
            LifxSchema::ColorTemp
        ]
    );

    let facts = reducer.reduce(LifxInput::StateReply {
        mac: MAC,
        state: LightState::new(Hsbk::DEFAULT, 65_535),
    });
    assert_eq!(
        facts
            .iter()
            .filter(|effect| matches!(effect, LifxEffect::EmitFact { .. }))
            .count(),
        4
    );
}

#[test]
fn every_command_frame_is_addressed_to_the_device_and_echoes_a_sequence() {
    let mut reducer = ready();
    for (input, expected_type) in [
        (
            LifxInput::SwitchRequest {
                path: "/lifx/kitchen-lamp".to_string(),
                on: false,
            },
            MessageType::SetPower,
        ),
        (
            LifxInput::BrightnessRequest {
                path: "/lifx/kitchen-lamp".to_string(),
                level: 0.5,
            },
            MessageType::SetColor,
        ),
        (
            LifxInput::ColorRequest {
                path: "/lifx/kitchen-lamp".to_string(),
                hue: 120.0,
                saturation: 1.0,
            },
            MessageType::SetColor,
        ),
        (
            LifxInput::ColorTempRequest {
                path: "/lifx/kitchen-lamp".to_string(),
                kelvin: 6_500,
            },
            MessageType::SetColor,
        ),
    ] {
        let effects = reducer.reduce(input);
        assert_eq!(effects.len(), 1, "one command, one datagram");
        let bytes = datagrams(&effects)[0];
        let decoded = decode_packet(bytes).expect("decodes");
        assert_eq!(decoded.header.message_type, expected_type);
        assert_eq!(decoded.header.target.mac(), Some(MAC));
        assert_eq!(decoded.header.source, 0x544F_544D);
        assert_eq!(
            decoded.header.flags,
            totem_adapter_lifx::packet::FLAG_RES_REQUIRED
                | totem_adapter_lifx::packet::FLAG_ACK_REQUIRED
        );
        assert!(decoded.header.sequence >= 1);
    }
}

#[test]
fn request_values_are_clamped_before_they_reach_the_wire() {
    let mut reducer = ready();
    let effects = reducer.reduce(LifxInput::BrightnessRequest {
        path: "/lifx/kitchen-lamp".to_string(),
        level: 42.0,
    });
    let decoded = decode_packet(datagrams(&effects)[0]).expect("decodes");
    match decoded.payload {
        LifxPayload::SetColor { hsbk, .. } => assert_eq!(hsbk.brightness, 65_535),
        other => panic!("expected SetColor, got {other:?}"),
    }

    let effects = reducer.reduce(LifxInput::ColorTempRequest {
        path: "/lifx/kitchen-lamp".to_string(),
        kelvin: 1,
    });
    let decoded = decode_packet(datagrams(&effects)[0]).expect("decodes");
    match decoded.payload {
        LifxPayload::SetColor { hsbk, .. } => assert_eq!(hsbk.kelvin, KELVIN_MIN),
        other => panic!("expected SetColor, got {other:?}"),
    }

    let effects = reducer.reduce(LifxInput::ColorTempRequest {
        path: "/lifx/kitchen-lamp".to_string(),
        kelvin: 100_000,
    });
    let decoded = decode_packet(datagrams(&effects)[0]).expect("decodes");
    match decoded.payload {
        LifxPayload::SetColor { hsbk, .. } => assert_eq!(hsbk.kelvin, KELVIN_MAX),
        other => panic!("expected SetColor, got {other:?}"),
    }

    let effects = reducer.reduce(LifxInput::ColorRequest {
        path: "/lifx/kitchen-lamp".to_string(),
        hue: f64::NAN,
        saturation: f64::INFINITY,
    });
    let decoded = decode_packet(datagrams(&effects)[0]).expect("decodes");
    match decoded.payload {
        LifxPayload::SetColor { hsbk, .. } => {
            assert_eq!(hsbk.hue, 0, "a NaN hue becomes 0 rather than garbage");
            assert_eq!(hsbk.saturation, 0, "an infinite saturation becomes 0");
        }
        other => panic!("expected SetColor, got {other:?}"),
    }
}

#[test]
fn a_zone_command_addresses_exactly_that_zone() {
    let mut reducer = ready();
    reducer.reduce(LifxInput::ZoneReply {
        mac: MAC,
        zone: ZoneState {
            count: 16,
            index: 7,
            hsbk: Hsbk::new(0, 0, 65_535, 2_700),
        },
    });
    let effects = reducer.reduce(LifxInput::ColorRequest {
        path: "/lifx/kitchen-lamp/zones/7".to_string(),
        hue: 30.0,
        saturation: 0.5,
    });
    let decoded = decode_packet(datagrams(&effects)[0]).expect("decodes");
    assert_eq!(decoded.header.message_type, MessageType::SetColorZones);
    match decoded.payload {
        LifxPayload::SetColorZones { start, end, .. } => assert_eq!((start, end), (7, 7)),
        other => panic!("expected SetColorZones, got {other:?}"),
    }
}

#[test]
fn commands_for_unmounted_paths_never_reach_the_wire() {
    let mut reducer = ready();
    let effects = reducer.reduce(LifxInput::SwitchRequest {
        path: "/lifx/does-not-exist".to_string(),
        on: true,
    });
    assert!(datagrams(&effects).is_empty());
    match &effects[0] {
        LifxEffect::Rejected { code, .. } => assert_eq!(code, CODE_NOT_FOUND),
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn a_timeout_is_reported_as_a_rejection_and_leaves_state_untouched() {
    let mut reducer = ready();
    let before = reducer.state().clone();
    let effects = reducer.reduce(LifxInput::CommandFailed {
        path: "/lifx/kitchen-lamp".to_string(),
        intent: CommandIntent::Brightness { level: 0.5 },
        reason: CommandFailure::Timeout,
    });
    match &effects[0] {
        LifxEffect::Rejected { code, .. } => assert_eq!(code, CODE_TIMEOUT),
        other => panic!("expected a rejection, got {other:?}"),
    }
    assert_eq!(reducer.state(), &before);
}

#[test]
fn zones_reject_switch_and_publish_no_power() {
    let mut reducer = ready();
    let effects = reducer.reduce(LifxInput::ZoneReply {
        mac: MAC,
        zone: ZoneState {
            count: 4,
            index: 0,
            hsbk: Hsbk::DEFAULT,
        },
    });
    let schemas = effects
        .iter()
        .find_map(|effect| match effect {
            LifxEffect::MountThing { schemas, .. } => Some(schemas.clone()),
            _ => None,
        })
        .expect("a zone mount");
    assert_eq!(
        schemas,
        vec![
            LifxSchema::Brightness,
            LifxSchema::Color,
            LifxSchema::ColorTemp
        ]
    );
    assert!(
        !effects.iter().any(|effect| matches!(
            effect,
            LifxEffect::EmitFact {
                fact: LifxFact::Switch(_),
                ..
            }
        )),
        "power is device-wide, so a zone publishes none"
    );

    let effects = reducer.reduce(LifxInput::SwitchRequest {
        path: "/lifx/kitchen-lamp/zones/0".to_string(),
        on: true,
    });
    match &effects[0] {
        LifxEffect::Rejected { code, .. } => assert_eq!(code, CODE_UNSUPPORTED),
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn wire_frames_and_direct_inputs_agree() {
    let frames = [
        (
            MessageType::StateService,
            LifxPayload::StateService {
                service: 1,
                port: u32::from(LIFX_UDP_PORT),
            },
        ),
        (
            MessageType::StateLabel,
            LifxPayload::StateLabel {
                label: Label::from_text("Kitchen Lamp"),
            },
        ),
        (
            MessageType::State,
            LifxPayload::State {
                hsbk: Hsbk::new(1, 2, 3, 4),
                power: 65_535,
                label: None,
            },
        ),
    ];

    let mut from_frames = reducer();
    for (message_type, payload) in frames {
        let bytes = encode_packet_vec(
            &PacketHeader::new(0, TargetField::Mac(MAC), 1, message_type, 0),
            &payload,
        )
        .expect("encodes");
        let decoded = decode_packet(&bytes).expect("decodes");
        let input =
            input_from_frame(MAC, &endpoint(), decoded.payload).expect("a modelled frame");
        from_frames.reduce(input);
    }

    let mut from_inputs = reducer();
    from_inputs.reduce(LifxInput::ServiceReply {
        mac: MAC,
        endpoint: endpoint(),
        service: 1,
        port: u32::from(LIFX_UDP_PORT),
    });
    from_inputs.reduce(LifxInput::LabelReply {
        mac: MAC,
        label: Label::from_text("Kitchen Lamp"),
    });
    from_inputs.reduce(LifxInput::StateReply {
        mac: MAC,
        state: LightState::new(Hsbk::new(1, 2, 3, 4), 65_535),
    });

    assert_eq!(from_frames.state(), from_inputs.state());
}

#[test]
fn observed_state_only_comes_from_state_reports() {
    assert_eq!(
        observed_from_payload(LifxPayload::StatePower { level: 0 }),
        Some(ObservedState::Power(0))
    );
    assert_eq!(observed_from_payload(LifxPayload::Unknown), None);
    assert_eq!(observed_from_payload(LifxPayload::Empty), None);
}

#[test]
fn locality_is_decided_without_a_resolver() {
    assert!(is_local_host("127.0.0.1"));
    assert!(is_local_host("10.1.2.3"));
    assert!(is_local_host("172.20.0.1"));
    assert!(is_local_host("192.168.0.9"));
    assert!(is_local_host("169.254.0.1"));
    assert!(!is_local_host("8.8.8.8"));
    assert!(!is_local_host("172.32.0.1"));
    assert!(!is_local_host("192.168.0.9:56700"));
    assert!(!is_local_host("localhost"));
    assert!(!is_local_host(""));
}

#[test]
fn slugs_are_bounded_and_safe() {
    assert_eq!(slugify_segment("Kitchen Lamp"), "kitchen-lamp");
    assert_eq!(slugify_segment(""), "light");
    assert!(slugify_segment(&"y".repeat(1_000)).len() <= 32);
    for hostile in ["../..", "/", "a b/c", "%2f", "nul\u{0}"] {
        let slug = slugify_segment(hostile);
        assert!(
            slug.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-'),
            "{hostile:?} produced {slug:?}"
        );
    }
}

#[test]
fn device_tracking_is_capped_and_deterministic() {
    let mut reducer = reducer();
    for index in 0u8..=255 {
        reducer.reduce(LifxInput::ServiceReply {
            mac: MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, index]),
            endpoint: endpoint(),
            service: 1,
            port: u32::from(LIFX_UDP_PORT),
        });
    }
    assert_eq!(reducer.state().devices().len(), MAX_DEVICES);
    let overflow = MacAddress::new([1, 2, 3, 4, 5, 6]);
    let effects = reducer.reduce(LifxInput::ServiceReply {
        mac: overflow,
        endpoint: endpoint(),
        service: 1,
        port: u32::from(LIFX_UDP_PORT),
    });
    assert!(effects.is_empty());
}

#[test]
fn the_free_reduce_function_never_touches_the_callers_state() {
    let state: LifxState = LifxState::new("/lifx", 1, 250);
    let (next, effects) = reduce(
        &state,
        LifxInput::Discover {
            endpoints: vec![LifxEndpoint::new("255.255.255.255", LIFX_UDP_PORT)],
        },
    );
    assert_eq!(effects.len(), 1);
    assert!(state.devices().is_empty(), "the input state is unchanged");
    assert!(next.devices().is_empty());
    assert_eq!(state.next_sequence(), 1);
    assert_eq!(next.next_sequence(), 2);
}

#[test]
fn hue_round_trips_through_the_wire_range() {
    for degrees in [0.0, 45.0, 90.0, 135.0, 180.0, 225.0, 270.0, 315.0] {
        let raw = hue_degrees_to_raw(degrees);
        let back = raw_to_hue_degrees(raw);
        assert!((back - degrees).abs() <= 0.01, "{degrees} -> {back}");
    }
}
