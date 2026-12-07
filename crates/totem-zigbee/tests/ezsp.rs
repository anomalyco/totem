//! EZSP (UG100) frame formats, version-gated layouts and typed commands.

use totem_zigbee::ezsp::{
    ApsEndpoint, ApsFrame, ApsOptions, ApsPayload, Callback, CallbackKind, Command, DeviceUpdate,
    Direction, EzspError, EzspFrame, EzspVersion, FrameControl, FrameFormat, FrameId,
    IncomingMessage, IncomingMessageType, InitialSecurityState, JoinDecision, MessageTag,
    NetworkParameters, Response, SendUnicast, Status, TrustCenterJoin, VersionInfo, MAX_FRAME_LEN,
};
use totem_zigbee::ids::{
    ClusterId, EndpointId, Eui64, ExtendedPanId, IdError, NetworkKey, PanId, PermitJoinSecs,
    ProfileId, RadioChannel, ShortAddr, TxPower, UnicastAddr,
};

fn v(n: u8) -> EzspVersion {
    EzspVersion::new(n).unwrap()
}

#[test]
fn versions_8_to_14_only() {
    for raw in 0..=255u8 {
        assert_eq!(
            EzspVersion::new(raw).is_ok(),
            (8..=14).contains(&raw),
            "{raw}"
        );
    }
    assert!(!v(13).uses_sl_status());
    assert!(v(14).uses_sl_status());
}

#[test]
fn the_first_version_command_uses_the_legacy_format() {
    let frame = EzspFrame {
        sequence: 0,
        control: FrameControl::COMMAND,
        frame_id: FrameId::VERSION,
        parameters: vec![14],
    };
    assert_eq!(
        frame.encode(FrameFormat::Legacy).unwrap(),
        vec![0x00, 0x00, 0x00, 0x0E]
    );
    assert_eq!(
        frame.encode(FrameFormat::Extended).unwrap(),
        vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x0E]
    );
    let permit = EzspFrame {
        frame_id: FrameId::PERMIT_JOINING,
        ..frame
    };
    assert_eq!(
        permit.encode(FrameFormat::Legacy),
        Err(EzspError::NotLegacy(0x0022))
    );
}

#[test]
fn legacy_and_extended_responses_decode() {
    let (legacy, format) = EzspFrame::decode(&[0x00, 0x80, 0x00, 0x0D, 0x02, 0x30, 0x74]).unwrap();
    assert_eq!(format, FrameFormat::Legacy);
    assert_eq!(legacy.control.direction, Direction::Response);
    assert_eq!(
        VersionInfo::decode(&legacy.parameters).unwrap(),
        VersionInfo {
            protocol_version: 13,
            stack_type: 2,
            stack_version: 0x7430
        }
    );

    let (ext, format) = EzspFrame::decode(&[0x07, 0x90, 0x01, 0x19, 0x00, 0x90]).unwrap();
    assert_eq!(format, FrameFormat::Extended);
    assert_eq!(ext.sequence, 7);
    assert_eq!(ext.frame_id, FrameId::STACK_STATUS_HANDLER);
    assert_eq!(ext.control.callback, CallbackKind::Asynchronous);
    assert_eq!(
        Callback::decode(ext.frame_id, &ext.parameters, v(13)).unwrap(),
        Callback::StackStatus(Status::NetworkUp)
    );
}

#[test]
fn frame_control_round_trips() {
    for byte in 0..=255u8 {
        let decoded = FrameControl::from_byte(byte).to_byte();
        if byte & 0x80 == 0 {
            // Commands carry only the network index and sleep mode.
            assert_eq!(decoded, byte & 0x63, "{byte:#04x}");
        } else if byte & 0x18 != 0x18 {
            assert_eq!(decoded, byte, "{byte:#04x}");
        }
    }
    assert_eq!(FrameControl::ASYNC_CALLBACK.to_byte(), 0x90);
    assert_eq!(FrameControl::RESPONSE.to_byte(), 0x80);
}

#[test]
fn secured_padded_and_unknown_formats_are_refused() {
    assert_eq!(
        EzspFrame::decode(&[0, 0x80, 0x81, 0x00, 0x00]).unwrap_err(),
        EzspError::SecuredFrame
    );
    assert_eq!(
        EzspFrame::decode(&[0, 0x80, 0x41, 0x00, 0x00]).unwrap_err(),
        EzspError::SecuredFrame
    );
    assert_eq!(
        EzspFrame::decode(&[0, 0x80, 0x02, 0x00, 0x00]).unwrap_err(),
        EzspError::FrameFormat(0x02)
    );
    assert_eq!(
        EzspFrame::decode(&[0, 0x80]).unwrap_err(),
        EzspError::Truncated("EZSP frame")
    );
    assert_eq!(
        EzspFrame::decode(&[0, 0x80, 0x01, 0x00]).unwrap_err(),
        EzspError::Truncated("EZSP frame id")
    );
    assert_eq!(
        EzspFrame::decode(&vec![0; MAX_FRAME_LEN + 1]).unwrap_err(),
        EzspError::FrameTooLong(MAX_FRAME_LEN + 1)
    );
}

#[test]
fn permit_joining_takes_permit_join_secs_and_refuses_255_on_the_wire() {
    let cmd = Command::PermitJoining(PermitJoinSecs::new(60).unwrap());
    assert_eq!(cmd.frame_id(), FrameId::PERMIT_JOINING);
    assert_eq!(cmd.encode_parameters(v(13)).unwrap(), vec![60]);
    assert_eq!(
        Command::decode(FrameId::PERMIT_JOINING, &[60], v(13)).unwrap(),
        cmd
    );
    assert_eq!(
        Command::decode(FrameId::PERMIT_JOINING, &[255], v(13)).unwrap_err(),
        EzspError::Id(IdError::PermitJoinForever)
    );
}

#[test]
fn statuses_normalize_across_ember_and_sl_status() {
    for (status, ember, sl) in [
        (Status::Success, 0x00, 0x0000),
        (Status::NetworkUp, 0x90, 0x0015),
        (Status::NetworkDown, 0x91, 0x0016),
        (Status::NotJoined, 0x93, 0x0017),
    ] {
        assert_eq!(status.raw(v(13)), ember);
        assert_eq!(status.raw(v(14)), sl);
        assert_eq!(Status::from_raw(ember, v(8)), status);
        assert_eq!(Status::from_raw(sl, v(14)), status);
    }
    assert_eq!(
        Response::decode(FrameId::NETWORK_INIT, &[0x93], v(13)).unwrap(),
        Response::Status(Status::NotJoined)
    );
    assert_eq!(
        Response::decode(FrameId::NETWORK_INIT, &[0x17, 0, 0, 0], v(14)).unwrap(),
        Response::Status(Status::NotJoined)
    );
    assert!(matches!(
        Response::decode(FrameId::NETWORK_INIT, &[0x93], v(14)),
        Err(EzspError::Truncated(_))
    ));
    assert!(matches!(
        Response::decode(FrameId::NETWORK_INIT, &[0x93, 0], v(13)),
        Err(EzspError::TrailingBytes { .. })
    ));
}

fn aps(cluster: u16) -> ApsFrame {
    ApsFrame {
        profile: ProfileId::HOME_AUTOMATION,
        cluster: ClusterId::new(cluster),
        source: ApsEndpoint::Endpoint(EndpointId::application(1).unwrap()),
        destination: ApsEndpoint::Endpoint(EndpointId::application(11).unwrap()),
        options: ApsOptions::UNICAST_DEFAULT,
        group_id: 0,
        sequence: 0,
    }
}

#[test]
fn send_unicast_layout_differs_by_version() {
    let cmd = Command::SendUnicast(SendUnicast {
        destination: UnicastAddr::new(0x1234).unwrap(),
        aps: aps(0x0006),
        tag: MessageTag(7),
        payload: ApsPayload::new(vec![0x01, 0x05, 0x01]).unwrap(),
    });
    let v13 = cmd.encode_parameters(v(13)).unwrap();
    let v14 = cmd.encode_parameters(v(14)).unwrap();
    assert_eq!(
        v13,
        vec![
            0x00, 0x34, 0x12, // direct, destination
            0x04, 0x01, 0x06, 0x00, 0x01, 0x0B, 0x40, 0x01, 0x00, 0x00, 0x00, // aps
            0x07, // tag (u8)
            0x03, 0x01, 0x05, 0x01,
        ]
    );
    assert_eq!(v14.len(), v13.len() + 1, "v14 tag is 16-bit");
    assert_eq!(
        Command::decode(FrameId::SEND_UNICAST, &v13, v(13)).unwrap(),
        cmd
    );
    assert_eq!(
        Command::decode(FrameId::SEND_UNICAST, &v14, v(14)).unwrap(),
        cmd
    );
    assert_eq!(
        Response::decode(FrameId::SEND_UNICAST, &[0x00, 0x2A], v(13)).unwrap(),
        Response::SendUnicast {
            status: Status::Success,
            aps_sequence: 0x2A
        }
    );
    assert!(ApsPayload::new(vec![0; ApsPayload::MAX + 1]).is_err());
}

#[test]
fn incoming_message_layout_differs_by_version() {
    let message = IncomingMessage {
        kind: IncomingMessageType::Unicast,
        aps: aps(0x0402),
        last_hop_lqi: 200,
        last_hop_rssi: -60,
        sender: UnicastAddr::new(0x1234).unwrap(),
        sender_eui64: None,
        payload: ApsPayload::new(vec![0x18, 0x01, 0x0A, 0x00, 0x00, 0x29, 0x66, 0x08]).unwrap(),
    };
    let cb = Callback::IncomingMessage(message.clone());
    for n in 8..=13 {
        let bytes = cb.encode(v(n)).unwrap();
        assert_eq!(
            Callback::decode(FrameId::INCOMING_MESSAGE_HANDLER, &bytes, v(n)).unwrap(),
            cb
        );
    }
    let eui: Eui64 = "00:0d:6f:00:0a:bc:de:f0".parse().unwrap();
    let v14 = Callback::IncomingMessage(IncomingMessage {
        sender_eui64: Some(eui),
        ..message
    });
    let bytes = v14.encode(v(14)).unwrap();
    assert_eq!(bytes.len(), cb.encode(v(13)).unwrap().len() + 12);
    assert_eq!(
        Callback::decode(FrameId::INCOMING_MESSAGE_HANDLER, &bytes, v(14)).unwrap(),
        v14
    );
    // A declared length longer than the bytes present is refused.
    let mut short = cb.encode(v(13)).unwrap();
    short.pop();
    assert!(Callback::decode(FrameId::INCOMING_MESSAGE_HANDLER, &short, v(13)).is_err());
}

#[test]
fn trust_center_join_round_trips() {
    let cb = Callback::TrustCenterJoin(TrustCenterJoin {
        node: UnicastAddr::new(0x4C2A).unwrap(),
        eui64: "00:15:8d:00:01:02:03:04".parse().unwrap(),
        update: DeviceUpdate::UnsecuredJoin,
        decision: JoinDecision::UsePreconfiguredKey,
        parent: ShortAddr::COORDINATOR,
    });
    let bytes = cb.encode(v(13)).unwrap();
    assert_eq!(
        bytes,
        vec![0x2A, 0x4C, 0x04, 0x03, 0x02, 0x01, 0x00, 0x8D, 0x15, 0x00, 0x01, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        Callback::decode(FrameId::TRUST_CENTER_JOIN_HANDLER, &bytes, v(13)).unwrap(),
        cb
    );
}

#[test]
fn security_state_encodes_keys_but_never_prints_them() {
    let key_bytes = [0xAB; 16];
    let state = InitialSecurityState::coordinator(NetworkKey::new(key_bytes).unwrap());
    assert_eq!(state.bitmask, 0x0B84);
    let text = format!("{:?}", Command::SetInitialSecurityState(state));
    assert!(text.contains("<redacted>"));
    assert!(
        !text.contains("171") && !text.to_lowercase().contains("ab, ab"),
        "{text}"
    );

    let state = InitialSecurityState::coordinator(NetworkKey::new(key_bytes).unwrap());
    let bytes = Command::SetInitialSecurityState(state)
        .encode_parameters(v(13))
        .unwrap();
    assert_eq!(bytes.len(), 2 + 16 + 16 + 1 + 8);
    assert_eq!(&bytes[2..18], b"ZigBeeAlliance09");
    assert_eq!(&bytes[18..34], &key_bytes);
    match Command::decode(FrameId::SET_INITIAL_SECURITY_STATE, &bytes, v(13)).unwrap() {
        Command::SetInitialSecurityState(decoded) => {
            assert_eq!(decoded.network_key, NetworkKey::new(key_bytes).unwrap());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn form_network_parameters_round_trip_with_a_consistent_channel_mask() {
    let params = NetworkParameters {
        extended_pan_id: ExtendedPanId::new([0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD])
            .unwrap(),
        pan_id: PanId::new(0x1A62).unwrap(),
        tx_power: TxPower::new(5).unwrap(),
        channel: RadioChannel::new(15).unwrap(),
        nwk_manager: ShortAddr::COORDINATOR,
        nwk_update_id: 0,
    };
    let cmd = Command::FormNetwork(params);
    let bytes = cmd.encode_parameters(v(13)).unwrap();
    assert_eq!(bytes.len(), 8 + 2 + 1 + 1 + 1 + 2 + 1 + 4);
    assert_eq!(&bytes[bytes.len() - 4..], &0x0000_8000u32.to_le_bytes());
    assert_eq!(
        Command::decode(FrameId::FORM_NETWORK, &bytes, v(13)).unwrap(),
        cmd
    );

    let mut bad_channel = bytes.clone();
    bad_channel[11] = 27;
    assert_eq!(
        Command::decode(FrameId::FORM_NETWORK, &bad_channel, v(13)).unwrap_err(),
        EzspError::Id(IdError::ChannelOutOfRange(27))
    );
    let mut bad_pan = bytes;
    bad_pan[8] = 0xFF;
    bad_pan[9] = 0xFF;
    assert_eq!(
        Command::decode(FrameId::FORM_NETWORK, &bad_pan, v(13)).unwrap_err(),
        EzspError::Id(IdError::ReservedPanId(0xFFFF))
    );
}

#[test]
fn aps_endpoints_are_classified_totally() {
    assert_eq!(
        ApsEndpoint::from_u8(0),
        ApsEndpoint::Endpoint(EndpointId::ZDO)
    );
    assert_eq!(ApsEndpoint::from_u8(242), ApsEndpoint::GreenPower);
    assert_eq!(ApsEndpoint::from_u8(255), ApsEndpoint::Broadcast);
    assert_eq!(ApsEndpoint::from_u8(241), ApsEndpoint::Reserved(241));
    for raw in 0..=255u8 {
        assert_eq!(ApsEndpoint::from_u8(raw).to_u8(), raw);
    }
}
