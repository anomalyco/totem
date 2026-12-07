//! Message header, protocol header and unsecured message framing, including a full
//! `PBKDFParamRequest` / `PBKDFParamResponse` exchange assembled byte by byte from the
//! Matter Core Specification (4.4 framing, 4.14.1 PASE payloads).

use totem_matter::ids::{
    ExchangeId, GroupId, IdError, MessageCounter, SecureSessionId, SessionId, VendorId, WireNodeId,
};
use totem_matter::message::{
    Addressing, Extensions, FrameError, MessageHeader, ProtocolHeader, ProtocolId, UnsecuredMessage,
};
use totem_matter::mrp::{ActiveThreshold, MrpInterval};
use totem_matter::secure_channel::{
    PayloadError, Pbkdf2Iterations, Pbkdf2Salt, PbkdfParamRequest, PbkdfParamResponse,
    PbkdfParameters, SecureChannelOpcode, SessionParameters,
};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .map(|b| (b as char).to_digit(16).unwrap() as u8)
        .collect();
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

const EPHEMERAL_NODE: u64 = 0x1122_3344_5566_7788;

fn initiator_random() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}

fn responder_random() -> [u8; 32] {
    std::array::from_fn(|i| 0xA0 + i as u8)
}

/// The commissioner's first PASE datagram, byte by byte.
fn pbkdf_request_datagram() -> Vec<u8> {
    concat(&[
        // Message header: flags S=1 DSIZ=0, session 0, security flags 0, counter 0x0A0B0C0D,
        // source node id = ephemeral initiator node id.
        &hex("04 0000 00 0d0c0b0a"),
        &hex("8877665544332211"),
        // Protocol header: I|R, opcode 0x20, exchange 0x1234, protocol 0x0000 (Secure Channel).
        &hex("05 20 3412 0000"),
        // pbkdfparamreq-struct
        &hex("15"),
        &hex("30 01 20"),
        &initiator_random(),
        &hex("25 02 2c01"), // initiatorSessionId = 300
        &hex("24 03 00"),   // passcodeId = 0
        &hex("28 04"),      // hasPBKDFParameters = false
        &hex("35 05"),      // initiatorSessionParams
        &hex("25 01 8813"), //   SESSION_IDLE_INTERVAL = 5000
        &hex("25 02 2c01"), //   SESSION_ACTIVE_INTERVAL = 300
        &hex("25 03 a00f"), //   SESSION_ACTIVE_THRESHOLD = 4000
        &hex("18"),
        &hex("18"),
    ])
}

/// The device's answer, byte by byte.
fn pbkdf_response_datagram() -> Vec<u8> {
    concat(&[
        // Message header: DSIZ=1 (node), session 0, counter 0x00000042, destination = the
        // initiator's ephemeral node id.
        &hex("01 0000 00 42000000"),
        &hex("8877665544332211"),
        // Protocol header: A|R (responder), opcode 0x21, exchange 0x1234, protocol 0,
        // acknowledging counter 0x0A0B0C0D.
        &hex("06 21 3412 0000 0d0c0b0a"),
        // pbkdfparamresp-struct
        &hex("15"),
        &hex("30 01 20"),
        &initiator_random(),
        &hex("30 02 20"),
        &responder_random(),
        &hex("25 03 efbe"), // responderSessionId = 0xBEEF
        &hex("35 04"),      // pbkdf_parameters
        &hex("25 01 e803"), //   iterations = 1000
        &hex("30 02 10"),   //   salt, 16 bytes
        b"SPAKE2P Key Salt",
        &hex("18"),
        &hex("35 05"),
        &hex("24 02 64"), //   SESSION_ACTIVE_INTERVAL = 100
        &hex("18"),
        &hex("18"),
    ])
}

#[test]
fn pbkdf_param_request_frame_decodes_field_by_field() {
    let bytes = pbkdf_request_datagram();
    let msg = UnsecuredMessage::decode(&bytes).unwrap();
    assert_eq!(msg.counter, MessageCounter::new(0x0A0B_0C0D));
    assert_eq!(msg.source, Some(WireNodeId::new(EPHEMERAL_NODE).unwrap()));
    assert_eq!(msg.destination, None);
    assert!(msg.protocol.initiator);
    assert!(msg.protocol.needs_ack);
    assert_eq!(msg.protocol.ack_counter, None);
    assert_eq!(
        SecureChannelOpcode::from_byte(msg.protocol.opcode),
        Some(SecureChannelOpcode::PbkdfParamRequest)
    );
    assert_eq!(msg.protocol.exchange_id, ExchangeId::new(0x1234));
    assert_eq!(msg.protocol.protocol, ProtocolId::SECURE_CHANNEL);

    let request = PbkdfParamRequest::decode(&msg.payload).unwrap();
    assert_eq!(request.initiator_random, initiator_random());
    assert_eq!(request.initiator_session_id.get(), 300);
    assert_eq!(request.passcode_id, 0);
    assert!(!request.has_pbkdf_parameters);
    let params = request.session_parameters.unwrap();
    assert_eq!(params.idle_interval, MrpInterval::from_millis(5000));
    assert_eq!(params.active_interval, MrpInterval::from_millis(300));
    assert_eq!(
        params.active_threshold,
        Some(ActiveThreshold::from_millis(4000))
    );
    assert_eq!(params.data_model_revision, None);
}

#[test]
fn pbkdf_param_request_frame_encodes_byte_for_byte() {
    let request = PbkdfParamRequest {
        initiator_random: initiator_random(),
        initiator_session_id: SecureSessionId::new(300).unwrap(),
        passcode_id: 0,
        has_pbkdf_parameters: false,
        session_parameters: Some(SessionParameters {
            idle_interval: MrpInterval::from_millis(5000),
            active_interval: MrpInterval::from_millis(300),
            active_threshold: Some(ActiveThreshold::from_millis(4000)),
            ..SessionParameters::default()
        }),
    };
    let msg = UnsecuredMessage {
        counter: MessageCounter::new(0x0A0B_0C0D),
        source: Some(WireNodeId::new(EPHEMERAL_NODE).unwrap()),
        destination: None,
        extensions: None,
        protocol: ProtocolHeader {
            initiator: true,
            needs_ack: true,
            ack_counter: None,
            opcode: SecureChannelOpcode::PbkdfParamRequest.byte(),
            exchange_id: ExchangeId::new(0x1234),
            protocol: ProtocolId::SECURE_CHANNEL,
            secured_extensions: None,
        },
        payload: request.encode(),
    };
    assert_eq!(msg.to_bytes(), pbkdf_request_datagram());
}

#[test]
fn pbkdf_param_response_frame_round_trips() {
    let bytes = pbkdf_response_datagram();
    let msg = UnsecuredMessage::decode(&bytes).unwrap();
    assert_eq!(msg.source, None);
    assert_eq!(
        msg.destination,
        Some(WireNodeId::new(EPHEMERAL_NODE).unwrap())
    );
    assert!(!msg.protocol.initiator);
    assert_eq!(
        msg.protocol.ack_counter,
        Some(MessageCounter::new(0x0A0B_0C0D))
    );
    assert_eq!(
        SecureChannelOpcode::from_byte(msg.protocol.opcode),
        Some(SecureChannelOpcode::PbkdfParamResponse)
    );

    let response = PbkdfParamResponse::decode(&msg.payload).unwrap();
    assert_eq!(response.initiator_random, initiator_random());
    assert_eq!(response.responder_random, responder_random());
    assert_eq!(response.responder_session_id.get(), 0xBEEF);
    let pbkdf = response.pbkdf_parameters.as_ref().unwrap();
    assert_eq!(pbkdf.iterations.get(), 1000);
    assert_eq!(pbkdf.salt.as_bytes(), b"SPAKE2P Key Salt");
    assert_eq!(
        response.session_parameters.unwrap().active_interval,
        MrpInterval::from_millis(100)
    );

    // Re-encoding the typed values reproduces the datagram exactly.
    assert_eq!(response.encode(), msg.payload);
    assert_eq!(msg.to_bytes(), bytes);

    let rebuilt = PbkdfParamResponse {
        pbkdf_parameters: Some(PbkdfParameters {
            iterations: Pbkdf2Iterations::new(1000).unwrap(),
            salt: Pbkdf2Salt::new(b"SPAKE2P Key Salt").unwrap(),
        }),
        ..response.clone()
    };
    assert_eq!(rebuilt, response);
}

#[test]
fn pbkdf_payloads_reject_out_of_range_members() {
    let base = pbkdf_response_datagram();
    let msg = UnsecuredMessage::decode(&base).unwrap();
    let payload = msg.payload;

    // Iterations 999 (below the floor).
    let mut bad = payload.clone();
    let at = bad
        .windows(4)
        .position(|w| w == hex("25 01 e8 03"))
        .unwrap();
    bad[at + 2..at + 4].copy_from_slice(&999u16.to_le_bytes());
    assert_eq!(
        PbkdfParamResponse::decode(&bad),
        Err(PayloadError::InvalidField(4))
    );

    // Responder session id 0.
    let mut bad = payload.clone();
    let at = bad
        .windows(4)
        .position(|w| w == hex("25 03 ef be"))
        .unwrap();
    bad[at + 2..at + 4].copy_from_slice(&[0, 0]);
    assert_eq!(
        PbkdfParamResponse::decode(&bad),
        Err(PayloadError::Id(IdError::ZeroSecureSessionId))
    );

    // A 31-byte initiator random.
    let request = UnsecuredMessage::decode(&pbkdf_request_datagram())
        .unwrap()
        .payload;
    let mut bad = request.clone();
    bad[3] = 31;
    bad.remove(4);
    assert_eq!(
        PbkdfParamRequest::decode(&bad),
        Err(PayloadError::InvalidField(1))
    );

    // Missing hasPBKDFParameters.
    let bad: Vec<u8> = {
        let at = request.windows(2).position(|w| w == hex("28 04")).unwrap();
        let mut v = request.clone();
        v.drain(at..at + 2);
        v
    };
    assert_eq!(
        PbkdfParamRequest::decode(&bad),
        Err(PayloadError::MissingField(4))
    );

    // Session id as an eight-octet unsigned integer still parses (non-minimal width).
    let mut wide = request.clone();
    let at = wide
        .windows(4)
        .position(|w| w == hex("25 02 2c 01"))
        .unwrap();
    wide.splice(at..at + 4, hex("27 02 2c01000000000000"));
    assert_eq!(
        PbkdfParamRequest::decode(&wide)
            .unwrap()
            .initiator_session_id
            .get(),
        300
    );

    assert_eq!(
        PbkdfParamRequest::decode(&hex("09")),
        Err(PayloadError::NotAStructure)
    );
    assert!(matches!(
        PbkdfParamRequest::decode(&hex("15")),
        Err(PayloadError::Tlv(_))
    ));
}

#[test]
fn every_truncation_of_the_handshake_frames_fails_cleanly() {
    for datagram in [pbkdf_request_datagram(), pbkdf_response_datagram()] {
        // Headers end at byte 16 (request) / 20 (response); every cut inside them is an error.
        for cut in 0..16 {
            assert!(
                UnsecuredMessage::decode(&datagram[..cut]).is_err(),
                "cut {cut}"
            );
        }
        // Cuts inside the payload leave the framing intact and the TLV incomplete.
        for cut in 20..datagram.len() {
            if let Ok(msg) = UnsecuredMessage::decode(&datagram[..cut]) {
                assert!(PbkdfParamRequest::decode(&msg.payload).is_err());
                assert!(PbkdfParamResponse::decode(&msg.payload).is_err());
            }
        }
    }
}

#[test]
fn group_message_header_round_trips() {
    let header = MessageHeader {
        addressing: Addressing::Group {
            session_id: SessionId::new(0x5A5A),
            source: WireNodeId::new(0xDEAD_BEEF).unwrap(),
            group: GroupId::new(0x0102).unwrap(),
        },
        control: false,
        counter: MessageCounter::new(7),
        extensions: None,
    };
    let mut bytes = Vec::new();
    header.encode(&mut bytes);
    assert_eq!(bytes, hex("06 5a5a 01 07000000 efbeadde00000000 0201"));
    let (decoded, rest) = MessageHeader::decode(&bytes).unwrap();
    assert_eq!(decoded, header);
    assert!(rest.is_empty());
}

#[test]
fn message_and_secured_extensions_round_trip() {
    let header = MessageHeader {
        addressing: Addressing::Unicast {
            session_id: SessionId::new(0x0102),
            source: None,
            destination: None,
        },
        control: true,
        counter: MessageCounter::new(u32::MAX),
        extensions: Some(Extensions::new(vec![1, 2, 3]).unwrap()),
    };
    let mut bytes = Vec::new();
    header.encode(&mut bytes);
    assert_eq!(bytes, hex("00 0201 60 ffffffff 0300 010203"));
    bytes.extend_from_slice(b"ciphertext");
    let (decoded, rest) = MessageHeader::decode(&bytes).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(rest, b"ciphertext");

    let protocol = ProtocolHeader {
        initiator: false,
        needs_ack: false,
        ack_counter: Some(MessageCounter::new(9)),
        opcode: 0x7F,
        exchange_id: ExchangeId::new(0xFFFF),
        protocol: ProtocolId {
            vendor: Some(VendorId::new(0xFFF1)),
            id: 0x0042,
        },
        secured_extensions: Some(Extensions::new(vec![0xAA]).unwrap()),
    };
    let mut bytes = Vec::new();
    protocol.encode(&mut bytes);
    assert_eq!(bytes, hex("1a 7f ffff f1ff 4200 09000000 0100 aa"));
    bytes.push(0x99);
    let (decoded, payload) = ProtocolHeader::decode(&bytes).unwrap();
    assert_eq!(decoded, protocol);
    assert_eq!(payload, [0x99]);

    assert_eq!(
        Extensions::new(vec![0; 65_536]),
        Err(FrameError::ExtensionsTooLong(65_536))
    );
}

#[test]
fn hostile_message_headers_are_rejected() {
    let cases: Vec<(&str, FrameError)> = vec![
        ("10 0000 00 00000000", FrameError::UnsupportedVersion(1)),
        ("03 0000 00 00000000", FrameError::ReservedDestinationSize),
        ("00 0000 02 00000000", FrameError::ReservedSessionType(2)),
        ("00 0000 80 00000000", FrameError::PrivacyUnsupported),
        // Group session without a source.
        (
            "02 0000 01 00000000 0100",
            FrameError::MalformedGroupAddressing,
        ),
        // Group session addressed to a node.
        (
            "05 0000 01 00000000 0100000000000000 0200000000000000",
            FrameError::MalformedGroupAddressing,
        ),
        // Unicast session addressed to a group.
        ("02 0000 00 00000000 0100", FrameError::UnicastToGroup),
        // Source node id zero.
        (
            "04 0000 00 00000000 0000000000000000",
            FrameError::Id(IdError::ZeroNodeId),
        ),
        // Group id zero.
        (
            "06 0000 01 00000000 0100000000000000 0000",
            FrameError::Id(IdError::ZeroGroupId),
        ),
        // Extensions flag with a length longer than the datagram.
        ("00 0000 20 00000000 0500 0102", FrameError::Truncated),
    ];
    for (input, expected) in cases {
        assert_eq!(
            MessageHeader::decode(&hex(input)).map(|_| ()),
            Err(expected),
            "{input}"
        );
    }
}

#[test]
fn unsecured_message_refuses_secure_sessions_and_control_messages() {
    let mut secure = pbkdf_request_datagram();
    secure[1] = 0x01;
    assert_eq!(
        UnsecuredMessage::decode(&secure),
        Err(FrameError::NotUnsecured)
    );
    let mut control = pbkdf_request_datagram();
    control[3] = 0x40;
    assert_eq!(
        UnsecuredMessage::decode(&control),
        Err(FrameError::NotUnsecured)
    );
}

#[test]
fn protocol_header_truncations_fail() {
    // V|R|A flags: vendor id and acknowledged counter present.
    let full = hex("16 7f ffff f1ff 4200 09000000");
    for cut in 0..full.len() {
        assert_eq!(
            ProtocolHeader::decode(&full[..cut]).map(|_| ()),
            Err(FrameError::Truncated),
            "cut {cut}"
        );
    }
    assert!(ProtocolHeader::decode(&full).is_ok());
}

#[test]
fn random_datagrams_never_panic() {
    let mut s = 0x0BAD_F00Du64;
    for _ in 0..50_000 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let len = (s % 48) as usize;
        let mut x = s;
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                (x >> 56) as u8
            })
            .collect();
        if let Ok(msg) = UnsecuredMessage::decode(&bytes) {
            assert_eq!(UnsecuredMessage::decode(&msg.to_bytes()).unwrap(), msg);
            let _ = PbkdfParamRequest::decode(&msg.payload);
            let _ = PbkdfParamResponse::decode(&msg.payload);
        }
        let _ = MessageHeader::decode(&bytes);
    }
}
