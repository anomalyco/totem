//! ASHv2 (UG101) codec vectors and the `AshLink` state machine over a fake clock.

use totem_zigbee::ash::{
    crc16_ccitt, randomize, stuff, unstuff, AshConfig, AshDecoder, AshError, AshFrame, AshLink,
    AshPayload, AshRole, ErrorCode, FrameNumber, Lfsr, LinkEvent, LinkFailure, LinkState,
    ResetCode, WindowSize, CANCEL, FLAG, MAX_FRAME_LEN, SUBSTITUTE,
};
use totem_zigbee::clock::Instant;

fn fnum(n: u8) -> FrameNumber {
    FrameNumber::new(n).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn decode_wire(bytes: &[u8]) -> Vec<Result<AshFrame, AshError>> {
    AshDecoder::new().push_bytes(bytes)
}

fn payload(bytes: &[u8]) -> AshPayload {
    AshPayload::new(bytes.to_vec()).unwrap()
}

#[test]
fn crc16_ccitt_matches_the_ug101_frames_and_the_standard_check_value() {
    assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);
    assert_eq!(crc16_ccitt(&[0xC0]), 0x38BC);
    assert_eq!(crc16_ccitt(&hex("C1 02 02")), 0x9B7B);
    // UG101's DATA examples without randomization: CRC over control and plain data.
    assert_eq!(crc16_ccitt(&hex("25 00 00 00 02")), 0x1AAD);
    assert_eq!(crc16_ccitt(&hex("53 00 80 00 02 02 11 30")), 0x6316);
}

#[test]
fn lfsr_sequence_starts_42_21_a8_54() {
    let seq: Vec<u8> = Lfsr::new().take(12).collect();
    assert_eq!(seq, hex("42 21 A8 54 2A 15 B2 59 94 4A 25 AA"));
}

#[test]
fn randomization_is_its_own_inverse() {
    let original: Vec<u8> = (0..=255u8).collect();
    let mut data = original.clone();
    randomize(&mut data);
    assert_ne!(data, original);
    randomize(&mut data);
    assert_eq!(data, original);
}

#[test]
fn rst_rstack_and_error_match_ug101() {
    assert_eq!(AshFrame::Rst.encode(), hex("C0 38 BC 7E"));
    assert_eq!(
        decode_wire(&hex("C1 02 02 9B 7B 7E")),
        vec![Ok(AshFrame::RstAck {
            version: 2,
            code: ResetCode::POWER_ON
        })]
    );
    let error = AshFrame::Error {
        version: 2,
        code: ErrorCode::EXCEEDED_MAX_ACK_TIMEOUTS,
    };
    assert_eq!(error.encode(), hex("C2 02 51 A8 BD 7E"));
    assert_eq!(decode_wire(&error.encode()), vec![Ok(error)]);
}

#[test]
fn data_frames_match_ug101_randomized_examples() {
    let first = AshFrame::Data {
        frame: fnum(2),
        retransmit: false,
        ack: fnum(5),
        payload: payload(&hex("00 00 00 02")),
    };
    assert_eq!(first.encode(), hex("25 42 21 A8 56 A6 09 7E"));
    assert_eq!(decode_wire(&first.encode()), vec![Ok(first)]);

    let second = AshFrame::Data {
        frame: fnum(5),
        retransmit: false,
        ack: fnum(3),
        payload: payload(&hex("00 80 00 02 02 11 30")),
    };
    // The randomized data field is 42 A1 A8 56 28 04 82; the CRC covers those bytes.
    let wire = second.encode();
    assert_eq!(wire[..8], hex("53 42 A1 A8 56 28 04 82")[..]);
    assert_eq!(wire[8..], [0x03, 0x2A, 0x7E]);
    assert_eq!(crc16_ccitt(&wire[..8]), 0x032A);
    assert_eq!(decode_wire(&second.encode()), vec![Ok(second)]);
}

#[test]
fn ack_and_nak_match_ug101_examples() {
    let cases = [
        (
            AshFrame::Ack {
                ack: fnum(1),
                not_ready: false,
            },
            "81 60 59 7E",
        ),
        (
            AshFrame::Ack {
                ack: fnum(6),
                not_ready: true,
            },
            "8E 91 B6 7E",
        ),
        (
            AshFrame::Nak {
                ack: fnum(6),
                not_ready: false,
            },
            "A6 34 DC 7E",
        ),
        (
            AshFrame::Nak {
                ack: fnum(5),
                not_ready: true,
            },
            "AD 85 B7 7E",
        ),
    ];
    for (frame, wire) in cases {
        assert_eq!(frame.encode(), hex(wire), "{frame:?}");
        assert_eq!(decode_wire(&hex(wire)), vec![Ok(frame)]);
    }
}

#[test]
fn byte_stuffing_escapes_every_reserved_byte_and_round_trips() {
    let raw = hex("7E 7D 11 13 18 1A 20 5E");
    let mut stuffed = Vec::new();
    stuff(&raw, &mut stuffed);
    assert_eq!(stuffed, hex("7D 5E 7D 5D 7D 31 7D 33 7D 38 7D 3A 20 5E"));
    assert_eq!(unstuff(&stuffed).unwrap(), raw);
    assert_eq!(unstuff(&hex("01 7D")), Err(AshError::DanglingEscape));
    assert_eq!(unstuff(&hex("01 18 02")), Err(AshError::Substituted));
}

#[test]
fn a_data_frame_with_reserved_bytes_survives_the_wire() {
    // Payload bytes chosen so that, after randomization, reserved values appear.
    let mut data = hex("7E 7D 11 13 18 1A 7E 7D");
    randomize(&mut data);
    let frame = AshFrame::Data {
        frame: fnum(0),
        retransmit: true,
        ack: fnum(7),
        payload: payload(&data),
    };
    let wire = frame.encode();
    assert_eq!(wire.iter().filter(|b| **b == FLAG).count(), 1);
    assert_eq!(decode_wire(&wire), vec![Ok(frame)]);
}

#[test]
fn malformed_frames_fail_cleanly() {
    let mut bad_crc = hex("C1 02 02 9B 7C");
    bad_crc.push(FLAG);
    assert!(matches!(
        decode_wire(&bad_crc)[..],
        [Err(AshError::BadCrc { .. })]
    ));

    assert_eq!(
        decode_wire(&hex("01 02 7E")),
        vec![Err(AshError::TooShort(2))]
    );

    let unknown = {
        let mut raw = vec![0xC3];
        raw.extend(crc16_ccitt(&[0xC3]).to_be_bytes());
        let mut wire = Vec::new();
        stuff(&raw, &mut wire);
        wire.push(FLAG);
        wire
    };
    assert_eq!(
        decode_wire(&unknown),
        vec![Err(AshError::UnknownControl(0xC3))]
    );

    // An ACK must carry no data.
    let long_ack = {
        let raw = [0x81, 0x00];
        let mut v = raw.to_vec();
        v.extend(crc16_ccitt(&raw).to_be_bytes());
        v.push(FLAG);
        v
    };
    assert!(matches!(
        decode_wire(&long_ack)[..],
        [Err(AshError::BadLength {
            control: 0x81,
            len: 1
        })]
    ));

    // A DATA field below three bytes is not an EZSP frame.
    let short_data = {
        let raw = [0x00, 0x42, 0x21];
        let mut v = raw.to_vec();
        v.extend(crc16_ccitt(&raw).to_be_bytes());
        v.push(FLAG);
        v
    };
    assert_eq!(
        decode_wire(&short_data),
        vec![Err(AshError::PayloadLength(2))]
    );

    assert_eq!(
        AshPayload::new(vec![0; 221]).unwrap_err(),
        AshError::PayloadLength(221)
    );
}

#[test]
fn oversized_runs_are_bounded_and_reported_once() {
    let mut wire = vec![0x55; MAX_FRAME_LEN * 4];
    wire.push(FLAG);
    wire.extend(AshFrame::Rst.encode());
    assert_eq!(
        decode_wire(&wire),
        vec![Err(AshError::Oversized), Ok(AshFrame::Rst)]
    );
}

#[test]
fn cancel_discards_and_substitute_poisons_the_frame_in_progress() {
    let mut wire = hex("25 42 21");
    wire.push(CANCEL);
    wire.extend(AshFrame::Rst.encode());
    assert_eq!(decode_wire(&wire), vec![Ok(AshFrame::Rst)]);

    let mut wire = hex("C0 38");
    wire.push(SUBSTITUTE);
    wire.extend(hex("BC 7E"));
    assert_eq!(decode_wire(&wire), vec![Err(AshError::Substituted)]);

    // XON/XOFF inside a frame are flow control, not data.
    assert_eq!(
        decode_wire(&hex("C0 11 38 13 BC 7E")),
        vec![Ok(AshFrame::Rst)]
    );
}

#[test]
fn frame_and_window_numbers_are_bounded() {
    assert_eq!(FrameNumber::new(8), Err(AshError::FrameNumber(8)));
    assert_eq!(fnum(7).next(), fnum(0));
    assert_eq!(fnum(6).distance_to(fnum(1)), 3);
    assert!(WindowSize::new(0).is_err());
    assert!(WindowSize::new(8).is_err());
    assert_eq!(WindowSize::new(7).unwrap(), WindowSize::MAX);
}

// ---- link ----

fn t(ms: u64) -> Instant {
    Instant::from_millis(ms)
}

/// Moves every pending transmit chunk from `from` into `to`.
fn carry(from: &mut AshLink, to: &mut AshLink, now: Instant) -> usize {
    let mut moved = 0;
    while let Some(bytes) = from.poll_transmit() {
        to.handle_bytes(&bytes, now);
        moved += 1;
    }
    moved
}

fn settle(host: &mut AshLink, ncp: &mut AshLink, now: Instant) {
    for _ in 0..16 {
        if carry(host, ncp, now) + carry(ncp, host, now) == 0 {
            return;
        }
    }
    panic!("links did not settle");
}

fn drain(link: &mut AshLink) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| link.poll_transmit()).collect()
}

fn received(link: &mut AshLink) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| link.poll_received())
        .map(AshPayload::into_bytes)
        .collect()
}

fn connected_pair(config: AshConfig) -> (AshLink, AshLink) {
    let mut host = AshLink::new(config, t(0));
    let mut ncp = AshLink::new(
        AshConfig {
            role: AshRole::Ncp,
            ..config
        },
        t(0),
    );
    let first = host.poll_transmit().unwrap();
    assert_eq!(
        first,
        hex("1A C0 38 BC 7E"),
        "host starts with CANCEL then RST"
    );
    ncp.handle_bytes(&first, t(0));
    settle(&mut host, &mut ncp, t(0));
    assert_eq!(host.state(), LinkState::Connected);
    assert_eq!(ncp.state(), LinkState::Connected);
    assert_eq!(
        host.poll_event(),
        Some(LinkEvent::Connected(Some(ResetCode::SOFTWARE)))
    );
    assert_eq!(ncp.poll_event(), Some(LinkEvent::Connected(None)));
    (host, ncp)
}

#[test]
fn reset_handshake_then_data_flows_both_ways_and_is_acknowledged() {
    let (mut host, mut ncp) = connected_pair(AshConfig::default());
    host.send(payload(b"\x00\x00\x00\x0d"), t(10)).unwrap();
    ncp.send(payload(b"\x00\x80\x00\x0d\x02\x30\x74"), t(10))
        .unwrap();
    settle(&mut host, &mut ncp, t(10));
    assert_eq!(received(&mut ncp), vec![b"\x00\x00\x00\x0d".to_vec()]);
    assert_eq!(
        received(&mut host),
        vec![b"\x00\x80\x00\x0d\x02\x30\x74".to_vec()]
    );
    assert_eq!(host.in_flight(), 0);
    assert_eq!(ncp.in_flight(), 0);
    assert_eq!(host.poll_timeout(), None);
}

#[test]
fn lost_data_is_retransmitted_with_the_retransmit_flag_after_the_ack_timeout() {
    let (mut host, mut ncp) = connected_pair(AshConfig::default());
    host.send(payload(&[1, 2, 3]), t(100)).unwrap();
    let lost = drain(&mut host);
    assert_eq!(lost.len(), 1);
    assert_eq!(host.poll_timeout(), Some(t(1_700)));

    host.handle_timeout(t(1_699));
    assert!(drain(&mut host).is_empty(), "nothing before the deadline");

    host.handle_timeout(t(1_700));
    let resent = drain(&mut host);
    assert_eq!(resent.len(), 1);
    match &decode_wire(&resent[0])[..] {
        [Ok(AshFrame::Data {
            retransmit: true,
            frame,
            ..
        })] => assert_eq!(*frame, fnum(0)),
        other => panic!("expected a retransmitted DATA, got {other:?}"),
    }
    // The timeout doubles: 1600 -> 3200 ms.
    assert_eq!(host.poll_timeout(), Some(t(4_900)));

    ncp.handle_bytes(&resent[0], t(1_701));
    settle(&mut host, &mut ncp, t(1_701));
    assert_eq!(received(&mut ncp), vec![vec![1, 2, 3]]);
    assert_eq!(host.in_flight(), 0);
    assert_eq!(host.stats().retransmissions, 1);
}

#[test]
fn out_of_order_data_draws_one_nak_and_go_back_n_recovers() {
    let (mut host, mut ncp) = connected_pair(AshConfig::default());
    host.send(payload(&[0xA0, 0, 0]), t(0)).unwrap();
    host.send(payload(&[0xA1, 0, 0]), t(0)).unwrap();
    host.send(payload(&[0xA2, 0, 0]), t(0)).unwrap();
    let frames = drain(&mut host);
    assert_eq!(frames.len(), 3);
    // Frame 0 is lost; 1 and 2 arrive.
    ncp.handle_bytes(&frames[1], t(1));
    ncp.handle_bytes(&frames[2], t(1));
    let replies = drain(&mut ncp);
    assert_eq!(replies.len(), 1, "one NAK, not one per bad frame");
    assert_eq!(
        decode_wire(&replies[0]),
        vec![Ok(AshFrame::Nak {
            ack: fnum(0),
            not_ready: false
        })]
    );
    assert_eq!(ncp.stats().naks_sent, 1);
    host.handle_bytes(&replies[0], t(2));
    settle(&mut host, &mut ncp, t(2));
    assert_eq!(
        received(&mut ncp),
        vec![vec![0xA0, 0, 0], vec![0xA1, 0, 0], vec![0xA2, 0, 0]]
    );
    assert_eq!(host.in_flight(), 0);
}

#[test]
fn a_duplicate_retransmission_is_acknowledged_but_delivered_once() {
    let (mut host, mut ncp) = connected_pair(AshConfig::default());
    host.send(payload(&[9, 9, 9]), t(0)).unwrap();
    let original = drain(&mut host);
    ncp.handle_bytes(&original[0], t(1));
    let _ack_lost = drain(&mut ncp);
    host.handle_timeout(t(1_600));
    let resent = drain(&mut host);
    ncp.handle_bytes(&resent[0], t(1_601));
    assert_eq!(received(&mut ncp), vec![vec![9, 9, 9]]);
    assert_eq!(ncp.stats().duplicates, 1);
    settle(&mut host, &mut ncp, t(1_602));
    assert_eq!(host.in_flight(), 0);
}

#[test]
fn the_window_limits_outstanding_frames() {
    let config = AshConfig {
        window: WindowSize::new(2).unwrap(),
        ..AshConfig::default()
    };
    let (mut host, mut ncp) = connected_pair(config);
    for i in 0..5u8 {
        host.send(payload(&[i, 0, 0]), t(0)).unwrap();
    }
    assert_eq!(drain(&mut host).len(), 2);
    assert_eq!(host.in_flight(), 2);
    // Redeliver by retransmitting after timeout, then let everything flow.
    host.handle_timeout(t(1_600));
    settle(&mut host, &mut ncp, t(1_600));
    assert_eq!(received(&mut ncp).len(), 5);
    assert_eq!(host.in_flight(), 0);
}

#[test]
fn the_backlog_is_bounded_and_sending_needs_a_connection() {
    let config = AshConfig {
        max_backlog: 2,
        window: WindowSize::new(1).unwrap(),
        ..AshConfig::default()
    };
    let mut unconnected = AshLink::new(config, t(0));
    assert_eq!(
        unconnected.send(payload(&[0, 0, 0]), t(0)),
        Err(AshError::NotConnected)
    );

    let (mut host, _ncp) = connected_pair(config);
    host.send(payload(&[0, 0, 0]), t(0)).unwrap(); // in flight
    host.send(payload(&[1, 0, 0]), t(0)).unwrap(); // backlog 1
    host.send(payload(&[2, 0, 0]), t(0)).unwrap(); // backlog 2
    assert_eq!(
        host.send(payload(&[3, 0, 0]), t(0)),
        Err(AshError::Backpressure)
    );
}

#[test]
fn repeated_ack_timeouts_fail_the_link() {
    let (mut host, _ncp) = connected_pair(AshConfig::default());
    host.send(payload(&[1, 1, 1]), t(0)).unwrap();
    drain(&mut host);
    let mut now = 0;
    for _ in 0..5 {
        now = host.poll_timeout().unwrap().as_millis();
        host.handle_timeout(t(now));
        drain(&mut host);
    }
    assert_eq!(host.state(), LinkState::Failed(LinkFailure::AckTimeout));
    assert_eq!(
        host.poll_event(),
        Some(LinkEvent::Failed(LinkFailure::AckTimeout))
    );
    assert_eq!(host.poll_timeout(), None);
    assert!(now >= 1_600 + 3_200 * 4);
}

#[test]
fn an_unanswered_reset_is_retried_then_fails() {
    let mut host = AshLink::new(AshConfig::default(), t(0));
    assert_eq!(drain(&mut host).len(), 1);
    host.handle_timeout(t(3_200));
    assert_eq!(drain(&mut host), vec![hex("1A C0 38 BC 7E")]);
    host.handle_timeout(t(6_400));
    assert_eq!(drain(&mut host).len(), 1);
    host.handle_timeout(t(9_600));
    assert_eq!(host.state(), LinkState::Failed(LinkFailure::ResetTimeout));
    host.reset(t(10_000));
    assert_eq!(host.state(), LinkState::Resetting);
}

#[test]
fn an_ncp_reset_or_error_while_connected_fails_the_host_link() {
    let (mut host, _ncp) = connected_pair(AshConfig::default());
    host.handle_bytes(&hex("C1 02 02 9B 7B 7E"), t(5));
    assert_eq!(
        host.state(),
        LinkState::Failed(LinkFailure::NcpReset(ResetCode::POWER_ON))
    );

    let (mut host, _ncp) = connected_pair(AshConfig::default());
    host.handle_bytes(&hex("C2 02 51 A8 BD 7E"), t(5));
    assert_eq!(
        host.state(),
        LinkState::Failed(LinkFailure::NcpError(ErrorCode::EXCEEDED_MAX_ACK_TIMEOUTS))
    );
}

#[test]
fn an_rstack_with_the_wrong_version_is_refused() {
    let mut host = AshLink::new(AshConfig::default(), t(0));
    let frame = AshFrame::RstAck {
        version: 3,
        code: ResetCode::SOFTWARE,
    };
    host.handle_bytes(&frame.encode(), t(1));
    assert_eq!(
        host.state(),
        LinkState::Failed(LinkFailure::UnsupportedVersion(3))
    );
}

#[test]
fn corrupted_bytes_on_a_connected_link_draw_a_nak() {
    let (mut host, mut ncp) = connected_pair(AshConfig::default());
    host.send(payload(&[5, 5, 5]), t(0)).unwrap();
    let mut wire = drain(&mut host).remove(0);
    wire[1] ^= 0x01;
    ncp.handle_bytes(&wire, t(1));
    assert_eq!(ncp.stats().bad_frames, 1);
    let replies = drain(&mut ncp);
    assert_eq!(
        decode_wire(&replies[0]),
        vec![Ok(AshFrame::Nak {
            ack: fnum(0),
            not_ready: false
        })]
    );
    host.handle_bytes(&replies[0], t(2));
    settle(&mut host, &mut ncp, t(2));
    assert_eq!(received(&mut ncp), vec![vec![5, 5, 5]]);
}
