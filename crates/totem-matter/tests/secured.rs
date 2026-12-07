//! Secured unicast messages: AES-128-CCM framing against connectedhomeip's encrypted
//! message vectors, tamper rejection, send counters and the replay window.

mod support;

use support::{hex, hex_array, TestRng};
use totem_matter::ids::{ExchangeId, MessageCounter, NodeId, SecureSessionId, SessionId};
use totem_matter::message::{Addressing, MessageHeader, ProtocolHeader, ProtocolId};
use totem_matter::secret::{Aes128Key, AttestationChallenge, SessionKeys};
use totem_matter::secured::{
    nonce, NonceNodeId, ReplayError, ReplayWindow, SecureError, SecureSession, SecuredMessage,
    SendCounter, SessionIdentity, SessionRole, MAX_INITIAL_COUNTER, MIC_LEN,
};

/// connectedhomeip `TestSessionManagerDispatch.cpp`: "secure pase message (short payload)".
const CHIP_KEY: &str = "5eded244e5532b3cdc23409dbad052d2";
const CHIP_PLAIN: &str = "00b80b0039300000 0564ee0e207d 1122334455";
const CHIP_ENCRYPTED: &str =
    "00b80b0039300000 5a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4a7";
const CHIP_ENCRYPTED_EMPTY: &str = "00b80b0039300000 5a989ae42e8d847f535c3007e6150cd65867f2b817db";

fn key(text: &str) -> Aes128Key {
    Aes128Key::from_bytes(hex_array(text))
}

fn protocol() -> ProtocolHeader {
    ProtocolHeader {
        initiator: true,
        needs_ack: true,
        ack_counter: None,
        opcode: 0x08,
        exchange_id: ExchangeId::new(0x1234),
        protocol: ProtocolId::INTERACTION_MODEL,
        secured_extensions: None,
    }
}

fn message(session: u16, counter: u32) -> SecuredMessage {
    SecuredMessage {
        header: MessageHeader {
            addressing: Addressing::Unicast {
                session_id: SessionId::new(session),
                source: None,
                destination: None,
            },
            control: false,
            counter: MessageCounter::new(counter),
            extensions: None,
        },
        protocol: protocol(),
        payload: b"read OnOff".to_vec(),
    }
}

#[test]
fn nonce_is_security_flags_counter_le_then_source_node_le() {
    let n = nonce(
        0x01,
        MessageCounter::new(0x1234_5679),
        NonceNodeId::from(NodeId::new(2).unwrap()),
    );
    assert_eq!(n.to_vec(), hex("01 79563412 0200000000000000"));
    // connectedhomeip's PASE vector nonce.
    let n = nonce(0x00, MessageCounter::new(12345), NonceNodeId::UNSPECIFIED);
    assert_eq!(n.to_vec(), hex("00 39300000 0000000000000000"));
}

#[test]
fn opens_connectedhomeip_pase_vectors() {
    let opened = SecuredMessage::open(
        &hex(CHIP_ENCRYPTED),
        &key(CHIP_KEY),
        NonceNodeId::UNSPECIFIED,
    )
    .unwrap();
    assert_eq!(opened.header.addressing.session_id(), SessionId::new(3000));
    assert_eq!(opened.header.counter, MessageCounter::new(12345));
    assert_eq!(opened.payload, hex("1122334455"));
    let mut plain = opened.header.to_bytes();
    opened.protocol.encode(&mut plain);
    plain.extend_from_slice(&opened.payload);
    assert_eq!(plain, hex(CHIP_PLAIN));

    let empty = SecuredMessage::open(
        &hex(CHIP_ENCRYPTED_EMPTY),
        &key(CHIP_KEY),
        NonceNodeId::UNSPECIFIED,
    )
    .unwrap();
    assert!(empty.payload.is_empty());
}

#[test]
fn seals_connectedhomeip_pase_vector_byte_for_byte() {
    let opened = SecuredMessage::open(
        &hex(CHIP_ENCRYPTED),
        &key(CHIP_KEY),
        NonceNodeId::UNSPECIFIED,
    )
    .unwrap();
    let sealed = opened
        .seal(&key(CHIP_KEY), NonceNodeId::UNSPECIFIED)
        .unwrap();
    assert_eq!(sealed, hex(CHIP_ENCRYPTED));
}

#[test]
fn connectedhomeip_wrong_mic_vector_is_rejected() {
    let mut bad = hex(CHIP_ENCRYPTED);
    *bad.last_mut().unwrap() = 0xaa;
    assert_eq!(
        SecuredMessage::open(&bad, &key(CHIP_KEY), NonceNodeId::UNSPECIFIED),
        Err(SecureError::AuthenticationFailed)
    );
}

#[test]
fn seal_open_round_trip_and_layout() {
    let k = key("000102030405060708090a0b0c0d0e0f");
    let msg = message(0x0042, 77);
    let sealed = msg.seal(&k, NonceNodeId::UNSPECIFIED).unwrap();
    let header_len = msg.header.to_bytes().len();
    assert_eq!(&sealed[..header_len], msg.header.to_bytes().as_slice());
    assert!(sealed.len() >= header_len + MIC_LEN);
    // The payload is not visible in the clear.
    assert!(!sealed.windows(10).any(|w| w == b"read OnOff"));
    let opened = SecuredMessage::open(&sealed, &k, NonceNodeId::UNSPECIFIED).unwrap();
    assert_eq!(opened, msg);
}

#[test]
fn every_single_bit_flip_fails_authentication() {
    let k = key("000102030405060708090a0b0c0d0e0f");
    let sealed = message(0x0042, 77)
        .seal(&k, NonceNodeId::UNSPECIFIED)
        .unwrap();
    for byte in 0..sealed.len() {
        for bit in 0..8 {
            let mut tampered = sealed.clone();
            tampered[byte] ^= 1 << bit;
            let result = SecuredMessage::open(&tampered, &k, NonceNodeId::UNSPECIFIED);
            assert!(
                result.is_err(),
                "flip of byte {byte} bit {bit} was accepted"
            );
        }
    }
}

#[test]
fn tampered_aad_fails_authentication() {
    let k = key("000102030405060708090a0b0c0d0e0f");
    let mut sealed = message(0x0042, 77)
        .seal(&k, NonceNodeId::UNSPECIFIED)
        .unwrap();
    // Session id low byte (AAD only, not in the nonce).
    sealed[1] ^= 0x01;
    assert_eq!(
        SecuredMessage::open(&sealed, &k, NonceNodeId::UNSPECIFIED),
        Err(SecureError::AuthenticationFailed)
    );
}

#[test]
fn tampered_ciphertext_fails_authentication() {
    let k = key("000102030405060708090a0b0c0d0e0f");
    let mut sealed = message(0x0042, 77)
        .seal(&k, NonceNodeId::UNSPECIFIED)
        .unwrap();
    let at = sealed.len() - MIC_LEN - 1;
    sealed[at] ^= 0x80;
    assert_eq!(
        SecuredMessage::open(&sealed, &k, NonceNodeId::UNSPECIFIED),
        Err(SecureError::AuthenticationFailed)
    );
}

#[test]
fn rewritten_counter_fails_authentication() {
    let k = key("000102030405060708090a0b0c0d0e0f");
    let mut sealed = message(0x0042, 77)
        .seal(&k, NonceNodeId::UNSPECIFIED)
        .unwrap();
    // Counter bytes 4..8: rewrite 77 to 78. Both nonce and AAD change.
    sealed[4] = 78;
    assert_eq!(
        SecuredMessage::open(&sealed, &k, NonceNodeId::UNSPECIFIED),
        Err(SecureError::AuthenticationFailed)
    );
}

#[test]
fn wrong_key_or_wrong_nonce_node_fails_authentication() {
    let k = key("000102030405060708090a0b0c0d0e0f");
    let sealed = message(0x0042, 77)
        .seal(&k, NonceNodeId::from(NodeId::new(5).unwrap()))
        .unwrap();
    assert_eq!(
        SecuredMessage::open(&sealed, &k, NonceNodeId::UNSPECIFIED),
        Err(SecureError::AuthenticationFailed)
    );
    assert_eq!(
        SecuredMessage::open(
            &sealed,
            &key("ff0102030405060708090a0b0c0d0e0f"),
            NonceNodeId::from(NodeId::new(5).unwrap())
        ),
        Err(SecureError::AuthenticationFailed)
    );
    assert!(SecuredMessage::open(&sealed, &k, NonceNodeId::from(NodeId::new(5).unwrap())).is_ok());
}

#[test]
fn unsecured_session_and_short_input_are_refused() {
    let k = key("000102030405060708090a0b0c0d0e0f");
    assert_eq!(
        message(0, 1).seal(&k, NonceNodeId::UNSPECIFIED),
        Err(SecureError::UnsecuredSession)
    );
    let sealed = message(9, 1).seal(&k, NonceNodeId::UNSPECIFIED).unwrap();
    assert_eq!(
        SecuredMessage::open(&sealed[..sealed.len() - 20], &k, NonceNodeId::UNSPECIFIED),
        Err(SecureError::Truncated)
    );
}

#[test]
fn replay_window_trusts_first_and_rejects_duplicates() {
    let mut w = ReplayWindow::new();
    assert_eq!(w.max_counter(), None);
    w.accept(MessageCounter::new(1000)).unwrap();
    assert_eq!(
        w.accept(MessageCounter::new(1000)),
        Err(ReplayError::Duplicate(1000))
    );
    w.accept(MessageCounter::new(1001)).unwrap();
    // Out of order but inside the window: accepted once.
    w.accept(MessageCounter::new(990)).unwrap();
    assert_eq!(
        w.accept(MessageCounter::new(990)),
        Err(ReplayError::Duplicate(990))
    );
    assert_eq!(
        w.accept(MessageCounter::new(1000)),
        Err(ReplayError::Duplicate(1000))
    );
}

#[test]
fn replay_window_edges() {
    let mut w = ReplayWindow::synchronized(MessageCounter::new(100));
    assert_eq!(
        w.accept(MessageCounter::new(100)),
        Err(ReplayError::Duplicate(100))
    );
    // max - 32 is the oldest the window remembers; max - 33 is behind it.
    w.accept(MessageCounter::new(68)).unwrap();
    assert_eq!(
        w.accept(MessageCounter::new(68)),
        Err(ReplayError::Duplicate(68))
    );
    assert_eq!(
        w.accept(MessageCounter::new(67)),
        Err(ReplayError::BehindWindow(67))
    );
}

#[test]
fn replay_window_slides_and_rolls_over_its_bitmap() {
    let mut w = ReplayWindow::new();
    for c in 1..=40 {
        w.accept(MessageCounter::new(c)).unwrap();
    }
    for c in 8..=40 {
        assert_eq!(
            w.check(MessageCounter::new(c)),
            Err(ReplayError::Duplicate(c))
        );
    }
    assert_eq!(
        w.check(MessageCounter::new(7)),
        Err(ReplayError::BehindWindow(7))
    );
    // Jump exactly one window ahead: the old max stays remembered at the far edge.
    w.accept(MessageCounter::new(72)).unwrap();
    assert_eq!(
        w.check(MessageCounter::new(40)),
        Err(ReplayError::Duplicate(40))
    );
    assert!(w.check(MessageCounter::new(41)).is_ok());
    assert!(w.check(MessageCounter::new(71)).is_ok());
    // Jump far past the window: everything before falls behind it.
    w.accept(MessageCounter::new(1_000_000)).unwrap();
    assert_eq!(
        w.check(MessageCounter::new(72)),
        Err(ReplayError::BehindWindow(72))
    );
    assert!(w.check(MessageCounter::new(999_999)).is_ok());
    assert!(w.check(MessageCounter::new(999_968)).is_ok());
    // Near the top of the counter space.
    w.accept(MessageCounter::new(u32::MAX)).unwrap();
    assert_eq!(
        w.check(MessageCounter::new(u32::MAX)),
        Err(ReplayError::Duplicate(u32::MAX))
    );
    assert!(w.check(MessageCounter::new(u32::MAX - 1)).is_ok());
}

#[test]
fn checked_but_uncommitted_counters_do_not_move_the_window() {
    let mut w = ReplayWindow::new();
    w.accept(MessageCounter::new(10)).unwrap();
    let fresh = w.check(MessageCounter::new(500)).unwrap();
    assert_eq!(fresh.counter(), MessageCounter::new(500));
    // Not committed (as if the MIC failed): 11 is still fine and 500 is still fresh.
    assert!(w.check(MessageCounter::new(11)).is_ok());
    assert!(w.check(MessageCounter::new(500)).is_ok());
}

#[test]
fn send_counter_starts_in_range_and_refuses_to_wrap() {
    let mut rng = TestRng::new(1);
    for _ in 0..200 {
        let mut c = SendCounter::random(&mut rng);
        let first = c.next_counter().unwrap().get();
        assert!((1..=MAX_INITIAL_COUNTER).contains(&first));
    }
    let mut c = SendCounter::starting_at(MessageCounter::new(u32::MAX - 1));
    assert_eq!(c.next_counter().unwrap().get(), u32::MAX - 1);
    assert_eq!(c.next_counter().unwrap().get(), u32::MAX);
    assert_eq!(c.next_counter(), Err(SecureError::CounterExhausted));
    assert_eq!(c.next_counter(), Err(SecureError::CounterExhausted));
}

fn session_pair() -> (SecureSession, SecureSession) {
    let keys = || {
        SessionKeys::from_parts(
            Aes128Key::from_bytes([0x11; 16]),
            Aes128Key::from_bytes([0x22; 16]),
            AttestationChallenge::from_bytes([0x33; 16]),
        )
    };
    let a = SecureSessionId::new(100).unwrap();
    let b = SecureSessionId::new(200).unwrap();
    let initiator = SecureSession::with_counter(
        SessionRole::Initiator,
        keys(),
        SessionIdentity {
            local_session_id: a,
            peer_session_id: b,
            local_node: NonceNodeId::UNSPECIFIED,
            peer_node: NonceNodeId::UNSPECIFIED,
        },
        SendCounter::starting_at(MessageCounter::new(5000)),
    );
    let responder = SecureSession::with_counter(
        SessionRole::Responder,
        keys(),
        SessionIdentity {
            local_session_id: b,
            peer_session_id: a,
            local_node: NonceNodeId::UNSPECIFIED,
            peer_node: NonceNodeId::UNSPECIFIED,
        },
        SendCounter::starting_at(MessageCounter::new(9000)),
    );
    (initiator, responder)
}

#[test]
fn session_pair_exchanges_both_ways_and_drops_replays() {
    let (mut initiator, mut responder) = session_pair();
    let d1 = initiator.seal(&protocol(), b"hello").unwrap();
    let d2 = initiator.seal(&protocol(), b"again").unwrap();
    assert_eq!(responder.open(&d2).unwrap().payload, b"again");
    assert_eq!(responder.open(&d1).unwrap().payload, b"hello");
    assert_eq!(
        responder.open(&d1).unwrap_err(),
        SecureError::Replay(ReplayError::Duplicate(5000))
    );
    let back = responder.seal(&protocol(), b"reply").unwrap();
    assert_eq!(initiator.open(&back).unwrap().payload, b"reply");
    // A responder cannot open its own message (wrong session id and wrong key).
    let own = responder.seal(&protocol(), b"x").unwrap();
    assert!(responder.open(&own).is_err());
}

#[test]
fn forged_message_does_not_advance_the_replay_window() {
    let (mut initiator, mut responder) = session_pair();
    let genuine = initiator.seal(&protocol(), b"genuine").unwrap();
    let mut forged = genuine.clone();
    // Push the counter far ahead and break the MIC.
    forged[4..8].copy_from_slice(&4_000_000_000u32.to_le_bytes());
    assert_eq!(
        responder.open(&forged).unwrap_err(),
        SecureError::AuthenticationFailed
    );
    // The genuine message is still fresh.
    assert_eq!(responder.open(&genuine).unwrap().payload, b"genuine");
}

#[test]
fn key_debug_output_is_redacted() {
    let keys = SessionKeys::from_parts(
        Aes128Key::from_bytes([0xAB; 16]),
        Aes128Key::from_bytes([0xCD; 16]),
        AttestationChallenge::from_bytes([0xEF; 16]),
    );
    let text = format!("{keys:?}");
    assert!(text.contains("redacted"));
    assert!(!text.contains("171") && !text.to_lowercase().contains("ab, "));
    let (initiator, _) = session_pair();
    assert!(format!("{initiator:?}").contains("redacted"));
}
