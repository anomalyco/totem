//! PASE: SPAKE2+ known-answer vectors, the PBKDF2 verifier vector, and full prover against
//! verifier handshakes with every way the peer can lie.

mod support;

use support::{hex, hex_array, TestRng, PASE_ITERATIONS, PASE_PASSCODE, PASE_SALT, PASE_VERIFIER};
use totem_matter::crypto::P256Point;
use totem_matter::ids::{ExchangeId, SecureSessionId};
use totem_matter::message::{ProtocolHeader, ProtocolId};
use totem_matter::onboarding::Passcode;
use totem_matter::pase::{
    Pake1, Pake2, Pake3, PaseError, PaseHandshake, PaseMessage, PaseSession, PaseVerifier,
    ProverInit, VerifierAwaitPake1,
};
use totem_matter::secure_channel::{
    PayloadError, Pbkdf2Iterations, Pbkdf2Salt, PbkdfParamResponse, PbkdfParameters,
    SecureChannelOpcode,
};
use totem_matter::secured::SessionRole;
use totem_matter::spake2p::{
    Prover, ProverSecrets, Spake2pError, Transcript, Verifier, VerifierSecrets,
};
use totem_matter::status::{GeneralCode, StatusReport};

#[test]
fn spake2p_known_answer_vectors() {
    for (i, v) in support::SPAKE_VECTORS.iter().enumerate() {
        let transcript = Transcript::new(
            v.context.as_bytes(),
            v.prover_identity.as_bytes(),
            v.verifier_identity.as_bytes(),
        );
        let secrets = ProverSecrets::from_scalars(&hex_array(v.w0), &hex_array(v.w1)).unwrap();
        let verifier_secrets = secrets.verifier().unwrap();
        assert_eq!(
            verifier_secrets.l().to_bytes().to_vec(),
            hex(v.l),
            "vector {i}: L"
        );

        let prover =
            Prover::with_scalar_bytes(transcript.clone(), secrets, &hex_array(v.x)).unwrap();
        assert_eq!(
            prover.share().to_bytes().to_vec(),
            hex(v.big_x),
            "vector {i}: X"
        );
        let verifier =
            Verifier::with_scalar_bytes(transcript, verifier_secrets, &hex_array(v.y)).unwrap();
        assert_eq!(
            verifier.share().to_bytes().to_vec(),
            hex(v.big_y),
            "vector {i}: Y"
        );

        let y = verifier.share().clone();
        let x = prover.share().clone();
        let p = prover.finish(&y).unwrap();
        let q = verifier.finish(&x).unwrap();
        for keys in [p.keys(), q.keys()] {
            assert_eq!(keys.z().to_vec(), hex(v.z), "vector {i}: Z");
            assert_eq!(keys.v().to_vec(), hex(v.v), "vector {i}: V");
            assert_eq!(keys.ka().to_vec(), hex(v.ka), "vector {i}: Ka");
            assert_eq!(keys.ke().to_vec(), hex(v.ke), "vector {i}: Ke");
            assert_eq!(keys.kca().to_vec(), hex(v.kca), "vector {i}: KcA");
            assert_eq!(keys.kcb().to_vec(), hex(v.kcb), "vector {i}: KcB");
        }
        assert_eq!(p.confirmation().to_vec(), hex(v.mac_kca), "vector {i}: cA");
        assert_eq!(q.confirmation().to_vec(), hex(v.mac_kcb), "vector {i}: cB");
        let ke_p = p.verify_peer(&q.confirmation()).unwrap();
        let ke_q = q.verify_peer(&p.confirmation()).unwrap();
        assert_eq!(ke_p.expose_secret(), ke_q.expose_secret());
        assert_eq!(ke_p.expose_secret().to_vec(), hex(v.ke));
    }
}

#[test]
fn pbkdf2_derivation_matches_the_connectedhomeip_verifier() {
    let secrets = ProverSecrets::derive(
        Passcode::new(PASE_PASSCODE).unwrap(),
        &Pbkdf2Salt::new(&hex(PASE_SALT)).unwrap(),
        Pbkdf2Iterations::new(PASE_ITERATIONS).unwrap(),
    );
    let verifier = secrets.verifier().unwrap();
    assert_eq!(verifier.to_bytes().to_vec(), hex(PASE_VERIFIER));
    let parsed = VerifierSecrets::from_bytes(&hex(PASE_VERIFIER)).unwrap();
    assert_eq!(parsed.to_bytes().to_vec(), hex(PASE_VERIFIER));
}

fn sid(raw: u16) -> SecureSessionId {
    SecureSessionId::new(raw).unwrap()
}

fn device(passcode: u32, iterations: u32) -> PaseVerifier {
    let salt = Pbkdf2Salt::new(&hex(PASE_SALT)).unwrap();
    let iterations = Pbkdf2Iterations::new(iterations).unwrap();
    let secrets = ProverSecrets::derive(Passcode::new(passcode).unwrap(), &salt, iterations);
    PaseVerifier::new(
        secrets.verifier().unwrap(),
        PbkdfParameters { iterations, salt },
        sid(0x0BB8),
        None,
    )
}

#[derive(Debug)]
struct Run {
    commissioner: PaseSession,
    device: PaseSession,
}

fn handshake(prover_passcode: u32, device_passcode: u32) -> Result<Run, PaseError> {
    let mut rng = TestRng::new(7);
    let mut device_rng = TestRng::new(8);
    let (await_resp, req) =
        ProverInit::new(Passcode::new(prover_passcode).unwrap(), sid(0x0064), None).start(&mut rng);
    assert_eq!(req.opcode, SecureChannelOpcode::PbkdfParamRequest);
    let (dev, resp) = device(device_passcode, 1000)
        .on_pbkdf_param_request(&req.payload, &mut device_rng)
        .unwrap();
    let (await_pake2, pake1) = await_resp.on_pbkdf_param_response(&resp.payload, &mut rng)?;
    assert_eq!(pake1.opcode, SecureChannelOpcode::PasePake1);
    let (dev, pake2) = dev.on_pake1(&pake1.payload, &mut device_rng)?;
    let (await_status, pake3) = await_pake2.on_pake2(&pake2.payload)?;
    let (device_session, status) = dev.on_pake3(&pake3.payload)?;
    let commissioner = await_status.on_status_report(&status.payload)?;
    Ok(Run {
        commissioner,
        device: device_session,
    })
}

#[test]
fn full_handshake_derives_matching_keys_and_opens_a_secured_message() {
    let run = handshake(PASE_PASSCODE, PASE_PASSCODE).unwrap();
    let (c, d) = (&run.commissioner, &run.device);
    assert_eq!(c.role, SessionRole::Initiator);
    assert_eq!(d.role, SessionRole::Responder);
    assert_eq!(c.keys.i2r().expose_secret(), d.keys.i2r().expose_secret());
    assert_eq!(c.keys.r2i().expose_secret(), d.keys.r2i().expose_secret());
    assert_eq!(
        c.keys.attestation_challenge().expose_secret(),
        d.keys.attestation_challenge().expose_secret()
    );
    assert_ne!(c.keys.i2r().expose_secret(), c.keys.r2i().expose_secret());
    assert_eq!(c.local_session_id, d.peer_session_id);
    assert_eq!(c.peer_session_id, d.local_session_id);

    let mut rng = TestRng::new(99);
    let mut commissioner = run.commissioner.into_secure_session(&mut rng);
    let mut device = run.device.into_secure_session(&mut rng);
    let protocol = ProtocolHeader {
        initiator: true,
        needs_ack: true,
        ack_counter: None,
        opcode: 0x08,
        exchange_id: ExchangeId::new(1),
        protocol: ProtocolId::INTERACTION_MODEL,
        secured_extensions: None,
    };
    let datagram = commissioner.seal(&protocol, b"ArmFailSafe").unwrap();
    assert_eq!(device.open(&datagram).unwrap().payload, b"ArmFailSafe");
    let reply = device.seal(&protocol, b"ok").unwrap();
    assert_eq!(commissioner.open(&reply).unwrap().payload, b"ok");
}

#[test]
fn wrong_passcode_fails_closed_at_the_verifier_confirmation() {
    let err = handshake(20202022, PASE_PASSCODE).unwrap_err();
    assert_eq!(err, PaseError::Spake2p(Spake2pError::ConfirmationFailed));
    assert_eq!(err.status_report(), Some(StatusReport::invalid_parameter()));
}

fn response_with(iterations: u32, salt_len: usize) -> Vec<u8> {
    // Encode a response by hand-building TLV so out-of-range values reach the decoder.
    use totem_matter::tlv::{TlvElement, TlvStructure, TlvValue};
    let params = TlvStructure::new()
        .with_context(1, TlvValue::UInt(u64::from(iterations)))
        .unwrap()
        .with_context(2, TlvValue::Bytes(vec![0x5A; salt_len]))
        .unwrap();
    let s = TlvStructure::new()
        .with_context(1, TlvValue::Bytes(vec![0; 32]))
        .unwrap()
        .with_context(2, TlvValue::Bytes(vec![1; 32]))
        .unwrap()
        .with_context(3, TlvValue::UInt(7))
        .unwrap()
        .with_context(4, TlvValue::Structure(params))
        .unwrap();
    TlvElement::anonymous(TlvValue::Structure(s)).to_bytes()
}

#[test]
fn pbkdf_iterations_and_salt_out_of_range_are_rejected() {
    for (iterations, salt_len) in [(999, 16), (100_001, 16), (0, 16), (1000, 15), (1000, 33)] {
        let mut rng = TestRng::new(3);
        let (await_resp, _) =
            ProverInit::new(Passcode::new(PASE_PASSCODE).unwrap(), sid(1), None).start(&mut rng);
        let err = await_resp
            .on_pbkdf_param_response(&response_with(iterations, salt_len), &mut rng)
            .unwrap_err();
        assert_eq!(
            err,
            PaseError::Payload(PayloadError::InvalidField(4)),
            "iterations {iterations}, salt {salt_len}"
        );
    }
    // The bounds themselves are accepted by the parser.
    assert!(Pbkdf2Iterations::new(1_000).is_some());
    assert!(Pbkdf2Iterations::new(100_000).is_some());
}

#[test]
fn response_that_does_not_echo_the_initiator_random_is_rejected() {
    let mut rng = TestRng::new(3);
    let (await_resp, req) =
        ProverInit::new(Passcode::new(PASE_PASSCODE).unwrap(), sid(1), None).start(&mut rng);
    let (_, resp) = device(PASE_PASSCODE, 1000)
        .on_pbkdf_param_request(&req.payload, &mut TestRng::new(4))
        .unwrap();
    let mut response = PbkdfParamResponse::decode(&resp.payload).unwrap();
    response.initiator_random[0] ^= 1;
    assert_eq!(
        await_resp
            .on_pbkdf_param_response(&response.encode(), &mut rng)
            .unwrap_err(),
        PaseError::RandomMismatch
    );
}

#[test]
fn response_without_pbkdf_parameters_is_rejected() {
    let mut rng = TestRng::new(3);
    let (await_resp, req) =
        ProverInit::new(Passcode::new(PASE_PASSCODE).unwrap(), sid(1), None).start(&mut rng);
    let (_, resp) = device(PASE_PASSCODE, 1000)
        .on_pbkdf_param_request(&req.payload, &mut TestRng::new(4))
        .unwrap();
    let mut response = PbkdfParamResponse::decode(&resp.payload).unwrap();
    response.pbkdf_parameters = None;
    assert_eq!(
        await_resp
            .on_pbkdf_param_response(&response.encode(), &mut rng)
            .unwrap_err(),
        PaseError::MissingPbkdfParameters
    );
}

/// Runs to the point where the prover holds a Pake2, and hands back both sides.
fn to_pake2() -> (
    totem_matter::pase::AwaitPake2,
    totem_matter::pase::VerifierAwaitPake3,
    PaseMessage,
) {
    let mut rng = TestRng::new(11);
    let mut device_rng = TestRng::new(12);
    let (await_resp, req) =
        ProverInit::new(Passcode::new(PASE_PASSCODE).unwrap(), sid(5), None).start(&mut rng);
    let (dev, resp): (VerifierAwaitPake1, _) = device(PASE_PASSCODE, 1000)
        .on_pbkdf_param_request(&req.payload, &mut device_rng)
        .unwrap();
    let (await_pake2, pake1) = await_resp
        .on_pbkdf_param_response(&resp.payload, &mut rng)
        .unwrap();
    let (dev, pake2) = dev.on_pake1(&pake1.payload, &mut device_rng).unwrap();
    (await_pake2, dev, pake2)
}

fn pake2_with_point(point: &[u8], cb: [u8; 32]) -> Vec<u8> {
    use totem_matter::tlv::{TlvElement, TlvStructure, TlvValue};
    let s = TlvStructure::new()
        .with_context(1, TlvValue::Bytes(point.to_vec()))
        .unwrap()
        .with_context(2, TlvValue::Bytes(cb.to_vec()))
        .unwrap();
    TlvElement::anonymous(TlvValue::Structure(s)).to_bytes()
}

#[test]
fn invalid_curve_points_in_pake2_are_rejected() {
    let (_, _, pake2) = to_pake2();
    let genuine = Pake2::decode(&pake2.payload).unwrap();
    let mut off_curve = genuine.pb.to_bytes();
    off_curve[64] ^= 1;
    let compressed = {
        let mut c = vec![0x02 | (genuine.pb.to_bytes()[64] & 1)];
        c.extend_from_slice(&genuine.pb.to_bytes()[1..33]);
        c
    };
    let candidates: Vec<Vec<u8>> = vec![
        off_curve.to_vec(),
        vec![0x00],                           // the identity
        vec![0u8; 65],                        // all zeros
        compressed,                           // valid point, wrong encoding
        genuine.pb.to_bytes()[..64].to_vec(), // truncated
    ];
    for bad in candidates {
        let (prover, _, _) = to_pake2();
        let err = prover
            .on_pake2(&pake2_with_point(&bad, genuine.cb))
            .unwrap_err();
        assert_eq!(
            err,
            PaseError::Spake2p(Spake2pError::InvalidShare),
            "point {bad:02x?}"
        );
    }
    assert!(P256Point::from_uncompressed(&off_curve).is_err());
}

#[test]
fn a_valid_but_substituted_pb_fails_confirmation() {
    let (prover, _, pake2) = to_pake2();
    let genuine = Pake2::decode(&pake2.payload).unwrap();
    // Another valid point (the generator).
    let g = hex(concat!(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    ));
    let err = prover
        .on_pake2(&pake2_with_point(&g, genuine.cb))
        .unwrap_err();
    assert_eq!(err, PaseError::Spake2p(Spake2pError::ConfirmationFailed));
}

#[test]
fn tampered_cb_is_rejected() {
    for byte in [0usize, 15, 31] {
        let (prover, _, pake2) = to_pake2();
        let mut decoded = Pake2::decode(&pake2.payload).unwrap();
        decoded.cb[byte] ^= 0x01;
        assert_eq!(
            prover.on_pake2(&decoded.encode()).unwrap_err(),
            PaseError::Spake2p(Spake2pError::ConfirmationFailed)
        );
    }
}

#[test]
fn tampered_ca_is_rejected_by_the_verifier() {
    let (prover, dev, pake2) = to_pake2();
    let (_, pake3) = prover.on_pake2(&pake2.payload).unwrap();
    let mut decoded = Pake3::decode(&pake3.payload).unwrap();
    decoded.ca[7] ^= 0x40;
    assert_eq!(
        dev.on_pake3(&decoded.encode()).unwrap_err(),
        PaseError::Spake2p(Spake2pError::ConfirmationFailed)
    );
}

#[test]
fn invalid_pa_is_rejected_by_the_verifier() {
    let mut device_rng = TestRng::new(12);
    let mut rng = TestRng::new(11);
    let (_, req) =
        ProverInit::new(Passcode::new(PASE_PASSCODE).unwrap(), sid(5), None).start(&mut rng);
    let (dev, _) = device(PASE_PASSCODE, 1000)
        .on_pbkdf_param_request(&req.payload, &mut device_rng)
        .unwrap();
    use totem_matter::tlv::{TlvElement, TlvStructure, TlvValue};
    let bad = TlvElement::anonymous(TlvValue::Structure(
        TlvStructure::new()
            .with_context(1, TlvValue::Bytes(vec![0x04; 65]))
            .unwrap(),
    ))
    .to_bytes();
    assert_eq!(
        dev.on_pake1(&bad, &mut device_rng).unwrap_err(),
        PaseError::Spake2p(Spake2pError::InvalidShare)
    );
}

#[test]
fn failure_status_report_ends_the_handshake() {
    let (prover, _, pake2) = to_pake2();
    let (await_status, _) = prover.on_pake2(&pake2.payload).unwrap();
    let err = await_status
        .on_status_report(&StatusReport::invalid_parameter().encode())
        .unwrap_err();
    assert_eq!(
        err,
        PaseError::PeerFailure {
            general: GeneralCode::FAILURE.get(),
            protocol_code: 2
        }
    );
    assert_eq!(err.status_report(), None);
}

#[test]
fn handshake_reducer_runs_to_established_and_fails_closed_out_of_order() {
    let mut rng = TestRng::new(21);
    let mut device_rng = TestRng::new(22);
    let state = PaseHandshake::new(Passcode::new(PASE_PASSCODE).unwrap(), sid(9), None);
    let (state, req) = state.step(None, &mut rng);
    let req = req.unwrap();
    let (dev, resp) = device(PASE_PASSCODE, 1000)
        .on_pbkdf_param_request(&req.payload, &mut device_rng)
        .unwrap();

    // Out of order: a Pake2 opcode while waiting for the PBKDF response.
    let (failed, report) = PaseHandshake::new(Passcode::new(PASE_PASSCODE).unwrap(), sid(9), None)
        .step(None, &mut rng)
        .0
        .step(
            Some((SecureChannelOpcode::PasePake2, &resp.payload)),
            &mut rng,
        );
    assert!(matches!(
        failed,
        PaseHandshake::Failed(PaseError::UnexpectedMessage {
            expected: 0x21,
            got: 0x23
        })
    ));
    assert_eq!(report.unwrap().opcode, SecureChannelOpcode::StatusReport);
    // Once failed, it stays failed.
    let (still, _) = failed.step(
        Some((SecureChannelOpcode::PbkdfParamResponse, &resp.payload)),
        &mut rng,
    );
    assert!(matches!(still, PaseHandshake::Failed(_)));

    let (state, pake1) = state.step(
        Some((SecureChannelOpcode::PbkdfParamResponse, &resp.payload)),
        &mut rng,
    );
    let (dev, pake2) = dev
        .on_pake1(&pake1.unwrap().payload, &mut device_rng)
        .unwrap();
    let (state, pake3) = state.step(
        Some((SecureChannelOpcode::PasePake2, &pake2.payload)),
        &mut rng,
    );
    let (_, status) = dev.on_pake3(&pake3.unwrap().payload).unwrap();
    let (state, nothing) = state.step(
        Some((SecureChannelOpcode::StatusReport, &status.payload)),
        &mut rng,
    );
    assert!(nothing.is_none());
    let PaseHandshake::Established(session) = state else {
        panic!("not established: {state:?}");
    };
    assert_eq!(session.peer_session_id, sid(0x0BB8));
    // Nothing more is accepted.
    let (after, _) = PaseHandshake::Established(session).step(
        Some((SecureChannelOpcode::StatusReport, &status.payload)),
        &mut rng,
    );
    assert!(matches!(after, PaseHandshake::Failed(PaseError::Finished)));
}

#[test]
fn pake_messages_round_trip_and_secrets_are_redacted() {
    let (prover, _, pake2) = to_pake2();
    let decoded = Pake2::decode(&pake2.payload).unwrap();
    assert_eq!(Pake2::decode(&decoded.encode()).unwrap(), decoded);
    let p1 = Pake1 {
        pa: decoded.pb.clone(),
    };
    assert_eq!(Pake1::decode(&p1.encode()).unwrap(), p1);
    assert!(format!("{prover:?}").contains("AwaitPake2"));
    let secrets = ProverSecrets::from_scalars(&[1; 32], &[2; 32]).unwrap();
    assert_eq!(format!("{secrets:?}"), "ProverSecrets(<redacted>)");
    let run = handshake(PASE_PASSCODE, PASE_PASSCODE).unwrap();
    let text = format!("{:?}", run.commissioner);
    assert!(text.contains("redacted"));
    let i2r = format!("{:?}", run.commissioner.keys.i2r().expose_secret());
    assert!(!text.contains(&i2r));
}

#[test]
fn spake2p_parties_wipe_their_ephemeral_scalars_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<totem_matter::spake2p::Prover>();
    assert_zeroize_on_drop::<totem_matter::spake2p::Verifier>();
    assert_zeroize_on_drop::<totem_matter::spake2p::ProverSecrets>();
    assert_zeroize_on_drop::<totem_matter::spake2p::DerivedKeys>();
}
