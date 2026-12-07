//! CASE: full initiator against responder handshakes (Sigma1/2/3 and Sigma2Resume), and
//! every way a responder can lie (wrong fabric, wrong node, forged signature, tampered
//! TBEData2, off-curve ephemeral key, untrusted chain).

mod support;

use rand_core::{TryCryptoRng, TryRng};
use support::{hex, hex_array, TestRng, NOW_UNIX};
use totem_matter::case::{
    destination_id, resumed_session_keys, session_keys, sigma1_resume_mic, sigma2_key,
    sigma2_resume_mic, sigma3_key, AwaitSigma2, CaseCredentials, CaseError, CaseHandshake,
    CaseInitiator, CaseMessage, CaseResponder, CaseSession, ResponderAwaitSigma3, ResponderReply,
    ResumptionId, ResumptionRecord, Sigma1, Sigma2, Sigma2Resume,
};
use totem_matter::cert::{
    generate_rcac, issue_noc, CaseAuthTag, CertError, CertValidity, MatterCert, NocParams,
    RcacParams, VerifiedCsr,
};
use totem_matter::clock::UnixTime;
use totem_matter::crypto::{CryptoError, EphemeralKey, P256Point, PrivateKey};
use totem_matter::ids::{ExchangeId, FabricId, NodeId, SecureSessionId};
use totem_matter::message::{ProtocolHeader, ProtocolId};
use totem_matter::secret::{compressed_fabric_id, Ipk, RootKey, SharedSecret};
use totem_matter::secure_channel::{PayloadError, SecureChannelOpcode};
use totem_matter::secured::SessionRole;
use totem_matter::status::{secure_channel_code, StatusReport};
use totem_matter::tlv::{TlvElement, TlvStructure, TlvTag, TlvValue};

const FABRIC: u64 = 0xFAB0_0000_0000_0001;
const HUB: u64 = 0x0000_0000_0001_B0B0;
const DEVICE: u64 = 0x0000_0000_0000_0022;
const ADMIN_CAT: u32 = 0xFFFF_0001;

fn now() -> UnixTime {
    UnixTime::from_unix_seconds(NOW_UNIX)
}

fn validity(seconds: Option<u32>) -> CertValidity {
    CertValidity::from_unix(UnixTime::from_unix_seconds(NOW_UNIX - 86_400), seconds).unwrap()
}

fn epoch_key() -> Ipk {
    Ipk::from_bytes([
        0x4a, 0x71, 0xcd, 0xd7, 0xb2, 0xa3, 0xca, 0x90, 0x24, 0xf9, 0x6f, 0x3c, 0x96, 0xa1, 0x9d,
        0xee,
    ])
}

struct Root {
    rcac: MatterCert,
    key: RootKey,
}

fn root(rng: &mut TestRng, rcac_id: u64, scoped_to: Option<u64>) -> Root {
    let (rcac, key) = generate_rcac(
        rng,
        RcacParams {
            rcac_id,
            fabric_id: scoped_to.map(|f| FabricId::new(f).unwrap()),
            validity: validity(Some(10 * 365 * 86_400)),
        },
    )
    .unwrap();
    Root { rcac, key }
}

/// A node on `fabric` with `node_id`, its NOC issued by `issuer`. The operational IPK is
/// derived from the epoch key unless `ipk` is given (an attacker who stole the hub's IPK).
fn node_on(
    rng: &mut TestRng,
    issuer: &Root,
    fabric: u64,
    node_id: u64,
    cats: Vec<CaseAuthTag>,
    noc_seconds: Option<u32>,
    ipk: Option<Ipk>,
) -> (CaseCredentials, PrivateKey) {
    let key = PrivateKey::generate(rng);
    let noc = issue_noc(
        rng,
        &issuer.key,
        &issuer.rcac,
        &VerifiedCsr::for_own_key(&key),
        &NocParams {
            node_id: NodeId::new(node_id).unwrap(),
            fabric_id: FabricId::new(fabric).unwrap(),
            case_auth_tags: cats,
            validity: validity(noc_seconds),
        },
    )
    .unwrap();
    let creds = match ipk {
        Some(ipk) => CaseCredentials::new(issuer.rcac.clone(), None, noc, ipk),
        None => CaseCredentials::from_epoch_key(issuer.rcac.clone(), None, noc, &epoch_key()),
    };
    (creds.unwrap(), key)
}

fn node(
    rng: &mut TestRng,
    root: &Root,
    node_id: u64,
    cats: Vec<CaseAuthTag>,
) -> (CaseCredentials, PrivateKey) {
    node_on(rng, root, FABRIC, node_id, cats, Some(365 * 86_400), None)
}

/// The hub's operational IPK on `root` / `FABRIC`.
fn operational_ipk(root: &Root, fabric: u64) -> Ipk {
    let cfid =
        compressed_fabric_id(root.rcac.public_key(), FabricId::new(fabric).unwrap()).unwrap();
    epoch_key().operational(cfid).unwrap()
}

fn sid(raw: u16) -> SecureSessionId {
    SecureSessionId::new(raw).unwrap()
}

fn device_id() -> NodeId {
    NodeId::new(DEVICE).unwrap()
}

struct World {
    rng: TestRng,
    hub: CaseCredentials,
    hub_key: PrivateKey,
    device: CaseCredentials,
    device_key: PrivateKey,
}

fn world(seed: u64) -> World {
    let mut rng = TestRng::new(seed);
    let fabric_root = root(&mut rng, 1, Some(FABRIC));
    let (hub, hub_key) = node(
        &mut rng,
        &fabric_root,
        HUB,
        vec![CaseAuthTag::new(ADMIN_CAT).unwrap()],
    );
    let (device, device_key) = node(&mut rng, &fabric_root, DEVICE, vec![]);
    World {
        rng,
        hub,
        hub_key,
        device,
        device_key,
    }
}

fn initiator(w: &World) -> CaseInitiator {
    CaseInitiator::new(w.hub.clone(), device_id(), sid(0x1111), None)
}

fn responder(w: &World) -> CaseResponder {
    CaseResponder::new(w.device.clone(), sid(0x2222), None)
}

fn expect_sigma2(reply: ResponderReply) -> (ResponderAwaitSigma3, CaseMessage) {
    match reply {
        ResponderReply::Sigma2(next, m) => (*next, m),
        ResponderReply::Resumed(..) => panic!("expected a full Sigma2"),
    }
}

/// Runs a full handshake and returns (initiator session, responder session).
fn full_handshake(w: &mut World) -> (CaseSession, CaseSession) {
    let (await2, sigma1) = initiator(w).start(&mut w.rng).unwrap();
    assert_eq!(sigma1.opcode, SecureChannelOpcode::CaseSigma1);
    let reply = responder(w)
        .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
        .unwrap();
    let (await3, sigma2) = expect_sigma2(reply);
    assert_eq!(sigma2.opcode, SecureChannelOpcode::CaseSigma2);
    let (await_status, sigma3) = await2
        .on_sigma2(&sigma2.payload, &w.hub_key, Some(now()))
        .unwrap();
    assert_eq!(sigma3.opcode, SecureChannelOpcode::CaseSigma3);
    let (device_session, status) = await3.on_sigma3(&sigma3.payload, Some(now())).unwrap();
    assert_eq!(status.opcode, SecureChannelOpcode::StatusReport);
    let hub_session = await_status.on_status_report(&status.payload).unwrap();
    (hub_session, device_session)
}

fn assert_same_keys(a: &CaseSession, b: &CaseSession) {
    assert_eq!(a.keys.i2r().expose_secret(), b.keys.i2r().expose_secret());
    assert_eq!(a.keys.r2i().expose_secret(), b.keys.r2i().expose_secret());
    assert_eq!(
        a.keys.attestation_challenge().expose_secret(),
        b.keys.attestation_challenge().expose_secret()
    );
    assert_ne!(a.keys.i2r().expose_secret(), a.keys.r2i().expose_secret());
}

fn im_header() -> ProtocolHeader {
    ProtocolHeader {
        initiator: true,
        needs_ack: true,
        ack_counter: None,
        opcode: 0x02,
        exchange_id: ExchangeId::new(7),
        protocol: ProtocolId::INTERACTION_MODEL,
        secured_extensions: None,
    }
}

/// Rebuilds a TLV structure payload with member `tag` replaced by `value`.
fn replace_member(payload: &[u8], tag: u8, value: TlvValue) -> Vec<u8> {
    let TlvValue::Structure(s) = TlvElement::decode(payload).unwrap().value else {
        panic!("not a structure")
    };
    let mut out = TlvStructure::new();
    for m in s.members() {
        let v = if m.tag == TlvTag::Context(tag) {
            value.clone()
        } else {
            m.value.clone()
        };
        out.push(m.tag, v).unwrap();
    }
    TlvElement::anonymous(TlvValue::Structure(out)).to_bytes()
}

#[test]
fn full_sigma_handshake_agrees_on_keys_identities_and_resumption() {
    let mut w = world(1);
    let (hub, device) = full_handshake(&mut w);
    assert_same_keys(&hub, &device);

    assert_eq!(hub.role, SessionRole::Initiator);
    assert_eq!(device.role, SessionRole::Responder);
    assert_eq!(hub.local_session_id, sid(0x1111));
    assert_eq!(hub.peer_session_id, sid(0x2222));
    assert_eq!(device.peer_session_id, sid(0x1111));
    assert_eq!(hub.peer_node_id, device_id());
    assert_eq!(device.peer_node_id.get(), HUB);
    assert_eq!(hub.local_node_id.get(), HUB);
    assert_eq!(hub.fabric_id.get(), FABRIC);
    assert_eq!(
        device.peer_case_auth_tags,
        vec![CaseAuthTag::new(ADMIN_CAT).unwrap()]
    );
    assert!(!hub.resumed && !device.resumed);
    assert_eq!(
        hub.resumption_record.resumption_id(),
        device.resumption_record.resumption_id()
    );
    assert_eq!(
        hub.resumption_record.shared_secret().expose_secret(),
        device.resumption_record.shared_secret().expose_secret()
    );
}

#[test]
fn established_sessions_carry_secured_messages_both_ways() {
    let mut w = world(2);
    let (hub, device) = full_handshake(&mut w);
    let mut hub = hub.into_secure_session(&mut w.rng);
    let mut device = device.into_secure_session(&mut w.rng);

    let datagram = hub.seal(&im_header(), b"read request").unwrap();
    let opened = device.open(&datagram).unwrap();
    assert_eq!(opened.payload, b"read request");

    let mut reply_header = im_header();
    reply_header.initiator = false;
    let datagram = device.seal(&reply_header, b"report data").unwrap();
    assert_eq!(hub.open(&datagram).unwrap().payload, b"report data");
    // A replayed datagram is refused.
    assert!(hub.open(&datagram).is_err());
}

#[test]
fn the_reducer_drives_the_same_handshake() {
    let mut w = world(3);
    let signer = w.hub_key.clone();
    let (state, sigma1) =
        CaseHandshake::new(initiator(&w)).step(None, &signer, Some(now()), &mut w.rng);
    let sigma1 = sigma1.unwrap();
    let (await3, sigma2) = expect_sigma2(
        responder(&w)
            .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
            .unwrap(),
    );
    let (state, sigma3) = state.step(
        Some((sigma2.opcode, &sigma2.payload)),
        &signer,
        Some(now()),
        &mut w.rng,
    );
    let sigma3 = sigma3.unwrap();
    let (device, status) = await3.on_sigma3(&sigma3.payload, Some(now())).unwrap();
    let (state, out) = state.step(
        Some((status.opcode, &status.payload)),
        &signer,
        Some(now()),
        &mut w.rng,
    );
    assert!(out.is_none());
    let CaseHandshake::Established(hub) = state else {
        panic!("not established: {state:?}")
    };
    assert_same_keys(&hub, &device);

    // Anything after the end is refused without a reply.
    let (state, out) = CaseHandshake::Established(hub).step(None, &signer, None, &mut w.rng);
    assert!(matches!(state, CaseHandshake::Failed(CaseError::Finished)));
    assert!(out.is_none());
}

#[test]
fn reducer_refuses_out_of_order_messages_with_a_status_report() {
    let mut w = world(4);
    let signer = w.hub_key.clone();
    let (state, _) = CaseHandshake::new(initiator(&w)).step(None, &signer, None, &mut w.rng);
    let (state, out) = state.step(
        Some((SecureChannelOpcode::CaseSigma3, &[0x15, 0x18])),
        &signer,
        None,
        &mut w.rng,
    );
    assert!(matches!(
        state,
        CaseHandshake::Failed(CaseError::UnexpectedMessage {
            expected: 0x31,
            got: 0x32
        })
    ));
    let report = StatusReport::decode(&out.unwrap().payload).unwrap();
    assert_eq!(report, StatusReport::invalid_parameter());
}

#[test]
fn sigma2_resume_resumes_in_one_round_trip() {
    let mut w = world(5);
    let (hub, device) = full_handshake(&mut w);
    let old_id = hub.resumption_record.resumption_id();

    let (await2, sigma1) = initiator(&w)
        .with_resumption(hub.resumption_record.clone())
        .unwrap()
        .start(&mut w.rng)
        .unwrap();
    assert!(await2.offered_resumption());
    let decoded = Sigma1::decode(&sigma1.payload).unwrap();
    assert_eq!(decoded.resume.as_ref().unwrap().resumption_id, old_id);

    let reply = CaseResponder::new(w.device.clone(), sid(0x3333), None)
        .with_resumption_record(device.resumption_record.clone())
        .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
        .unwrap();
    let ResponderReply::Resumed(device_resumed, sigma2_resume) = reply else {
        panic!("expected Sigma2Resume")
    };
    assert_eq!(sigma2_resume.opcode, SecureChannelOpcode::CaseSigma2Resume);
    let (hub_resumed, status) = await2.on_sigma2_resume(&sigma2_resume.payload).unwrap();
    assert_eq!(status.opcode, SecureChannelOpcode::StatusReport);
    assert!(StatusReport::decode(&status.payload)
        .unwrap()
        .is_session_establishment_success());

    assert_same_keys(&hub_resumed, &device_resumed);
    assert!(hub_resumed.resumed && device_resumed.resumed);
    assert_eq!(hub_resumed.peer_session_id, sid(0x3333));
    assert_eq!(hub_resumed.peer_node_id, device_id());
    assert_eq!(device_resumed.peer_node_id.get(), HUB);
    assert_eq!(
        device_resumed.peer_case_auth_tags,
        vec![CaseAuthTag::new(ADMIN_CAT).unwrap()]
    );
    // A fresh resumption id, and keys different from the original session.
    let new_id = hub_resumed.resumption_record.resumption_id();
    assert_ne!(new_id, old_id);
    assert_eq!(new_id, device_resumed.resumption_record.resumption_id());
    assert_ne!(
        hub_resumed.keys.i2r().expose_secret(),
        hub.keys.i2r().expose_secret()
    );

    // The resumed session carries traffic.
    let mut a = hub_resumed.into_secure_session(&mut w.rng);
    let mut b = device_resumed.into_secure_session(&mut w.rng);
    let datagram = a.seal(&im_header(), b"resumed").unwrap();
    assert_eq!(b.open(&datagram).unwrap().payload, b"resumed");
}

#[test]
fn reducer_accepts_sigma2_resume_and_emits_the_status_report() {
    let mut w = world(6);
    let (hub, device) = full_handshake(&mut w);
    let signer = w.hub_key.clone();
    let start = initiator(&w)
        .with_resumption(hub.resumption_record)
        .unwrap();
    let (state, sigma1) = CaseHandshake::new(start).step(None, &signer, None, &mut w.rng);
    let reply = responder(&w)
        .with_resumption_record(device.resumption_record)
        .on_sigma1(&sigma1.unwrap().payload, &w.device_key, &mut w.rng)
        .unwrap();
    let ResponderReply::Resumed(_, m) = reply else {
        panic!("expected Sigma2Resume")
    };
    let (state, out) = state.step(Some((m.opcode, &m.payload)), &signer, None, &mut w.rng);
    assert!(matches!(state, CaseHandshake::Established(ref s) if s.resumed));
    assert_eq!(out.unwrap().opcode, SecureChannelOpcode::StatusReport);
}

#[test]
fn unknown_resumption_id_falls_back_to_a_full_handshake() {
    let mut w = world(7);
    let (hub, _device) = full_handshake(&mut w);
    let (await2, sigma1) = initiator(&w)
        .with_resumption(hub.resumption_record)
        .unwrap()
        .start(&mut w.rng)
        .unwrap();
    // The responder forgot the session (no record): it answers with a full Sigma2.
    let (await3, sigma2) = expect_sigma2(
        responder(&w)
            .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
            .unwrap(),
    );
    let (await_status, sigma3) = await2
        .on_sigma2(&sigma2.payload, &w.hub_key, Some(now()))
        .unwrap();
    let (device, status) = await3.on_sigma3(&sigma3.payload, Some(now())).unwrap();
    let hub = await_status.on_status_report(&status.payload).unwrap();
    assert_same_keys(&hub, &device);
    assert!(!hub.resumed);
}

#[test]
fn a_wrong_resume_mic_falls_back_at_the_responder_and_fails_at_the_initiator() {
    let mut w = world(8);
    let (hub, device) = full_handshake(&mut w);

    // Initiator offers resumption with a record whose secret is wrong: the responder's MIC
    // check fails and it falls back to a full Sigma2.
    let forged = ResumptionRecord::from_parts(
        hub.resumption_record.resumption_id(),
        SharedSecret::from_bytes([9; 32]),
        device_id(),
        hub.fabric_id,
        vec![],
    );
    let (_, sigma1) = initiator(&w)
        .with_resumption(forged)
        .unwrap()
        .start(&mut w.rng)
        .unwrap();
    let reply = responder(&w)
        .with_resumption_record(device.resumption_record.clone())
        .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
        .unwrap();
    assert!(matches!(reply, ResponderReply::Sigma2(..)));

    // A Sigma2Resume whose MIC was tampered with is refused by the initiator.
    let (await2, sigma1) = initiator(&w)
        .with_resumption(hub.resumption_record.clone())
        .unwrap()
        .start(&mut w.rng)
        .unwrap();
    let reply = responder(&w)
        .with_resumption_record(device.resumption_record)
        .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
        .unwrap();
    let ResponderReply::Resumed(_, m) = reply else {
        panic!("expected Sigma2Resume")
    };
    let TlvValue::Structure(s) = TlvElement::decode(&m.payload).unwrap().value else {
        panic!()
    };
    let mut mic = s.context(2).unwrap().as_bytes().unwrap().to_vec();
    mic[0] ^= 0x80;
    let tampered = replace_member(&m.payload, 2, TlvValue::Bytes(mic));
    assert_eq!(
        await2.on_sigma2_resume(&tampered).unwrap_err(),
        CaseError::ResumeMicMismatch
    );
}

#[test]
fn sigma2_resume_without_an_offer_is_refused() {
    let mut w = world(9);
    let (hub, device) = full_handshake(&mut w);
    // Get a genuine Sigma2Resume from a resuming exchange...
    let (_, sigma1) = initiator(&w)
        .with_resumption(hub.resumption_record)
        .unwrap()
        .start(&mut w.rng)
        .unwrap();
    let ResponderReply::Resumed(_, m) = responder(&w)
        .with_resumption_record(device.resumption_record)
        .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
        .unwrap()
    else {
        panic!()
    };
    // ...and feed it to an initiator that never offered resumption.
    let (await2, _) = initiator(&w).start(&mut w.rng).unwrap();
    assert_eq!(
        await2.on_sigma2_resume(&m.payload).unwrap_err(),
        CaseError::ResumptionNotOffered
    );
}

#[test]
fn a_resumption_record_for_another_peer_is_refused_up_front() {
    let mut w = world(10);
    let (hub, _) = full_handshake(&mut w);
    let other = CaseInitiator::new(w.hub.clone(), NodeId::new(0x99).unwrap(), sid(1), None);
    assert_eq!(
        other.with_resumption(hub.resumption_record).unwrap_err(),
        CaseError::ResumptionMismatch
    );
}

/// Drives Sigma1 into `responder` (which ignores destination ids) and returns the
/// initiator's verdict on the Sigma2 it gets back.
fn initiator_verdict(
    w: &mut World,
    responder: CaseResponder,
    responder_signer: &PrivateKey,
) -> Result<(), CaseError> {
    let (await2, sigma1) = initiator(w).start(&mut w.rng).unwrap();
    let (_, sigma2) = expect_sigma2(
        responder
            .ignoring_destination_id()
            .on_sigma1(&sigma1.payload, responder_signer, &mut w.rng)
            .unwrap(),
    );
    await2
        .on_sigma2(&sigma2.payload, &w.hub_key, Some(now()))
        .map(|_| ())
}

#[test]
fn a_responder_on_another_fabric_is_refused() {
    let mut rng = TestRng::new(11);
    // One root that may issue for any fabric: the chain verifies, the fabric id does not.
    let shared_root = root(&mut rng, 7, None);
    let (hub, hub_key) = node_on(&mut rng, &shared_root, FABRIC, HUB, vec![], None, None);
    // Without our IPK the imposter cannot even produce a TBEData2 we can open.
    let (outsider, outsider_key) = node_on(
        &mut rng,
        &shared_root,
        FABRIC + 1,
        DEVICE,
        vec![],
        None,
        None,
    );
    // With a stolen IPK it gets that far, and the NOC's fabric id is what stops it.
    let stolen = operational_ipk(&shared_root, FABRIC);
    let (imposter, imposter_key) = node_on(
        &mut rng,
        &shared_root,
        FABRIC + 1,
        DEVICE,
        vec![],
        None,
        Some(stolen),
    );
    let mut w = World {
        rng,
        hub,
        hub_key,
        device: imposter.clone(),
        device_key: imposter_key.clone(),
    };
    let verdict = initiator_verdict(
        &mut w,
        CaseResponder::new(outsider, sid(5), None),
        &outsider_key,
    );
    assert_eq!(verdict.unwrap_err(), CaseError::DecryptionFailed);
    let verdict = initiator_verdict(
        &mut w,
        CaseResponder::new(imposter, sid(5), None),
        &imposter_key,
    );
    assert_eq!(
        verdict.unwrap_err(),
        CaseError::WrongFabric {
            expected: FABRIC,
            got: FABRIC + 1
        }
    );
}

#[test]
fn a_responder_with_another_node_id_is_refused() {
    let mut rng = TestRng::new(12);
    let fabric_root = root(&mut rng, 1, Some(FABRIC));
    let (hub, hub_key) = node(&mut rng, &fabric_root, HUB, vec![]);
    // A genuine fabric member, but not the node the hub asked for.
    let (other, other_key) = node(&mut rng, &fabric_root, 0x33, vec![]);
    let mut w = World {
        rng,
        hub,
        hub_key,
        device: other.clone(),
        device_key: other_key.clone(),
    };
    let verdict = initiator_verdict(&mut w, CaseResponder::new(other, sid(5), None), &other_key);
    assert_eq!(
        verdict.unwrap_err(),
        CaseError::WrongNode {
            expected: device_id(),
            got: NodeId::new(0x33).unwrap()
        }
    );
}

#[test]
fn a_responder_chained_to_another_root_is_refused() {
    let mut rng = TestRng::new(13);
    let fabric_root = root(&mut rng, 1, Some(FABRIC));
    let (hub, hub_key) = node(&mut rng, &fabric_root, HUB, vec![]);
    // Same fabric id and node id, an untrusted root, and the stolen IPK: only the chain
    // check stands between this NOC and a session.
    let rogue_root = root(&mut rng, 1, Some(FABRIC));
    let stolen = operational_ipk(&fabric_root, FABRIC);
    let (rogue, rogue_key) = node_on(
        &mut rng,
        &rogue_root,
        FABRIC,
        DEVICE,
        vec![],
        None,
        Some(stolen),
    );
    let mut w = World {
        rng,
        hub,
        hub_key,
        device: rogue.clone(),
        device_key: rogue_key.clone(),
    };
    let verdict = initiator_verdict(&mut w, CaseResponder::new(rogue, sid(5), None), &rogue_key);
    assert!(
        matches!(
            verdict,
            Err(CaseError::Cert(
                CertError::IssuerMismatch(_) | CertError::BadSignature(_)
            ))
        ),
        "{verdict:?}"
    );
}

#[test]
fn a_forged_responder_signature_is_refused() {
    let mut w = world(14);
    let wrong_key = PrivateKey::generate(&mut w.rng);
    let device = w.device.clone();
    let verdict = initiator_verdict(&mut w, CaseResponder::new(device, sid(5), None), &wrong_key);
    assert_eq!(verdict.unwrap_err(), CaseError::BadSignature);
}

#[test]
fn an_expired_responder_noc_is_refused_when_the_time_is_known() {
    let mut rng = TestRng::new(15);
    let fabric_root = root(&mut rng, 1, Some(FABRIC));
    let (hub, hub_key) = node(&mut rng, &fabric_root, HUB, vec![]);
    // Valid for one hour from a day ago: expired at `now()`.
    let (device, device_key) = node_on(
        &mut rng,
        &fabric_root,
        FABRIC,
        DEVICE,
        vec![],
        Some(3_600),
        None,
    );
    let mut w = World {
        rng,
        hub,
        hub_key,
        device: device.clone(),
        device_key: device_key.clone(),
    };
    let verdict = initiator_verdict(
        &mut w,
        CaseResponder::new(device, sid(5), None),
        &device_key,
    );
    assert_eq!(
        verdict.unwrap_err(),
        CaseError::Cert(CertError::Expired("NOC"))
    );
}

fn honest_sigma2(w: &mut World) -> (AwaitSigma2, Vec<u8>) {
    let (await2, sigma1) = initiator(w).start(&mut w.rng).unwrap();
    let (_, sigma2) = expect_sigma2(
        responder(w)
            .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
            .unwrap(),
    );
    (await2, sigma2.payload)
}

#[test]
fn every_flipped_bit_of_tbe2_is_refused() {
    let mut w = world(16);
    let (_, payload) = honest_sigma2(&mut w);
    let sigma2 = Sigma2::decode(&payload).unwrap();
    for at in [0, sigma2.encrypted2.len() / 2, sigma2.encrypted2.len() - 1] {
        let (await2, payload) = honest_sigma2(&mut w);
        let mut sigma2 = Sigma2::decode(&payload).unwrap();
        sigma2.encrypted2[at] ^= 0x01;
        assert_eq!(
            await2
                .on_sigma2(&sigma2.encode(), &w.hub_key, Some(now()))
                .unwrap_err(),
            CaseError::DecryptionFailed,
            "byte {at}"
        );
    }
}

#[test]
fn a_swapped_responder_random_breaks_s2k() {
    let mut w = world(17);
    let (await2, payload) = honest_sigma2(&mut w);
    let mut sigma2 = Sigma2::decode(&payload).unwrap();
    sigma2.responder_random[3] ^= 0x10;
    assert_eq!(
        await2
            .on_sigma2(&sigma2.encode(), &w.hub_key, Some(now()))
            .unwrap_err(),
        CaseError::DecryptionFailed
    );
}

#[test]
fn an_off_curve_responder_ephemeral_key_is_refused() {
    let mut w = world(18);
    let (await2, payload) = honest_sigma2(&mut w);
    let sigma2 = Sigma2::decode(&payload).unwrap();
    let mut point = sigma2.responder_eph_pub_key.to_bytes();
    point[64] ^= 0x01; // y no longer matches x
    let tampered = replace_member(&payload, 3, TlvValue::Bytes(point.to_vec()));
    assert_eq!(
        await2
            .on_sigma2(&tampered, &w.hub_key, Some(now()))
            .unwrap_err(),
        CaseError::Crypto(CryptoError::InvalidPoint)
    );

    // A compressed encoding and the bare identity byte are refused too.
    for bad in [vec![0x00], {
        let mut c = vec![0x02];
        c.extend_from_slice(&point[1..33]);
        c
    }] {
        let (await2, payload) = honest_sigma2(&mut w);
        let tampered = replace_member(&payload, 3, TlvValue::Bytes(bad));
        assert_eq!(
            await2
                .on_sigma2(&tampered, &w.hub_key, Some(now()))
                .unwrap_err(),
            CaseError::Crypto(CryptoError::InvalidPoint)
        );
    }
}

#[test]
fn an_off_curve_initiator_ephemeral_key_is_refused_by_the_responder() {
    let mut w = world(19);
    let (_, sigma1) = initiator(&w).start(&mut w.rng).unwrap();
    let decoded = Sigma1::decode(&sigma1.payload).unwrap();
    let mut point = decoded.initiator_eph_pub_key.to_bytes();
    point[40] ^= 0x04;
    let tampered = replace_member(&sigma1.payload, 4, TlvValue::Bytes(point.to_vec()));
    assert_eq!(
        responder(&w)
            .on_sigma1(&tampered, &w.device_key, &mut w.rng)
            .unwrap_err(),
        CaseError::Crypto(CryptoError::InvalidPoint)
    );
}

#[test]
fn an_honest_responder_refuses_a_destination_id_for_another_node() {
    let mut w = world(20);
    let other = CaseInitiator::new(w.hub.clone(), NodeId::new(0x77).unwrap(), sid(1), None);
    let (_, sigma1) = other.start(&mut w.rng).unwrap();
    let err = responder(&w)
        .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
        .unwrap_err();
    assert_eq!(err, CaseError::NoSharedTrustRoots);
    let report = err.status_report().unwrap();
    assert_eq!(
        report.protocol_code,
        secure_channel_code::NO_SHARED_TRUST_ROOTS
    );
}

#[test]
fn destination_id_binds_random_root_fabric_and_node() {
    let w = world(21);
    let random = [7u8; 32];
    let a = w.hub.destination_id(&random, device_id());
    assert_eq!(a, w.hub.destination_id(&random, device_id()));
    assert_ne!(a, w.hub.destination_id(&[8u8; 32], device_id()));
    assert_ne!(
        a,
        w.hub
            .destination_id(&random, NodeId::new(DEVICE + 1).unwrap())
    );
    // The device computes the same id for itself from its own credentials.
    assert_eq!(a, w.device.destination_id(&random, device_id()));
}

#[test]
fn a_tampered_sigma3_is_refused_by_the_responder() {
    let mut w = world(22);
    let (await2, sigma1) = initiator(&w).start(&mut w.rng).unwrap();
    let (await3, sigma2) = expect_sigma2(
        responder(&w)
            .on_sigma1(&sigma1.payload, &w.device_key, &mut w.rng)
            .unwrap(),
    );
    let (_, sigma3) = await2
        .on_sigma2(&sigma2.payload, &w.hub_key, Some(now()))
        .unwrap();
    let TlvValue::Structure(s) = TlvElement::decode(&sigma3.payload).unwrap().value else {
        panic!()
    };
    let mut enc = s.context(1).unwrap().as_bytes().unwrap().to_vec();
    enc[5] ^= 0x01;
    let tampered = replace_member(&sigma3.payload, 1, TlvValue::Bytes(enc));
    assert_eq!(
        await3.on_sigma3(&tampered, Some(now())).unwrap_err(),
        CaseError::DecryptionFailed
    );
}

#[test]
fn the_initiator_refuses_a_signer_that_is_not_its_noc_key() {
    let mut w = world(23);
    let (await2, payload) = honest_sigma2(&mut w);
    let stranger = PrivateKey::generate(&mut w.rng);
    assert_eq!(
        await2
            .on_sigma2(&payload, &stranger, Some(now()))
            .unwrap_err(),
        CaseError::SignerMismatch
    );
}

#[test]
fn a_peer_status_report_ends_the_handshake() {
    let mut w = world(24);
    let signer = w.hub_key.clone();
    let (state, _) = CaseHandshake::new(initiator(&w)).step(None, &signer, None, &mut w.rng);
    let busy = CaseError::NoSharedTrustRoots
        .status_report()
        .unwrap()
        .encode();
    let (state, out) = state.step(
        Some((SecureChannelOpcode::StatusReport, &busy)),
        &signer,
        None,
        &mut w.rng,
    );
    assert!(out.is_none());
    assert!(matches!(
        state,
        CaseHandshake::Failed(CaseError::PeerFailure {
            general: 1,
            protocol_code: 1
        })
    ));
}

#[test]
fn malformed_sigma_payloads_are_refused() {
    // Not TLV, not a structure, missing members, resumption id without its MIC.
    assert!(matches!(
        Sigma1::decode(&[0xff]),
        Err(CaseError::Payload(PayloadError::Tlv(_)))
    ));
    assert!(matches!(
        Sigma2::decode(&TlvElement::anonymous(TlvValue::UInt(1)).to_bytes()),
        Err(CaseError::Payload(PayloadError::NotAStructure))
    ));
    let mut w = world(25);
    let (_, sigma1) = initiator(&w).start(&mut w.rng).unwrap();
    let half_resume = {
        let TlvValue::Structure(mut s) = TlvElement::decode(&sigma1.payload).unwrap().value else {
            panic!()
        };
        s.push(TlvTag::Context(6), TlvValue::Bytes(vec![0; 16]))
            .unwrap();
        TlvElement::anonymous(TlvValue::Structure(s)).to_bytes()
    };
    assert_eq!(
        Sigma1::decode(&half_resume).unwrap_err(),
        CaseError::Payload(PayloadError::MissingField(7))
    );
    let zero_session = replace_member(&sigma1.payload, 2, TlvValue::UInt(0));
    assert!(matches!(
        Sigma1::decode(&zero_session),
        Err(CaseError::Payload(PayloadError::Id(_)))
    ));
    let short_random = replace_member(&sigma1.payload, 1, TlvValue::Bytes(vec![1; 31]));
    assert_eq!(
        Sigma1::decode(&short_random).unwrap_err(),
        CaseError::Payload(PayloadError::InvalidField(1))
    );
    // A Sigma1 round-trips through its encoder.
    let decoded = Sigma1::decode(&sigma1.payload).unwrap();
    assert_eq!(decoded.encode(), sigma1.payload);
}

#[test]
fn secrets_are_redacted_in_debug_output() {
    let mut w = world(26);
    let (hub, _) = full_handshake(&mut w);
    let key_hex: String = hub
        .keys
        .i2r()
        .expose_secret()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let shown = format!("{hub:?} {:?}", w.hub);
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains(&key_hex));
    let secret_bytes = format!(
        "{:?}",
        hub.resumption_record.shared_secret().expose_secret()
    );
    assert!(!shown.contains(&secret_bytes));
    let rid = ResumptionId::from_bytes([0xab; 16]);
    assert_eq!(
        format!("{rid:?}"),
        format!("ResumptionId({})", "ab".repeat(16))
    );
}

// ---------------------------------------------------------------------------------------
// Known-answer vectors.
//
// Every test above runs this crate's initiator against this crate's responder, so a
// derivation both sides get wrong the same way still passes. These vectors pin each
// derivation to values computed outside this crate:
//
// - `destinationId` uses the example vector from the CASE section of the Matter Core
//   specification, as connectedhomeip checks it (`TestCASESession.cpp`, `DestinationIdTest`).
// - The others were computed independently with pyca/cryptography (OpenSSL P-256, HKDF-SHA256,
//   AES-128-CCM) from the specification's formulas, with the resumed-key salt as
//   connectedhomeip derives it (`CASESession.cpp`, `initiatorRandom || mResumeResumptionId`,
//   the id from Sigma1). Inputs: ephemeral scalars `SHA256("totem-matter CASE KAT initiator
//   ephemeral")` and `SHA256("totem-matter CASE KAT responder ephemeral")`, IPK `a0..af`,
//   initiatorRandom `00..1f`, responderRandom `20..3f`, Sigma1 resumption id `40..4f`, new
//   resumption id `50..5f`, and the Sigma1/2/3 byte strings below.
// ---------------------------------------------------------------------------------------

const KAT_INITIATOR_SCALAR: &str =
    "0b55a24ab19b04100b02c04b6f6748d98071062dfb2036a6369ca9aaf29a4c19";
const KAT_RESPONDER_SCALAR: &str =
    "aff2a388e6a085c28dda36be2775c3c9297fd04e1ac57b759a9c5e3a9f50b01c";
const KAT_INITIATOR_PUBLIC: &str =
    "04ee098379ba139530449d38adb51f5403c930e289517dbfd9033a9143a7ce5fc4\
     1b07f7a54f9b86ee3a9247fdf3ae2162a0b9ba7aa848bd4f289924a99ed5b383";
const KAT_RESPONDER_PUBLIC: &str =
    "049c8f2ebb2b8e9441e13b405b9dfd4a9c45d738c01a5550ae3e349a9acd3bea6b\
     f1f47fa368903d7cf6821f3e1aa95bfe850df46d274a0604f6abbcde054127d0";
const KAT_SHARED: &str = "fda0cce6e324946945bd47d4e13d2bd8f6f5ad1a6bdea972a09a3349010eb396";
const KAT_SIGMA1: &str = "746f74656d204b4154205369676d613120627974657320000102030405060708";
const KAT_SIGMA2: &str =
    "746f74656d204b4154205369676d613220627974657320000102030405060708090a0b0c0d0e0f10";
const KAT_SIGMA3: &str = "746f74656d204b4154205369676d6133206279746573200001020304";

fn kat_shared() -> SharedSecret {
    SharedSecret::from_bytes(hex_array(KAT_SHARED))
}

fn kat_ipk() -> Ipk {
    Ipk::from_bytes(core::array::from_fn(|i| 0xA0 + i as u8))
}

fn kat_initiator_random() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

fn kat_responder_random() -> [u8; 32] {
    core::array::from_fn(|i| 0x20 + i as u8)
}

fn kat_sigma1_resumption_id() -> ResumptionId {
    ResumptionId::from_bytes(core::array::from_fn(|i| 0x40 + i as u8))
}

fn kat_new_resumption_id() -> ResumptionId {
    ResumptionId::from_bytes(core::array::from_fn(|i| 0x50 + i as u8))
}

/// `I2R || R2I || challenge` for the full-handshake vector.
const KAT_SESSION_KEYS: [&str; 3] = [
    "0403d0923fadc479212fe47d1b805f40",
    "41886059671f5a22afb5bd14258b688e",
    "08398a4a3038cd272c4eeac83091941c",
];
/// `I2R || R2I || challenge` for the resumption vector, salted with the Sigma1 id.
const KAT_RESUMED_KEYS: [&str; 3] = [
    "adaf556f1350ec7320681e6483f29b96",
    "8a0c87fa028042e3100985e1e47fcea2",
    "3ac239fa33c079318f5dc5b9c557cf85",
];
const KAT_SIGMA1_RESUME_MIC: &str = "d03e78febff1426137bc1d0ae53790b7";
const KAT_SIGMA2_RESUME_MIC: &str = "a893cd68e39cad2b64a0aacbfa157244";

fn assert_keys(keys: &totem_matter::secret::SessionKeys, expected: [&str; 3]) {
    assert_eq!(keys.i2r().expose_secret().as_slice(), hex(expected[0]));
    assert_eq!(keys.r2i().expose_secret().as_slice(), hex(expected[1]));
    assert_eq!(
        keys.attestation_challenge().expose_secret().as_slice(),
        hex(expected[2])
    );
}

#[test]
fn destination_id_matches_the_specification_vector() {
    let root = P256Point::from_uncompressed(&hex(
        "044a9f42b1ca4840d37292bbc7f6a7e11e22200c976fc900dbc98a7a383a641cb8\
         254a2e56d4e295a847943b4e3897c4a773e930277b4d9fbede8a052686bfacfa",
    ))
    .unwrap();
    let ipk = Ipk::from_bytes(hex_array("9bc61cd9c62a2df6d64dfcaa9dc472d4"));
    let random = hex_array("7e171231568dfa17206b3accf8faec2f4d21b580113196f47c7c4deb810a73dc");
    let fabric = FabricId::new(0x2906_C908_D115_D362).unwrap();
    let node = NodeId::new(0xCD55_44AA_7B13_EF14).unwrap();
    assert_eq!(
        destination_id(&ipk, &random, &root, fabric, node).to_vec(),
        hex("dc35dd5fc9134cc5544538c9c3fc4297c1ec3370c839136a80e10796451d4c53")
    );
    let other = NodeId::new(0xCD55_44AA_7B13_EF15).unwrap();
    assert_ne!(
        destination_id(&ipk, &random, &root, fabric, other).to_vec(),
        hex("dc35dd5fc9134cc5544538c9c3fc4297c1ec3370c839136a80e10796451d4c53")
    );
}

#[test]
fn ecdh_matches_the_vector() {
    let a = EphemeralKey::from_bytes(&hex_array(KAT_INITIATOR_SCALAR)).unwrap();
    let b = EphemeralKey::from_bytes(&hex_array(KAT_RESPONDER_SCALAR)).unwrap();
    assert_eq!(
        a.public_key().as_bytes().to_vec(),
        hex(KAT_INITIATOR_PUBLIC)
    );
    assert_eq!(
        b.public_key().as_bytes().to_vec(),
        hex(KAT_RESPONDER_PUBLIC)
    );
    let ab = a.diffie_hellman(b.public_key()).unwrap();
    let ba = b.diffie_hellman(a.public_key()).unwrap();
    assert_eq!(ab.expose_secret().to_vec(), hex(KAT_SHARED));
    assert_eq!(ba.expose_secret().to_vec(), hex(KAT_SHARED));
}

#[test]
fn full_handshake_key_schedule_matches_the_vector() {
    let shared = kat_shared();
    let ipk = kat_ipk();
    let responder_eph = P256Point::from_uncompressed(&hex(KAT_RESPONDER_PUBLIC)).unwrap();
    let (s1, s2, s3) = (hex(KAT_SIGMA1), hex(KAT_SIGMA2), hex(KAT_SIGMA3));

    let s2k = sigma2_key(&shared, &ipk, &kat_responder_random(), &responder_eph, &s1).unwrap();
    assert_eq!(
        s2k.expose_secret().to_vec(),
        hex("cb88ddfc434c9d1daa93f51f4d432e1f")
    );
    let s3k = sigma3_key(&shared, &ipk, &s1, &s2).unwrap();
    assert_eq!(
        s3k.expose_secret().to_vec(),
        hex("f949fec36ca676be8d833780ded86e95")
    );
    let keys = session_keys(&shared, &ipk, &s1, &s2, &s3).unwrap();
    assert_keys(&keys, KAT_SESSION_KEYS);
}

#[test]
fn resumption_key_schedule_matches_the_vector() {
    let shared = kat_shared();
    let random = kat_initiator_random();
    let old_id = kat_sigma1_resumption_id();
    let new_id = kat_new_resumption_id();

    let mic1 = sigma1_resume_mic(&shared, &random, &old_id).unwrap();
    assert_eq!(mic1.to_vec(), hex(KAT_SIGMA1_RESUME_MIC));
    let mic2 = sigma2_resume_mic(&shared, &random, &new_id).unwrap();
    assert_eq!(mic2.to_vec(), hex(KAT_SIGMA2_RESUME_MIC));

    let keys = resumed_session_keys(&shared, &random, &old_id).unwrap();
    assert_keys(&keys, KAT_RESUMED_KEYS);
    // Salting with the new id (the mistake connectedhomeip would not interoperate with)
    // gives different keys.
    let wrong = resumed_session_keys(&shared, &random, &new_id).unwrap();
    assert_eq!(
        wrong.i2r().expose_secret().to_vec(),
        hex("4a3c16b8395b768b6cdca014d5501143")
    );
    assert_ne!(wrong.i2r().expose_secret(), keys.i2r().expose_secret());
}

/// Hands out `script` first, then falls back to a seeded `TestRng`.
struct ScriptedRng {
    script: Vec<u8>,
    then: TestRng,
}

impl ScriptedRng {
    fn new(script: &[u8]) -> Self {
        ScriptedRng {
            script: script.to_vec(),
            then: TestRng::new(0x05C4_17ED),
        }
    }
}

impl TryRng for ScriptedRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let take = dst.len().min(self.script.len());
        let rest = self.script.split_off(take);
        dst[..take].copy_from_slice(&self.script);
        self.script = rest;
        self.then.try_fill_bytes(&mut dst[take..])
    }
}

impl TryCryptoRng for ScriptedRng {}

/// A record as if an earlier session with the vector's shared secret had ended with the
/// vector's Sigma1 resumption id.
fn kat_record(peer: NodeId, cats: Vec<CaseAuthTag>) -> ResumptionRecord {
    ResumptionRecord::from_parts(
        kat_sigma1_resumption_id(),
        kat_shared(),
        peer,
        FabricId::new(FABRIC).unwrap(),
        cats,
    )
}

#[test]
fn the_initiator_resumes_with_reference_keys() {
    let w = world(40);
    let (await2, sigma1) = initiator(&w)
        .with_resumption(kat_record(device_id(), vec![]))
        .unwrap()
        .start(&mut ScriptedRng::new(&kat_initiator_random()))
        .unwrap();
    let decoded = Sigma1::decode(&sigma1.payload).unwrap();
    assert_eq!(decoded.initiator_random, kat_initiator_random());
    let resume = decoded.resume.unwrap();
    assert_eq!(resume.resumption_id, kat_sigma1_resumption_id());
    assert_eq!(
        resume.initiator_resume_mic.to_vec(),
        hex(KAT_SIGMA1_RESUME_MIC)
    );

    // A Sigma2Resume as a reference node would send it.
    let sigma2_resume = Sigma2Resume {
        resumption_id: kat_new_resumption_id(),
        sigma2_resume_mic: hex_array(KAT_SIGMA2_RESUME_MIC),
        responder_session_id: sid(0x4444),
        session_parameters: None,
    }
    .encode();
    let (session, _status) = await2.on_sigma2_resume(&sigma2_resume).unwrap();
    assert!(session.resumed);
    assert_eq!(session.role, SessionRole::Initiator);
    assert_keys(&session.keys, KAT_RESUMED_KEYS);
    // The record now names the new id for the next resumption.
    assert_eq!(
        session.resumption_record.resumption_id(),
        kat_new_resumption_id()
    );
}

#[test]
fn the_responder_resumes_with_reference_keys() {
    let w = world(41);
    let (_, sigma1) = initiator(&w)
        .with_resumption(kat_record(device_id(), vec![]))
        .unwrap()
        .start(&mut ScriptedRng::new(&kat_initiator_random()))
        .unwrap();
    let reply = CaseResponder::new(w.device.clone(), sid(0x4444), None)
        .with_resumption_record(kat_record(
            NodeId::new(HUB).unwrap(),
            vec![CaseAuthTag::new(ADMIN_CAT).unwrap()],
        ))
        .on_sigma1(
            &sigma1.payload,
            &w.device_key,
            &mut ScriptedRng::new(kat_new_resumption_id().as_bytes()),
        )
        .unwrap();
    let ResponderReply::Resumed(session, message) = reply else {
        panic!("expected Sigma2Resume")
    };
    let sent = Sigma2Resume::decode(&message.payload).unwrap();
    assert_eq!(sent.resumption_id, kat_new_resumption_id());
    assert_eq!(sent.sigma2_resume_mic.to_vec(), hex(KAT_SIGMA2_RESUME_MIC));
    assert!(session.resumed);
    assert_eq!(session.role, SessionRole::Responder);
    assert_keys(&session.keys, KAT_RESUMED_KEYS);
}
