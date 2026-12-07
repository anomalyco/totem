//! Matter operational certificates: connectedhomeip's TLV / DER pairs converted both ways
//! byte for byte, chain validation, and the fabric CA (RCAC, CSR, NOC) with tampering.

mod support;

use support::{hex, TestRng, NOW_UNIX};
use totem_matter::cert::{
    build_csr, generate_rcac, issue_noc, verify_chain, verify_csr_response, CaseAuthTag, CertError,
    CertRole, CertValidity, MatterCert, NocParams, NocsrElements, RcacParams, VerifiedCsr,
};
use totem_matter::clock::UnixTime;
use totem_matter::crypto::{EcdsaSignature, PrivateKey, Signer};
use totem_matter::ids::{FabricId, NodeId};
use totem_matter::secret::{compressed_fabric_id, AttestationChallenge, Ipk};
use totem_matter::x509::{oid, X509Error, X509Extension};

fn now() -> UnixTime {
    UnixTime::from_unix_seconds(NOW_UNIX)
}

fn pair(name: &str) -> &'static support::CertPair {
    support::CERT_PAIRS
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
}

fn chip(name: &str) -> MatterCert {
    MatterCert::decode_tlv(&hex(pair(name).tlv)).unwrap()
}

/// `PDCID01` is a Matter 1.4 network identity in a different profile, not an operational
/// certificate; it is refused (it has no subject role) rather than mis-parsed.
const NOT_OPERATIONAL: [&str; 1] = ["PDCID01"];

#[test]
fn every_connectedhomeip_operational_vector_converts_tlv_to_der_byte_for_byte() {
    let mut checked = 0;
    for p in support::CERT_PAIRS
        .iter()
        .filter(|p| !NOT_OPERATIONAL.contains(&p.name))
    {
        let cert = MatterCert::decode_tlv(&hex(p.tlv))
            .unwrap_or_else(|e| panic!("{}: TLV parse failed: {e}", p.name));
        assert_eq!(
            cert.to_x509_der().unwrap(),
            hex(p.der),
            "{}: TLV -> DER",
            p.name
        );
        assert_eq!(
            cert.encode_tlv().unwrap(),
            hex(p.tlv),
            "{}: TLV -> TLV",
            p.name
        );
        checked += 1;
    }
    assert_eq!(checked, 17);
}

#[test]
fn every_connectedhomeip_operational_vector_converts_der_to_tlv_byte_for_byte() {
    for p in support::CERT_PAIRS
        .iter()
        .filter(|p| !NOT_OPERATIONAL.contains(&p.name))
    {
        let cert = MatterCert::from_x509_der(&hex(p.der))
            .unwrap_or_else(|e| panic!("{}: DER parse failed: {e}", p.name));
        assert_eq!(
            cert.encode_tlv().unwrap(),
            hex(p.tlv),
            "{}: DER -> TLV",
            p.name
        );
        assert_eq!(
            cert,
            MatterCert::decode_tlv(&hex(p.tlv)).unwrap(),
            "{}",
            p.name
        );
    }
}

#[test]
fn network_identity_vector_is_refused_not_misread() {
    let p = pair("PDCID01");
    assert!(MatterCert::decode_tlv(&hex(p.tlv)).is_err());
}

#[test]
fn connectedhomeip_chains_verify() {
    let root = chip("Root01");
    let ica = chip("ICA01");
    assert_eq!(root.role(), CertRole::Root);
    assert_eq!(ica.role(), CertRole::Intermediate);
    assert_eq!(
        root.public_key().to_bytes().to_vec(),
        hex(support::ROOT01_PUBLIC_KEY)
    );
    for name in ["Node01_01", "Node01_02"] {
        let noc = chip(name);
        let icac = (noc.issuer() == ica.subject()).then_some(&ica);
        let verified =
            verify_chain(&noc, icac, &root, Some(now())).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(verified.public_key, *noc.public_key());
    }
}

#[test]
fn connectedhomeip_chain_with_a_flipped_tbs_byte_fails() {
    let root = chip("Root01");
    let ica = chip("ICA01");
    let mut der = hex(pair("Node01_01").der);
    // Flip a byte inside the subject public key (well inside the TBS).
    let at = der.windows(2).position(|w| w == [0x03, 0x42]).unwrap() + 20;
    der[at] ^= 0x01;
    match MatterCert::from_x509_der(&der) {
        Err(_) => {} // the point fell off the curve: refused at parse
        Ok(noc) => {
            let icac = (noc.issuer() == ica.subject()).then_some(&ica);
            assert_eq!(
                verify_chain(&noc, icac, &root, Some(now())).unwrap_err(),
                CertError::BadSignature("NOC")
            );
        }
    }
}

#[test]
fn tlv_parser_rejects_structural_problems() {
    let good = hex(pair("Root01").tlv);
    // sig-algo 2 instead of 1 (bytes "24 02 01").
    let at = good
        .windows(3)
        .position(|w| w == [0x24, 0x02, 0x01])
        .unwrap();
    let mut bad = good.clone();
    bad[at + 2] = 2;
    assert_eq!(
        MatterCert::decode_tlv(&bad).unwrap_err(),
        CertError::InvalidField("sig-algo")
    );
    // Truncated.
    assert!(MatterCert::decode_tlv(&good[..good.len() - 3]).is_err());
    // Public key off the curve.
    let key_at = good
        .windows(3)
        .position(|w| w == [0x30, 0x09, 0x41])
        .unwrap()
        + 3
        + 40;
    let mut bad = good.clone();
    bad[key_at] ^= 0x01;
    assert!(matches!(
        MatterCert::decode_tlv(&bad).unwrap_err(),
        CertError::Crypto(_)
    ));
}

fn validity_from(unix: u64, seconds: Option<u32>) -> CertValidity {
    CertValidity::from_unix(UnixTime::from_unix_seconds(unix), seconds).unwrap()
}

fn fabric() -> FabricId {
    FabricId::new(0xFAB0_0000_0000_001D).unwrap()
}

fn new_fabric(rng: &mut TestRng) -> (MatterCert, totem_matter::secret::RootKey) {
    generate_rcac(
        rng,
        RcacParams {
            rcac_id: 0xCACA_CACA_0000_0001,
            fabric_id: Some(fabric()),
            validity: validity_from(NOW_UNIX - 86_400, Some(10 * 365 * 86_400)),
        },
    )
    .unwrap()
}

fn noc_params(validity: CertValidity) -> NocParams {
    NocParams {
        node_id: NodeId::new(0x0000_0000_0000_1234).unwrap(),
        fabric_id: fabric(),
        case_auth_tags: vec![CaseAuthTag::new(0xFFFF_0001).unwrap()],
        validity,
    }
}

#[test]
fn generated_rcac_round_trips_and_is_self_signed() {
    let mut rng = TestRng::new(1);
    let (rcac, key) = new_fabric(&mut rng);
    assert_eq!(rcac.role(), CertRole::Root);
    assert_eq!(rcac.public_key(), &key.public_key());
    let tlv = rcac.encode_tlv().unwrap();
    assert_eq!(MatterCert::decode_tlv(&tlv).unwrap(), rcac);
    let der = rcac.to_x509_der().unwrap();
    assert_eq!(MatterCert::from_x509_der(&der).unwrap(), rcac);
    rcac.verify_signed_by(rcac.public_key()).unwrap();
    assert!(format!("{key:?}").contains("redacted"));
}

#[test]
fn noc_issued_from_a_verified_csr_verifies_against_the_rcac() {
    let mut rng = TestRng::new(2);
    let (rcac, root) = new_fabric(&mut rng);
    let device_key = PrivateKey::generate(&mut rng);
    let csr = VerifiedCsr::from_der(&build_csr(&device_key).unwrap()).unwrap();
    assert_eq!(csr.public_key(), &device_key.public_key());
    let noc = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &csr,
        &noc_params(validity_from(NOW_UNIX - 10, Some(86_400))),
    )
    .unwrap();
    let verified = verify_chain(&noc, None, &rcac, Some(now())).unwrap();
    assert_eq!(verified.node_id.get(), 0x1234);
    assert_eq!(verified.fabric_id, fabric());
    assert_eq!(
        verified.case_auth_tags,
        vec![CaseAuthTag::new(0xFFFF_0001).unwrap()]
    );
    assert_eq!(verified.public_key, device_key.public_key());
    // Both encodings survive a round trip and still verify.
    let via_tlv = MatterCert::decode_tlv(&noc.encode_tlv().unwrap()).unwrap();
    let via_der = MatterCert::from_x509_der(&noc.to_x509_der().unwrap()).unwrap();
    for cert in [via_tlv, via_der] {
        assert_eq!(cert, noc);
        verify_chain(&cert, None, &rcac, Some(now())).unwrap();
    }
}

#[test]
fn hub_noc_for_its_own_key() {
    let mut rng = TestRng::new(3);
    let (rcac, root) = new_fabric(&mut rng);
    let hub = PrivateKey::generate(&mut rng);
    let noc = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &VerifiedCsr::for_own_key(&hub),
        &noc_params(validity_from(NOW_UNIX, None)),
    )
    .unwrap();
    assert_eq!(noc.not_after(), None);
    // The NOC never expires; the chain is bounded by the RCAC's ten years.
    let in_five_years = UnixTime::from_unix_seconds(NOW_UNIX + 5 * 365 * 86_400);
    verify_chain(&noc, None, &rcac, Some(in_five_years)).unwrap();
    let in_twenty_years = UnixTime::from_unix_seconds(NOW_UNIX + 20 * 365 * 86_400);
    assert_eq!(
        verify_chain(&noc, None, &rcac, Some(in_twenty_years)).unwrap_err(),
        CertError::Expired("RCAC")
    );
}

#[test]
fn tampered_noc_signature_fails_closed() {
    let mut rng = TestRng::new(4);
    let (rcac, root) = new_fabric(&mut rng);
    let key = PrivateKey::generate(&mut rng);
    let noc = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &VerifiedCsr::for_own_key(&key),
        &noc_params(validity_from(NOW_UNIX - 10, Some(86_400))),
    )
    .unwrap();
    let mut tlv = noc.encode_tlv().unwrap();
    let sig_at = tlv.len() - 2 - 10;
    tlv[sig_at] ^= 0x01;
    let tampered = MatterCert::decode_tlv(&tlv).unwrap();
    assert_eq!(
        verify_chain(&tampered, None, &rcac, Some(now())).unwrap_err(),
        CertError::BadSignature("NOC")
    );
}

#[test]
fn noc_from_another_fabric_root_fails_closed() {
    let mut rng = TestRng::new(5);
    let (rcac, root) = new_fabric(&mut rng);
    let (other_rcac, _) = new_fabric(&mut rng);
    let key = PrivateKey::generate(&mut rng);
    let noc = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &VerifiedCsr::for_own_key(&key),
        &noc_params(validity_from(NOW_UNIX - 10, Some(86_400))),
    )
    .unwrap();
    // Same subject name, different key: the key identifiers differ.
    assert_eq!(
        verify_chain(&noc, None, &other_rcac, Some(now())).unwrap_err(),
        CertError::IssuerMismatch("NOC")
    );
    // Signing with the wrong root key is refused up front.
    let (_, other_root) = new_fabric(&mut rng);
    assert_eq!(
        issue_noc(
            &mut rng,
            &other_root,
            &rcac,
            &VerifiedCsr::for_own_key(&key),
            &noc_params(validity_from(NOW_UNIX, None))
        )
        .unwrap_err(),
        CertError::KeyMismatch
    );
}

#[test]
fn expired_and_not_yet_valid_nocs_fail_closed() {
    let mut rng = TestRng::new(6);
    let (rcac, root) = new_fabric(&mut rng);
    let key = PrivateKey::generate(&mut rng);
    let csr = VerifiedCsr::for_own_key(&key);
    let expired = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &csr,
        &noc_params(validity_from(NOW_UNIX - 7200, Some(3600))),
    )
    .unwrap();
    assert_eq!(
        verify_chain(&expired, None, &rcac, Some(now())).unwrap_err(),
        CertError::Expired("NOC")
    );
    let future = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &csr,
        &noc_params(validity_from(NOW_UNIX + 3600, Some(3600))),
    )
    .unwrap();
    assert_eq!(
        verify_chain(&future, None, &rcac, Some(now())).unwrap_err(),
        CertError::NotYetValid("NOC")
    );
    // Without a known time, validity is not judged.
    verify_chain(&expired, None, &rcac, None).unwrap();
}

#[test]
fn a_noc_cannot_stand_in_for_a_root_and_fabric_ids_must_agree() {
    let mut rng = TestRng::new(7);
    let (rcac, root) = new_fabric(&mut rng);
    let key = PrivateKey::generate(&mut rng);
    let noc = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &VerifiedCsr::for_own_key(&key),
        &noc_params(validity_from(NOW_UNIX - 10, None)),
    )
    .unwrap();
    assert_eq!(
        verify_chain(&noc, None, &noc, Some(now())).unwrap_err(),
        CertError::WrongRole("RCAC")
    );
    assert_eq!(
        verify_chain(&rcac, None, &rcac, Some(now())).unwrap_err(),
        CertError::WrongRole("NOC")
    );
    let mut params = noc_params(validity_from(NOW_UNIX, None));
    params.fabric_id = FabricId::new(2).unwrap();
    assert_eq!(
        issue_noc(
            &mut rng,
            &root,
            &rcac,
            &VerifiedCsr::for_own_key(&key),
            &params
        )
        .unwrap_err(),
        CertError::FabricMismatch
    );
}

#[test]
fn csr_response_checks_attestation_signature_nonce_and_proof_of_possession() {
    let mut rng = TestRng::new(8);
    let dac = PrivateKey::generate(&mut rng);
    let operational = PrivateKey::generate(&mut rng);
    let challenge = AttestationChallenge::from_bytes([0x5C; 16]);
    let nonce = [0x4E; 32];
    let elements = NocsrElements {
        csr: build_csr(&operational).unwrap(),
        csr_nonce: nonce,
    }
    .encode()
    .unwrap();
    let sign = |bytes: &[u8], key: &PrivateKey| {
        let mut signed = bytes.to_vec();
        signed.extend_from_slice(challenge.expose_secret());
        key.sign(&signed).unwrap()
    };
    let signature = sign(&elements, &dac);
    let verified =
        verify_csr_response(&elements, &signature, &challenge, &dac.public_key(), &nonce).unwrap();
    assert_eq!(verified.public_key(), &operational.public_key());

    // Wrong nonce.
    assert_eq!(
        verify_csr_response(
            &elements,
            &signature,
            &challenge,
            &dac.public_key(),
            &[0; 32]
        )
        .unwrap_err(),
        CertError::CsrNonceMismatch
    );
    // Signed by some other key, or over another challenge.
    let other = PrivateKey::generate(&mut rng);
    assert_eq!(
        verify_csr_response(
            &elements,
            &sign(&elements, &other),
            &challenge,
            &dac.public_key(),
            &nonce
        )
        .unwrap_err(),
        CertError::CsrAttestationSignature
    );
    assert_eq!(
        verify_csr_response(
            &elements,
            &signature,
            &AttestationChallenge::from_bytes([0; 16]),
            &dac.public_key(),
            &nonce
        )
        .unwrap_err(),
        CertError::CsrAttestationSignature
    );
    // A CSR whose self-signature is broken, correctly attested by the DAC.
    let mut csr = build_csr(&operational).unwrap();
    let last = csr.len() - 3;
    csr[last] ^= 0x01;
    let bad_elements = NocsrElements {
        csr,
        csr_nonce: nonce,
    }
    .encode()
    .unwrap();
    let err = verify_csr_response(
        &bad_elements,
        &sign(&bad_elements, &dac),
        &challenge,
        &dac.public_key(),
        &nonce,
    )
    .unwrap_err();
    assert!(
        matches!(err, CertError::CsrSignature | CertError::Crypto(_)),
        "{err:?}"
    );
}

#[test]
fn compressed_fabric_id_and_operational_ipk_match_the_spec_vectors() {
    let root = totem_matter::crypto::P256PublicKey::from_uncompressed(&hex(concat!(
        "044a9f42b1ca4840d37292bbc7f6a7e11e22200c976fc900dbc98a7a383a641cb8",
        "254a2e56d4e295a847943b4e3897c4a773e930277b4d9fbede8a052686bfacfa"
    )))
    .unwrap();
    let id = compressed_fabric_id(&root, FabricId::new(0x2906_C908_D115_D362).unwrap()).unwrap();
    assert_eq!(id.to_bytes().to_vec(), hex("87e1b004e235a130"));
    let epoch = Ipk::from_bytes(support::hex_array("235bf7e62823d358dca4ba50b1535f4b"));
    let ipk = epoch.operational(id).unwrap();
    assert_eq!(
        ipk.expose_secret().to_vec(),
        hex("a6f5306baf6d050af23ba4bd6b9dd960")
    );
    let epoch1 = Ipk::from_bytes(support::hex_array("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
    let cfid: totem_matter::ids::CompressedFabricId = "2906C908D115D362".parse().unwrap();
    assert_eq!(
        epoch1.operational(cfid).unwrap().expose_secret().to_vec(),
        hex("1f19ed3cef8a211baf306faeeee7aac6")
    );
    assert_eq!(format!("{ipk:?}"), "Ipk(<redacted>)");
}

#[test]
fn signatures_round_trip_between_raw_and_der() {
    let mut rng = TestRng::new(9);
    let key = PrivateKey::generate(&mut rng);
    let sig = key.sign(b"message").unwrap();
    assert_eq!(EcdsaSignature::from_der(&sig.to_der()).unwrap(), sig);
    assert_eq!(EcdsaSignature::from_raw(&sig.to_raw()).unwrap(), sig);
    assert!(EcdsaSignature::from_raw(&[0u8; 64]).is_err());
    key.public_key().verify(b"message", &sig).unwrap();
    assert!(key.public_key().verify(b"messagf", &sig).is_err());
    let restored = PrivateKey::from_bytes(key.to_bytes().as_ref()).unwrap();
    assert_eq!(restored.public_key(), key.public_key());
    assert_eq!(format!("{key:?}"), "PrivateKey(<redacted>)");
}

// ---- extensions (RFC 5280 4.2) ----------------------------------------------------------

/// An extension with OID 1.2.3.4 and a NULL value, critical or not.
fn unknown_extension(critical: bool) -> X509Extension {
    let der = if critical {
        vec![
            0x30, 0x0C, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x05, 0x00,
        ]
    } else {
        vec![
            0x30, 0x09, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x04, 0x02, 0x05, 0x00,
        ]
    };
    X509Extension::Other(der)
}

/// `cert` with `extra` appended to its extensions, re-signed by `signer`.
fn with_extension(cert: &MatterCert, extra: X509Extension, signer: &dyn Signer) -> Vec<u8> {
    let mut tbs = cert.to_x509_tbs().unwrap();
    tbs.extensions.push(extra);
    tbs.sign(signer).unwrap()
}

#[test]
fn unrecognised_critical_extensions_fail_the_chain() {
    let mut rng = TestRng::new(20);
    let (rcac, root) = new_fabric(&mut rng);
    let key = PrivateKey::generate(&mut rng);
    let noc = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &VerifiedCsr::for_own_key(&key),
        &noc_params(validity_from(NOW_UNIX - 10, None)),
    )
    .unwrap();

    // NOC: through DER and through TLV.
    let critical_noc =
        MatterCert::from_x509_der(&with_extension(&noc, unknown_extension(true), &root)).unwrap();
    let via_tlv = MatterCert::decode_tlv(&critical_noc.encode_tlv().unwrap()).unwrap();
    for cert in [&critical_noc, &via_tlv] {
        assert_eq!(
            verify_chain(cert, None, &rcac, Some(now())).unwrap_err(),
            CertError::UnrecognisedCriticalExtension("NOC")
        );
    }

    // RCAC.
    let critical_rcac =
        MatterCert::from_x509_der(&with_extension(&rcac, unknown_extension(true), &root)).unwrap();
    assert_eq!(
        verify_chain(&noc, None, &critical_rcac, Some(now())).unwrap_err(),
        CertError::UnrecognisedCriticalExtension("RCAC")
    );

    // A non-critical unknown extension is carried and ignored.
    let plain_noc =
        MatterCert::from_x509_der(&with_extension(&noc, unknown_extension(false), &root)).unwrap();
    verify_chain(&plain_noc, None, &rcac, Some(now())).unwrap();
    let plain_via_tlv = MatterCert::decode_tlv(&plain_noc.encode_tlv().unwrap()).unwrap();
    verify_chain(&plain_via_tlv, None, &rcac, Some(now())).unwrap();
}

#[test]
fn duplicate_extensions_are_refused() {
    let mut rng = TestRng::new(21);
    let (rcac, root) = new_fabric(&mut rng);
    let key = PrivateKey::generate(&mut rng);
    let noc = issue_noc(
        &mut rng,
        &root,
        &rcac,
        &VerifiedCsr::for_own_key(&key),
        &noc_params(validity_from(NOW_UNIX - 10, None)),
    )
    .unwrap();

    // DER: a second basicConstraints claiming CA.
    let der = with_extension(
        &noc,
        X509Extension::BasicConstraints {
            is_ca: true,
            path_len: None,
        },
        &root,
    );
    assert_eq!(
        MatterCert::from_x509_der(&der).unwrap_err(),
        CertError::X509(X509Error::DuplicateExtension(oid::BASIC_CONSTRAINTS))
    );

    // TLV: a future extension carrying basicConstraints' OID (1.2.3.4 -> 2.5.29.19, both
    // three bytes) next to the real one.
    let plain =
        MatterCert::from_x509_der(&with_extension(&noc, unknown_extension(false), &root)).unwrap();
    let mut tlv = plain.encode_tlv().unwrap();
    let at = tlv
        .windows(5)
        .position(|w| w == [0x06, 0x03, 0x2A, 0x03, 0x04])
        .unwrap();
    tlv[at + 2..at + 5].copy_from_slice(&[0x55, 0x1D, 0x13]);
    assert_eq!(
        MatterCert::decode_tlv(&tlv).unwrap_err(),
        CertError::InvalidExtension("an extension repeats")
    );
}
