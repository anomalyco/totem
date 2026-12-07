//! Device attestation: connectedhomeip's test DAC / PAI / PAA chain, and generated chains
//! for every way attestation must fail closed.

mod support;

use support::{hex, TestRng, NOW_UNIX};
use totem_matter::attest::{
    verify_attestation_signature, verify_device_attestation, AttestationError, ChainLink,
    PaaTrustStore, ReportedIdentity,
};
use totem_matter::clock::UnixTime;
use totem_matter::crypto::{PrivateKey, Signer};
use totem_matter::ids::{ProductId, VendorId};
use totem_matter::secret::AttestationChallenge;
use totem_matter::x509::{
    key_identifier, key_usage, oid, NameAttribute, TbsCertificate, X509Error, X509Extension,
    NO_WELL_DEFINED_EXPIRATION,
};

fn now() -> UnixTime {
    UnixTime::from_unix_seconds(NOW_UNIX)
}

fn store(ders: &[&str]) -> PaaTrustStore {
    let mut store = PaaTrustStore::new();
    for der in ders {
        store.add_der(&hex(der)).unwrap();
    }
    store
}

fn reported(vid: u16, pid: u16) -> Option<ReportedIdentity> {
    Some(ReportedIdentity {
        vendor_id: VendorId::new(vid),
        product_id: ProductId::new(pid),
    })
}

#[test]
fn connectedhomeip_test_chain_attests() {
    let trust = store(&[support::PAA_FFF1]);
    let device = verify_device_attestation(
        &hex(support::DAC_FFF1_8000_0000),
        &hex(support::PAI_FFF1_8000),
        &trust,
        now(),
        reported(0xFFF1, 0x8000),
    )
    .unwrap();
    assert_eq!(device.vendor_id, VendorId::new(0xFFF1));
    assert_eq!(device.product_id, ProductId::new(0x8000));
}

#[test]
fn chain_under_a_paa_without_vendor_id_attests() {
    let trust = store(&[support::PAA_FFF1, support::PAA_NOVID]);
    let device = verify_device_attestation(
        &hex(support::DAC_FFF2_8001_0008),
        &hex(support::PAI_FFF2_8001),
        &trust,
        now(),
        None,
    )
    .unwrap();
    assert_eq!(device.vendor_id, VendorId::new(0xFFF2));
}

#[test]
fn tampered_dac_signature_fails_closed() {
    let trust = store(&[support::PAA_FFF1]);
    let mut dac = hex(support::DAC_FFF1_8000_0000);
    let last = dac.len() - 1;
    dac[last] ^= 0x01;
    assert_eq!(
        verify_device_attestation(&dac, &hex(support::PAI_FFF1_8000), &trust, now(), None)
            .unwrap_err(),
        AttestationError::BadSignature(ChainLink::Dac)
    );
}

#[test]
fn tampered_dac_contents_fail_closed() {
    let trust = store(&[support::PAA_FFF1]);
    let mut dac = hex(support::DAC_FFF1_8000_0000);
    // "Matter Test DAC 0000" -> "Matter Test DAC 0001".
    let at = dac
        .windows(20)
        .position(|w| w == b"Matter Test DAC 0000")
        .unwrap();
    dac[at + 19] = b'1';
    assert_eq!(
        verify_device_attestation(&dac, &hex(support::PAI_FFF1_8000), &trust, now(), None)
            .unwrap_err(),
        AttestationError::BadSignature(ChainLink::Dac)
    );
}

#[test]
fn untrusted_paa_fails_closed() {
    let dac = hex(support::DAC_FFF1_8000_0000);
    let pai = hex(support::PAI_FFF1_8000);
    assert_eq!(
        verify_device_attestation(&dac, &pai, &PaaTrustStore::new(), now(), None).unwrap_err(),
        AttestationError::UntrustedPaa
    );
    assert_eq!(
        verify_device_attestation(&dac, &pai, &store(&[support::PAA_NOVID]), now(), None)
            .unwrap_err(),
        AttestationError::UntrustedPaa
    );
    // The FFF2 chain hangs off the no-VID PAA, which is not trusted here.
    assert_eq!(
        verify_device_attestation(
            &hex(support::DAC_FFF2_8001_0008),
            &hex(support::PAI_FFF2_8001),
            &store(&[support::PAA_FFF1]),
            now(),
            None
        )
        .unwrap_err(),
        AttestationError::UntrustedPaa
    );
}

#[test]
fn dac_presented_with_the_wrong_pai_fails_closed() {
    let trust = store(&[support::PAA_FFF1, support::PAA_NOVID]);
    assert_eq!(
        verify_device_attestation(
            &hex(support::DAC_FFF2_8001_0008),
            &hex(support::PAI_FFF1_8000),
            &trust,
            now(),
            None
        )
        .unwrap_err(),
        AttestationError::IssuerMismatch(ChainLink::Dac)
    );
}

#[test]
fn not_yet_valid_fails_closed() {
    let trust = store(&[support::PAA_FFF1]);
    let before_issue = UnixTime::from_unix_seconds(1_577_836_800); // 2020-01-01
    assert_eq!(
        verify_device_attestation(
            &hex(support::DAC_FFF1_8000_0000),
            &hex(support::PAI_FFF1_8000),
            &trust,
            before_issue,
            None
        )
        .unwrap_err(),
        AttestationError::NotYetValid(ChainLink::Dac)
    );
}

#[test]
fn reported_identity_mismatch_fails_closed() {
    let trust = store(&[support::PAA_FFF1]);
    let dac = hex(support::DAC_FFF1_8000_0000);
    let pai = hex(support::PAI_FFF1_8000);
    assert_eq!(
        verify_device_attestation(&dac, &pai, &trust, now(), reported(0xFFF2, 0x8000)).unwrap_err(),
        AttestationError::ReportedVendorIdMismatch {
            dac: 0xFFF1,
            reported: 0xFFF2
        }
    );
    assert_eq!(
        verify_device_attestation(&dac, &pai, &trust, now(), reported(0xFFF1, 0x8001)).unwrap_err(),
        AttestationError::ReportedProductIdMismatch {
            dac: 0x8000,
            reported: 0x8001
        }
    );
}

#[test]
fn malformed_certificates_and_bad_trust_anchors_are_refused() {
    let trust = store(&[support::PAA_FFF1]);
    assert!(matches!(
        verify_device_attestation(
            &[0x30, 0x03, 0x02, 0x01, 0x01],
            &hex(support::PAI_FFF1_8000),
            &trust,
            now(),
            None
        )
        .unwrap_err(),
        AttestationError::Malformed(ChainLink::Dac, _)
    ));
    let mut s = PaaTrustStore::new();
    // A PAI is not self-signed, so it cannot be a trust anchor.
    assert!(s.add_der(&hex(support::PAI_FFF1_8000)).is_err());
    assert!(s.is_empty());
}

// ---- generated chains -------------------------------------------------------------------

struct Ca {
    key: PrivateKey,
    subject: Vec<NameAttribute>,
    der: Vec<u8>,
}

const YEAR: u64 = 365 * 86_400;

fn name(cn: &str, vid: Option<&str>, pid: Option<&str>) -> Vec<NameAttribute> {
    let mut out = vec![NameAttribute::utf8(oid::COMMON_NAME, cn)];
    if let Some(v) = vid {
        out.push(NameAttribute::utf8(oid::MATTER_VID, v));
    }
    if let Some(p) = pid {
        out.push(NameAttribute::utf8(oid::MATTER_PID, p));
    }
    out
}

fn cert(
    issuer: Option<&Ca>,
    key: &PrivateKey,
    subject: Vec<NameAttribute>,
    is_ca: bool,
    path_len: Option<u8>,
    not_after: UnixTime,
    extra: &[X509Extension],
) -> Vec<u8> {
    let public_key = key.public_key();
    let issuer_key_id = key_identifier(&issuer.map_or(public_key.clone(), |i| i.key.public_key()));
    let usage = if is_ca {
        key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN
    } else {
        key_usage::DIGITAL_SIGNATURE
    };
    let tbs = TbsCertificate {
        serial: vec![0x01, 0x23, 0x45],
        issuer: issuer.map_or(subject.clone(), |i| i.subject.clone()),
        not_before: UnixTime::from_unix_seconds(NOW_UNIX - YEAR),
        not_after,
        subject,
        public_key: public_key.clone(),
        extensions: vec![
            X509Extension::BasicConstraints { is_ca, path_len },
            X509Extension::KeyUsage(usage),
            X509Extension::SubjectKeyId(key_identifier(&public_key).to_vec()),
            X509Extension::AuthorityKeyId(issuer_key_id.to_vec()),
        ]
        .into_iter()
        .chain(extra.iter().cloned())
        .collect(),
    };
    let signer: &dyn Signer = issuer.map_or(key as &dyn Signer, |i| &i.key as &dyn Signer);
    tbs.sign(signer).unwrap()
}

fn ca(
    issuer: Option<&Ca>,
    subject: Vec<NameAttribute>,
    path_len: Option<u8>,
    not_after: UnixTime,
    extra: &[X509Extension],
    rng: &mut TestRng,
) -> Ca {
    let key = PrivateKey::generate(rng);
    let der = cert(
        issuer,
        &key,
        subject.clone(),
        true,
        path_len,
        not_after,
        extra,
    );
    Ca { key, subject, der }
}

struct Chain {
    trust: PaaTrustStore,
    pai: Vec<u8>,
    dac: Vec<u8>,
    dac_key: PrivateKey,
}

#[derive(Clone, Copy)]
struct Spec<'a> {
    paa_vid: Option<&'a str>,
    pai_vid: Option<&'a str>,
    pai_pid: Option<&'a str>,
    dac_vid: Option<&'a str>,
    dac_pid: Option<&'a str>,
    dac_cn: &'a str,
    dac_is_ca: bool,
    dac_not_after: UnixTime,
    pai_not_after: UnixTime,
    paa_not_after: UnixTime,
    dac_extra: &'a [X509Extension],
    pai_extra: &'a [X509Extension],
}

const GOOD: Spec<'static> = Spec {
    paa_vid: Some("FFF1"),
    pai_vid: Some("FFF1"),
    pai_pid: Some("8000"),
    dac_vid: Some("FFF1"),
    dac_pid: Some("8000"),
    dac_cn: "Totem Test DAC",
    dac_is_ca: false,
    dac_not_after: NO_WELL_DEFINED_EXPIRATION,
    pai_not_after: NO_WELL_DEFINED_EXPIRATION,
    paa_not_after: NO_WELL_DEFINED_EXPIRATION,
    dac_extra: &[],
    pai_extra: &[],
};

fn chain(spec: Spec<'_>) -> Chain {
    let mut rng = TestRng::new(42);
    let paa = ca(
        None,
        name("Totem Test PAA", spec.paa_vid, None),
        Some(1),
        spec.paa_not_after,
        &[],
        &mut rng,
    );
    let pai = ca(
        Some(&paa),
        name("Totem Test PAI", spec.pai_vid, spec.pai_pid),
        Some(0),
        spec.pai_not_after,
        spec.pai_extra,
        &mut rng,
    );
    let dac_key = PrivateKey::generate(&mut rng);
    let dac = cert(
        Some(&pai),
        &dac_key,
        name(spec.dac_cn, spec.dac_vid, spec.dac_pid),
        spec.dac_is_ca,
        None,
        spec.dac_not_after,
        spec.dac_extra,
    );
    let mut trust = PaaTrustStore::new();
    trust.add_der(&paa.der).unwrap();
    Chain {
        trust,
        pai: pai.der,
        dac,
        dac_key,
    }
}

fn run(spec: Spec<'_>) -> Result<totem_matter::attest::AttestedDevice, AttestationError> {
    let c = chain(spec);
    verify_device_attestation(&c.dac, &c.pai, &c.trust, now(), None)
}

#[test]
fn generated_chain_attests() {
    let device = run(GOOD).unwrap();
    assert_eq!(device.vendor_id, VendorId::new(0xFFF1));
    assert_eq!(device.product_id, ProductId::new(0x8000));
}

#[test]
fn expired_dac_fails_closed() {
    let spec = Spec {
        dac_not_after: UnixTime::from_unix_seconds(NOW_UNIX - 86_400),
        ..GOOD
    };
    assert_eq!(
        run(spec).unwrap_err(),
        AttestationError::Expired(ChainLink::Dac)
    );
}

#[test]
fn vendor_id_mismatches_fail_closed() {
    assert_eq!(
        run(Spec {
            pai_vid: Some("FFF2"),
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::VendorIdMismatch(ChainLink::Pai)
    );
    assert_eq!(
        run(Spec {
            dac_vid: Some("FFF2"),
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::VendorIdMismatch(ChainLink::Pai)
    );
    assert_eq!(
        run(Spec {
            paa_vid: Some("FFF3"),
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::VendorIdMismatch(ChainLink::Paa)
    );
    assert_eq!(
        run(Spec {
            pai_pid: Some("8001"),
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::ProductIdMismatch
    );
}

#[test]
fn missing_ids_fail_closed() {
    assert_eq!(
        run(Spec {
            dac_vid: None,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::MissingVendorId(ChainLink::Dac)
    );
    assert_eq!(
        run(Spec {
            dac_pid: None,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::MissingProductId
    );
    assert_eq!(
        run(Spec {
            pai_vid: None,
            pai_pid: None,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::MissingVendorId(ChainLink::Pai)
    );
    assert_eq!(
        run(Spec {
            dac_vid: Some("fff1"),
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::MalformedId(ChainLink::Dac)
    );
}

#[test]
fn legacy_common_name_ids_are_read() {
    let spec = Spec {
        dac_vid: None,
        dac_pid: None,
        dac_cn: "ACME Mvid:FFF1 Mpid:8000",
        ..GOOD
    };
    let device = run(spec).unwrap();
    assert_eq!(device.product_id, ProductId::new(0x8000));
}

#[test]
fn a_ca_flagged_dac_fails_closed() {
    assert_eq!(
        run(Spec {
            dac_is_ca: true,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::Profile(ChainLink::Dac)
    );
}

#[test]
fn attestation_signature_binds_the_dac_key_and_the_challenge() {
    let c = chain(GOOD);
    let device = verify_device_attestation(&c.dac, &c.pai, &c.trust, now(), None).unwrap();
    let challenge = AttestationChallenge::from_bytes([7; 16]);
    let elements = b"attestation elements";
    let mut signed = elements.to_vec();
    signed.extend_from_slice(challenge.expose_secret());
    let signature = c.dac_key.sign(&signed).unwrap();
    verify_attestation_signature(elements, &signature, &challenge, &device).unwrap();
    assert_eq!(
        verify_attestation_signature(
            elements,
            &signature,
            &AttestationChallenge::from_bytes([8; 16]),
            &device
        )
        .unwrap_err(),
        AttestationError::AttestationSignature
    );
}

// ---- extensions (RFC 5280 4.2) and the rest of the validity windows ---------------------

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

#[test]
fn unrecognised_critical_extensions_fail_closed() {
    let critical = [unknown_extension(true)];
    assert_eq!(
        run(Spec {
            dac_extra: &critical,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::UnrecognisedCriticalExtension(ChainLink::Dac)
    );
    assert_eq!(
        run(Spec {
            pai_extra: &critical,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::UnrecognisedCriticalExtension(ChainLink::Pai)
    );
    // An extension this crate does not model, such as nameConstraints, is refused when
    // critical: the issuer's restriction must not be silently dropped.
    let name_constraints = [X509Extension::Other(vec![
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x1E, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
    ])];
    assert_eq!(
        run(Spec {
            pai_extra: &name_constraints,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::UnrecognisedCriticalExtension(ChainLink::Pai)
    );
    // The PAA is refused when it is added to the trust store.
    let mut rng = TestRng::new(9);
    let paa = ca(
        None,
        name("Totem Test PAA", Some("FFF1"), None),
        Some(1),
        NO_WELL_DEFINED_EXPIRATION,
        &critical,
        &mut rng,
    );
    assert_eq!(
        PaaTrustStore::new().add_der(&paa.der).unwrap_err(),
        AttestationError::UnrecognisedCriticalExtension(ChainLink::Paa)
    );
}

#[test]
fn unrecognised_non_critical_extensions_are_ignored() {
    let extra = [unknown_extension(false)];
    run(Spec {
        dac_extra: &extra,
        pai_extra: &extra,
        ..GOOD
    })
    .unwrap();
}

#[test]
fn duplicate_extensions_fail_closed() {
    let second_ca = [X509Extension::BasicConstraints {
        is_ca: true,
        path_len: None,
    }];
    assert_eq!(
        run(Spec {
            dac_extra: &second_ca,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::Malformed(
            ChainLink::Dac,
            X509Error::DuplicateExtension(oid::BASIC_CONSTRAINTS)
        )
    );
    let second_usage = [X509Extension::KeyUsage(key_usage::KEY_CERT_SIGN)];
    assert_eq!(
        run(Spec {
            dac_extra: &second_usage,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::Malformed(
            ChainLink::Dac,
            X509Error::DuplicateExtension(oid::KEY_USAGE)
        )
    );
    let twice = [unknown_extension(false), unknown_extension(false)];
    assert!(matches!(
        run(Spec {
            pai_extra: &twice,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::Malformed(ChainLink::Pai, X509Error::DuplicateExtension(_))
    ));
}

#[test]
fn expired_pai_and_paa_fail_closed() {
    let yesterday = UnixTime::from_unix_seconds(NOW_UNIX - 86_400);
    assert_eq!(
        run(Spec {
            pai_not_after: yesterday,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::Expired(ChainLink::Pai)
    );
    assert_eq!(
        run(Spec {
            paa_not_after: yesterday,
            ..GOOD
        })
        .unwrap_err(),
        AttestationError::Expired(ChainLink::Paa)
    );
}
