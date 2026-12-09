//! Device attestation: connectedhomeip's test DAC / PAI / PAA chain, and generated chains
//! for every way attestation must fail closed.

mod support;

use support::{hex, TestRng, NOW_UNIX};
use totem_matter::attest::{
    verify_attestation_signature, verify_certification_declaration, verify_device_attestation,
    verify_device_attestation_with_revocation, AttestationError, CdTrustStore, CertificationType,
    ChainLink, PaaTrustStore, ReportedIdentity, RevocationChecker, RevocationList,
    RevocationTarget,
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

#[test]
fn paa_key_rollover_with_two_paas_sharing_subject_tries_second_key() {
    let mut rng = TestRng::new(101);
    let shared_subject = name("Rollover PAA", Some("FFF1"), None);
    let shared_ski = vec![0xAA; 20];

    let build_paa_with_ski = |key: &PrivateKey, ski: &[u8]| {
        let tbs = TbsCertificate {
            serial: vec![0x01, 0x02],
            issuer: shared_subject.clone(),
            not_before: UnixTime::from_unix_seconds(NOW_UNIX - YEAR),
            not_after: NO_WELL_DEFINED_EXPIRATION,
            subject: shared_subject.clone(),
            public_key: key.public_key(),
            extensions: vec![
                X509Extension::BasicConstraints {
                    is_ca: true,
                    path_len: Some(1),
                },
                X509Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
                X509Extension::SubjectKeyId(ski.to_vec()),
                X509Extension::AuthorityKeyId(ski.to_vec()),
            ],
        };
        tbs.sign(key).unwrap()
    };

    // Case 1: Two PAAs share both Subject DN and SKI (different keys); second key signed PAI.
    let key1 = PrivateKey::generate(&mut rng);
    let key2 = PrivateKey::generate(&mut rng);
    let paa1_der = build_paa_with_ski(&key1, &shared_ski);
    let paa2_der = build_paa_with_ski(&key2, &shared_ski);

    let pai_key = PrivateKey::generate(&mut rng);
    let pai_subject = name("Rollover PAI", Some("FFF1"), Some("8000"));
    let pai_der = TbsCertificate {
        serial: vec![0x02, 0x03],
        issuer: shared_subject.clone(),
        not_before: UnixTime::from_unix_seconds(NOW_UNIX - YEAR),
        not_after: NO_WELL_DEFINED_EXPIRATION,
        subject: pai_subject.clone(),
        public_key: pai_key.public_key(),
        extensions: vec![
            X509Extension::BasicConstraints {
                is_ca: true,
                path_len: Some(0),
            },
            X509Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
            X509Extension::SubjectKeyId(key_identifier(&pai_key.public_key()).to_vec()),
            X509Extension::AuthorityKeyId(shared_ski.clone()),
        ],
    }
    .sign(&key2)
    .unwrap();

    let pai_ca = Ca {
        key: pai_key,
        subject: pai_subject,
        der: pai_der.clone(),
    };
    let dac_key = PrivateKey::generate(&mut rng);
    let dac_der = cert(
        Some(&pai_ca),
        &dac_key,
        name("Rollover DAC", Some("FFF1"), Some("8000")),
        false,
        None,
        NO_WELL_DEFINED_EXPIRATION,
        &[],
    );

    let mut trust = PaaTrustStore::new();
    trust.add_der(&paa1_der).unwrap();
    trust.add_der(&paa2_der).unwrap();

    let device = verify_device_attestation(&dac_der, &pai_der, &trust, now(), None).unwrap();
    assert_eq!(device.vendor_id, VendorId::new(0xFFF1));
    assert_eq!(device.product_id, ProductId::new(0x8000));
}

#[test]
fn missing_aki_on_dac_or_pai_fails_closed() {
    let mut rng = TestRng::new(202);
    let paa = ca(
        None,
        name("AKI Test PAA", Some("FFF1"), None),
        Some(1),
        NO_WELL_DEFINED_EXPIRATION,
        &[],
        &mut rng,
    );
    let pai_key = PrivateKey::generate(&mut rng);
    let pai_subject = name("AKI Test PAI", Some("FFF1"), Some("8000"));
    // PAI without AuthorityKeyId
    let pai_no_aki = TbsCertificate {
        serial: vec![0x10],
        issuer: paa.subject.clone(),
        not_before: UnixTime::from_unix_seconds(NOW_UNIX - YEAR),
        not_after: NO_WELL_DEFINED_EXPIRATION,
        subject: pai_subject.clone(),
        public_key: pai_key.public_key(),
        extensions: vec![
            X509Extension::BasicConstraints {
                is_ca: true,
                path_len: Some(0),
            },
            X509Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
            X509Extension::SubjectKeyId(key_identifier(&pai_key.public_key()).to_vec()),
        ],
    }
    .sign(&paa.key)
    .unwrap();

    let pai_good = ca(
        Some(&paa),
        pai_subject.clone(),
        Some(0),
        NO_WELL_DEFINED_EXPIRATION,
        &[],
        &mut rng,
    );
    let dac_key = PrivateKey::generate(&mut rng);
    // DAC without AuthorityKeyId
    let dac_no_aki = TbsCertificate {
        serial: vec![0x11],
        issuer: pai_good.subject.clone(),
        not_before: UnixTime::from_unix_seconds(NOW_UNIX - YEAR),
        not_after: NO_WELL_DEFINED_EXPIRATION,
        subject: name("AKI Test DAC", Some("FFF1"), Some("8000")),
        public_key: dac_key.public_key(),
        extensions: vec![
            X509Extension::BasicConstraints {
                is_ca: false,
                path_len: None,
            },
            X509Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
            X509Extension::SubjectKeyId(key_identifier(&dac_key.public_key()).to_vec()),
        ],
    }
    .sign(&pai_good.key)
    .unwrap();
    let dac_good = cert(
        Some(&Ca {
            key: pai_key,
            subject: pai_subject,
            der: pai_no_aki.clone(),
        }),
        &dac_key,
        name("AKI Test DAC", Some("FFF1"), Some("8000")),
        false,
        None,
        NO_WELL_DEFINED_EXPIRATION,
        &[],
    );

    let mut trust = PaaTrustStore::new();
    trust.add_der(&paa.der).unwrap();

    assert_eq!(
        verify_device_attestation(&dac_good, &pai_no_aki, &trust, now(), None).unwrap_err(),
        AttestationError::MissingAuthorityKeyId(ChainLink::Pai)
    );
    assert_eq!(
        verify_device_attestation(&dac_no_aki, &pai_good.der, &trust, now(), None).unwrap_err(),
        AttestationError::MissingAuthorityKeyId(ChainLink::Dac)
    );
}

#[test]
fn duplicate_vid_pid_or_cn_subject_attributes_fail_closed() {
    let mut rng = TestRng::new(303);
    let paa = ca(
        None,
        name("Dup Attr PAA", Some("FFF1"), None),
        Some(1),
        NO_WELL_DEFINED_EXPIRATION,
        &[],
        &mut rng,
    );
    let pai = ca(
        Some(&paa),
        name("Dup Attr PAI", Some("FFF1"), Some("8000")),
        Some(0),
        NO_WELL_DEFINED_EXPIRATION,
        &[],
        &mut rng,
    );
    let mut trust = PaaTrustStore::new();
    trust.add_der(&paa.der).unwrap();
    let dac_key = PrivateKey::generate(&mut rng);

    let dup_cases = [
        (
            "duplicate VID",
            vec![
                NameAttribute::utf8(oid::COMMON_NAME, "Dup DAC"),
                NameAttribute::utf8(oid::MATTER_VID, "FFF1"),
                NameAttribute::utf8(oid::MATTER_VID, "FFF2"),
                NameAttribute::utf8(oid::MATTER_PID, "8000"),
            ],
        ),
        (
            "duplicate PID",
            vec![
                NameAttribute::utf8(oid::COMMON_NAME, "Dup DAC"),
                NameAttribute::utf8(oid::MATTER_VID, "FFF1"),
                NameAttribute::utf8(oid::MATTER_PID, "8000"),
                NameAttribute::utf8(oid::MATTER_PID, "8001"),
            ],
        ),
        (
            "duplicate CN",
            vec![
                NameAttribute::utf8(oid::COMMON_NAME, "Dup DAC 1"),
                NameAttribute::utf8(oid::COMMON_NAME, "Dup DAC 2"),
                NameAttribute::utf8(oid::MATTER_VID, "FFF1"),
                NameAttribute::utf8(oid::MATTER_PID, "8000"),
            ],
        ),
    ];

    for (label, subject) in dup_cases {
        let dac = cert(
            Some(&pai),
            &dac_key,
            subject,
            false,
            None,
            NO_WELL_DEFINED_EXPIRATION,
            &[],
        );
        let parsed_err = totem_matter::x509::ParsedCertificate::from_der(&dac).unwrap_err();
        assert!(
            matches!(parsed_err, X509Error::DuplicateSubjectAttribute(_)),
            "{label}: expected DuplicateSubjectAttribute, got {parsed_err:?}"
        );
        let attest_err = verify_device_attestation(&dac, &pai.der, &trust, now(), None).unwrap_err();
        assert!(
            matches!(
                attest_err,
                AttestationError::Malformed(ChainLink::Dac, X509Error::DuplicateSubjectAttribute(_))
            ),
            "{label}: expected Malformed(Dac, DuplicateSubjectAttribute), got {attest_err:?}"
        );
    }
}

#[test]
fn connectedhomeip_certification_declaration_verifies_and_rejects_failures() {
    let paa_trust = store(&[support::PAA_FFF1, support::PAA_NOVID]);
    let dev_fff2 = verify_device_attestation(
        &hex(support::DAC_FFF2_8001_0008),
        &hex(support::PAI_FFF2_8001),
        &paa_trust,
        now(),
        reported(0xFFF2, 0x8001),
    )
    .unwrap();
    let dev_fff1 = verify_device_attestation(
        &hex(support::DAC_FFF1_8000_0000),
        &hex(support::PAI_FFF1_8000),
        &paa_trust,
        now(),
        reported(0xFFF1, 0x8000),
    )
    .unwrap();

    let mut cd_trust = CdTrustStore::new();
    cd_trust.add_der(&hex(support::CD_SIGNING_CERT)).unwrap();
    assert_eq!(cd_trust.len(), 1);

    // 1. Valid connectedhomeip CD for FFF2 / 8001 passes.
    let cd_bytes = hex(support::CD_FFF2_8001);
    let cd = verify_certification_declaration(&cd_bytes, &cd_trust, now(), &dev_fff2).unwrap();
    assert_eq!(cd.format_version, 1);
    assert_eq!(cd.vendor_id, VendorId::new(0xFFF2));
    assert_eq!(cd.product_id_array, vec![ProductId::new(0x8001)]);
    assert_eq!(cd.device_type_id, 0x1234);
    assert_eq!(cd.certificate_id, "ZIG20141ZB330001-24");
    assert_eq!(cd.certification_type, CertificationType::Development);

    // 2. Valid connectedhomeip CD with DAC origin (FFF1 / 8000) passes for FFF1 / 8000 DAC.
    let cd_origin_bytes = hex(support::CD_FFF2_8001_8002_WITH_DAC_ORIGIN);
    let cd_origin =
        verify_certification_declaration(&cd_origin_bytes, &cd_trust, now(), &dev_fff1).unwrap();
    assert_eq!(cd_origin.vendor_id, VendorId::new(0xFFF2));
    assert_eq!(cd_origin.dac_origin_vendor_id, Some(VendorId::new(0xFFF1)));
    assert_eq!(cd_origin.dac_origin_product_id, Some(ProductId::new(0x8000)));

    // 3. Tampered CD signature fails closed.
    let mut bad_sig = cd_bytes.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    assert_eq!(
        verify_certification_declaration(&bad_sig, &cd_trust, now(), &dev_fff2).unwrap_err(),
        AttestationError::BadSignature(ChainLink::CdSigner)
    );

    // 4. Tampered CD payload (inside certificate_id) fails signature verification before parsing.
    let mut bad_payload = cd_bytes.clone();
    let pos = bad_payload
        .windows(4)
        .position(|w| w == b"ZIG2")
        .unwrap();
    bad_payload[pos] = b'X';
    assert_eq!(
        verify_certification_declaration(&bad_payload, &cd_trust, now(), &dev_fff2).unwrap_err(),
        AttestationError::BadSignature(ChainLink::CdSigner)
    );

    // 5. Untrusted CD signer (empty store) fails closed.
    assert_eq!(
        verify_certification_declaration(&cd_bytes, &CdTrustStore::new(), now(), &dev_fff2)
            .unwrap_err(),
        AttestationError::UntrustedCdSigner
    );

    // 6. CD signer not yet valid at injected time fails closed.
    let before_issue = UnixTime::from_unix_seconds(1_577_836_800);
    assert_eq!(
        verify_certification_declaration(&cd_bytes, &cd_trust, before_issue, &dev_fff2)
            .unwrap_err(),
        AttestationError::NotYetValid(ChainLink::CdSigner)
    );

    // 7. CD VID mismatch fails closed (CD for FFF3 presented with FFF2 DAC).
    let cd_fff3 = hex(support::CD_FFF3_8001);
    assert_eq!(
        verify_certification_declaration(&cd_fff3, &cd_trust, now(), &dev_fff2).unwrap_err(),
        AttestationError::CdVendorIdMismatch {
            cd: 0xFFF3,
            dac: 0xFFF2,
        }
    );

    // 8. CD PID mismatch fails closed (CD for FFF2/8001 presented with FFF2/8002 device).
    let mut wrong_pid = dev_fff2.clone();
    wrong_pid.product_id = ProductId::new(0x8002);
    assert_eq!(
        verify_certification_declaration(&cd_bytes, &cd_trust, now(), &wrong_pid).unwrap_err(),
        AttestationError::CdProductIdMismatch { dac: 0x8002 }
    );
}

#[test]
fn revocation_list_and_custom_checker_reject_revoked_dac_or_pai() {
    let trust = store(&[support::PAA_FFF1]);
    let dac_der = hex(support::DAC_FFF1_8000_0000);
    let pai_der = hex(support::PAI_FFF1_8000);
    let dac_parsed = totem_matter::x509::ParsedCertificate::from_der(&dac_der).unwrap();
    let pai_parsed = totem_matter::x509::ParsedCertificate::from_der(&pai_der).unwrap();

    // Clean empty revocation list accepts valid chain.
    let empty = RevocationList::new();
    assert!(empty.is_empty());
    verify_device_attestation_with_revocation(&dac_der, &pai_der, &trust, &empty, now(), None)
        .unwrap();

    // Revoking DAC by serial fails closed.
    let mut by_serial = RevocationList::new();
    by_serial.revoke_serial(dac_parsed.tbs.serial.clone());
    assert_eq!(
        verify_device_attestation_with_revocation(
            &dac_der,
            &pai_der,
            &trust,
            &by_serial,
            now(),
            None
        )
        .unwrap_err(),
        AttestationError::Revoked(ChainLink::Dac)
    );

    // Revoking DAC by (AKI, serial) fails closed.
    let mut by_issuer_serial = RevocationList::new();
    by_issuer_serial.revoke_issuer_serial(
        dac_parsed.authority_key_id().unwrap().to_vec(),
        dac_parsed.tbs.serial.clone(),
    );
    assert_eq!(
        verify_device_attestation_with_revocation(
            &dac_der,
            &pai_der,
            &trust,
            &by_issuer_serial,
            now(),
            None
        )
        .unwrap_err(),
        AttestationError::Revoked(ChainLink::Dac)
    );

    // Revoking PAI by SKI fails closed with Revoked(Pai).
    let mut pai_revoked = RevocationList::new();
    pai_revoked.revoke_subject_key_id(pai_parsed.subject_key_id().unwrap().to_vec());
    assert_eq!(
        verify_device_attestation_with_revocation(
            &dac_der,
            &pai_der,
            &trust,
            &pai_revoked,
            now(),
            None
        )
        .unwrap_err(),
        AttestationError::Revoked(ChainLink::Pai)
    );

    // Custom DCL-style RevocationChecker trait implementation works.
    struct VendorBlocklist(VendorId);
    impl RevocationChecker for VendorBlocklist {
        fn is_revoked(&self, target: &RevocationTarget<'_>) -> bool {
            target.link == ChainLink::Dac && target.vendor_id == Some(self.0)
        }
    }
    assert_eq!(
        verify_device_attestation_with_revocation(
            &dac_der,
            &pai_der,
            &trust,
            &VendorBlocklist(VendorId::new(0xFFF1)),
            now(),
            None
        )
        .unwrap_err(),
        AttestationError::Revoked(ChainLink::Dac)
    );
}

#[test]
fn printable_string_vid_pid_attestation_verifies_and_rejects_invalid_cases() {
    use totem_matter::x509::StringKind;

    let mut rng = TestRng::new(404);
    let printable = |o, v: &str| NameAttribute {
        oid: o,
        kind: StringKind::Printable,
        value: v.to_string(),
    };
    let ia5 = |o, v: &str| NameAttribute {
        oid: o,
        kind: StringKind::Ia5,
        value: v.to_string(),
    };

    // Certified devices (e.g. Thread thermostats) may encode VID/PID as PrintableString
    // on DAC, PAI, and PAA per Matter spec / RFC 5280.
    let paa = ca(
        None,
        vec![
            printable(oid::COMMON_NAME, "Printable PAA"),
            printable(oid::MATTER_VID, "125D"),
        ],
        Some(1),
        NO_WELL_DEFINED_EXPIRATION,
        &[],
        &mut rng,
    );
    let pai = ca(
        Some(&paa),
        vec![
            printable(oid::COMMON_NAME, "Printable PAI"),
            printable(oid::MATTER_VID, "125D"),
            printable(oid::MATTER_PID, "0001"),
        ],
        Some(0),
        NO_WELL_DEFINED_EXPIRATION,
        &[],
        &mut rng,
    );
    let mut trust = PaaTrustStore::new();
    trust.add_der(&paa.der).unwrap();

    let dac_key = PrivateKey::generate(&mut rng);
    let dac = cert(
        Some(&pai),
        &dac_key,
        vec![
            printable(oid::COMMON_NAME, "Thermostat DAC"),
            printable(oid::MATTER_VID, "125D"),
            printable(oid::MATTER_PID, "0001"),
        ],
        false,
        None,
        NO_WELL_DEFINED_EXPIRATION,
        &[],
    );

    let device =
        verify_device_attestation(&dac, &pai.der, &trust, now(), reported(0x125D, 0x0001))
            .unwrap();
    assert_eq!(device.vendor_id, VendorId::new(0x125D));
    assert_eq!(device.product_id, ProductId::new(0x0001));

    // Mixed encoding (UTF8String VID + PrintableString PID) also verifies.
    let mixed_dac = cert(
        Some(&pai),
        &dac_key,
        vec![
            NameAttribute::utf8(oid::COMMON_NAME, "Mixed DAC"),
            NameAttribute::utf8(oid::MATTER_VID, "125D"),
            printable(oid::MATTER_PID, "0001"),
        ],
        false,
        None,
        NO_WELL_DEFINED_EXPIRATION,
        &[],
    );
    let mixed = verify_device_attestation(
        &mixed_dac,
        &pai.der,
        &trust,
        now(),
        reported(0x125D, 0x0001),
    )
    .unwrap();
    assert_eq!(mixed.vendor_id, VendorId::new(0x125D));
    assert_eq!(mixed.product_id, ProductId::new(0x0001));

    // Duplicate VID across UTF8String + PrintableString is still rejected.
    let dup_mixed = cert(
        Some(&pai),
        &dac_key,
        vec![
            NameAttribute::utf8(oid::COMMON_NAME, "Dup Mixed DAC"),
            NameAttribute::utf8(oid::MATTER_VID, "125D"),
            printable(oid::MATTER_VID, "125D"),
            printable(oid::MATTER_PID, "0001"),
        ],
        false,
        None,
        NO_WELL_DEFINED_EXPIRATION,
        &[],
    );
    assert!(matches!(
        verify_device_attestation(&dup_mixed, &pai.der, &trust, now(), None).unwrap_err(),
        AttestationError::Malformed(ChainLink::Dac, X509Error::DuplicateSubjectAttribute(_))
    ));

    // IA5String VID is still refused as MalformedId.
    let ia5_dac = cert(
        Some(&pai),
        &dac_key,
        vec![
            printable(oid::COMMON_NAME, "IA5 DAC"),
            ia5(oid::MATTER_VID, "125D"),
            printable(oid::MATTER_PID, "0001"),
        ],
        false,
        None,
        NO_WELL_DEFINED_EXPIRATION,
        &[],
    );
    assert_eq!(
        verify_device_attestation(&ia5_dac, &pai.der, &trust, now(), None).unwrap_err(),
        AttestationError::MalformedId(ChainLink::Dac)
    );

    // Lowercase hex PrintableString PID is still refused as MalformedId.
    let bad_hex_dac = cert(
        Some(&pai),
        &dac_key,
        vec![
            printable(oid::COMMON_NAME, "Bad Hex DAC"),
            printable(oid::MATTER_VID, "125D"),
            printable(oid::MATTER_PID, "abcd"),
        ],
        false,
        None,
        NO_WELL_DEFINED_EXPIRATION,
        &[],
    );
    assert_eq!(
        verify_device_attestation(&bad_hex_dac, &pai.der, &trust, now(), None).unwrap_err(),
        AttestationError::MalformedId(ChainLink::Dac)
    );
}
