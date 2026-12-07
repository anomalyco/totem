//! Device attestation (Matter Core Specification 6.2): the DAC to PAI to PAA chain a device
//! presents during commissioning, checked against a shipped PAA trust store.
//!
//! [`verify_device_attestation`] fails closed with a typed error for every way a chain can be
//! wrong: a malformed certificate, a PAI not issued by a trusted PAA, a broken signature,
//! a CA flag or key usage out of profile, a repeated extension or an unrecognised critical
//! one (RFC 5280 4.2), a certificate outside its validity window at the
//! injected time, or vendor and product ids that disagree along the chain or with what the
//! device reports in Basic Information.
//!
//! Checks run in this order: parse, anchor to a trusted PAA, issuer names, signatures, then
//! the contents (profile, validity, ids). Nothing a certificate claims is looked at before
//! its signature is known good.
//!
//! The Certification Declaration (a CMS signature) is not verified here.

use crate::clock::UnixTime;
use crate::crypto::{EcdsaSignature, P256PublicKey};
use crate::ids::{ProductId, VendorId};
use crate::secret::AttestationChallenge;
use crate::x509::{key_usage, oid, ParsedCertificate, StringKind, X509Error};

/// Which certificate in the chain an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainLink {
    /// Device Attestation Certificate.
    Dac,
    /// Product Attestation Intermediate.
    Pai,
    /// Product Attestation Authority.
    Paa,
}

/// Why attestation failed. Every variant is a refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    /// A certificate did not parse.
    #[error("{0:?} is malformed: {1}")]
    Malformed(ChainLink, X509Error),
    /// A vendor or product id attribute is not four upper-case hex digits.
    #[error("{0:?} has a malformed vendor or product id")]
    MalformedId(ChainLink),
    /// No trusted PAA issued the PAI.
    #[error("the PAI is not issued by a trusted PAA")]
    UntrustedPaa,
    /// A certificate's issuer name or authority key id does not match the certificate above.
    #[error("{0:?} is not issued by the certificate above it")]
    IssuerMismatch(ChainLink),
    /// A signature does not verify.
    #[error("{0:?} signature does not verify")]
    BadSignature(ChainLink),
    /// A critical extension this crate does not recognise (RFC 5280 4.2).
    #[error("{0:?} carries an unrecognised critical extension")]
    UnrecognisedCriticalExtension(ChainLink),
    /// A CA flag, path length or key usage outside the attestation profile.
    #[error("{0:?} does not fit the attestation certificate profile")]
    Profile(ChainLink),
    /// Not yet valid at the given time.
    #[error("{0:?} is not yet valid")]
    NotYetValid(ChainLink),
    /// Expired at the given time.
    #[error("{0:?} has expired")]
    Expired(ChainLink),
    /// A required vendor id is missing.
    #[error("{0:?} carries no vendor id")]
    MissingVendorId(ChainLink),
    /// The DAC carries no product id.
    #[error("the DAC carries no product id")]
    MissingProductId,
    /// Vendor ids disagree along the chain.
    #[error("{0:?} vendor id differs from the DAC's")]
    VendorIdMismatch(ChainLink),
    /// The PAI's product id differs from the DAC's.
    #[error("PAI product id differs from the DAC's")]
    ProductIdMismatch,
    /// The DAC's vendor id is not the one the device reports.
    #[error("DAC vendor id {dac:#06x} is not the reported {reported:#06x}")]
    ReportedVendorIdMismatch {
        /// From the DAC.
        dac: u16,
        /// From Basic Information.
        reported: u16,
    },
    /// The DAC's product id is not the one the device reports.
    #[error("DAC product id {dac:#06x} is not the reported {reported:#06x}")]
    ReportedProductIdMismatch {
        /// From the DAC.
        dac: u16,
        /// From Basic Information.
        reported: u16,
    },
    /// The attestation response is not signed by the DAC key over the challenge.
    #[error("attestation signature does not verify")]
    AttestationSignature,
}

/// An attestation certificate with its Matter vendor and product ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationCert {
    parsed: ParsedCertificate,
    vendor_id: Option<VendorId>,
    product_id: Option<ProductId>,
}

fn parse_id(text: &str) -> Option<u16> {
    if text.len() != 4 {
        return None;
    }
    let mut value: u16 = 0;
    for byte in text.bytes() {
        let digit = match byte {
            b'0'..=b'9' => byte.checked_sub(b'0')?,
            b'A'..=b'F' => byte.checked_sub(b'A')?.checked_add(10)?,
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(u16::from(digit))?;
    }
    Some(value)
}

/// The legacy `Mvid:XXXX` / `Mpid:XXXX` encoding inside a common name.
fn id_in_common_name(cn: &str, marker: &str) -> Option<u16> {
    let at = cn.find(marker)?;
    let rest = cn.get(at.checked_add(marker.len())?..)?;
    parse_id(rest.get(..4)?)
}

impl AttestationCert {
    /// Parses a DER attestation certificate.
    pub fn from_der(der: &[u8], link: ChainLink) -> Result<Self, AttestationError> {
        let parsed =
            ParsedCertificate::from_der(der).map_err(|e| AttestationError::Malformed(link, e))?;
        let subject = &parsed.tbs.subject;
        let attribute = |o| {
            subject.iter().find(|a| a.oid == o).map(|a| {
                if a.kind != StringKind::Utf8 {
                    return None;
                }
                parse_id(&a.value)
            })
        };
        let common_name = subject
            .iter()
            .find(|a| a.oid == oid::COMMON_NAME)
            .map(|a| a.value.as_str());
        let id = |o, marker| -> Result<Option<u16>, AttestationError> {
            match attribute(o) {
                Some(Some(v)) => Ok(Some(v)),
                Some(None) => Err(AttestationError::MalformedId(link)),
                None => Ok(common_name.and_then(|cn| id_in_common_name(cn, marker))),
            }
        };
        let vendor_id = id(oid::MATTER_VID, "Mvid:")?.map(VendorId::new);
        let product_id = id(oid::MATTER_PID, "Mpid:")?.map(ProductId::new);
        Ok(AttestationCert {
            parsed,
            vendor_id,
            product_id,
        })
    }

    /// The vendor id, if the certificate carries one.
    pub fn vendor_id(&self) -> Option<VendorId> {
        self.vendor_id
    }

    /// The product id, if the certificate carries one.
    pub fn product_id(&self) -> Option<ProductId> {
        self.product_id
    }

    /// The subject public key.
    pub fn public_key(&self) -> &P256PublicKey {
        &self.parsed.tbs.public_key
    }

    /// The parsed certificate.
    pub fn certificate(&self) -> &ParsedCertificate {
        &self.parsed
    }

    fn issued_by(&self, issuer: &AttestationCert) -> bool {
        self.parsed.tbs.issuer == issuer.parsed.tbs.subject
            && match (
                self.parsed.authority_key_id(),
                issuer.parsed.subject_key_id(),
            ) {
                (Some(aki), Some(ski)) => aki == ski,
                (None, _) => true,
                (Some(_), None) => false,
            }
    }

    fn check_time(&self, at: UnixTime, link: ChainLink) -> Result<(), AttestationError> {
        if at < self.parsed.tbs.not_before {
            return Err(AttestationError::NotYetValid(link));
        }
        if at > self.parsed.tbs.not_after {
            return Err(AttestationError::Expired(link));
        }
        Ok(())
    }
}

/// The trusted Product Attestation Authorities.
#[derive(Debug, Clone, Default)]
pub struct PaaTrustStore {
    roots: Vec<AttestationCert>,
}

impl PaaTrustStore {
    /// An empty store (trusts nothing).
    pub fn new() -> Self {
        PaaTrustStore::default()
    }

    /// Adds a PAA after checking that it is a self-signed CA certificate.
    pub fn add_der(&mut self, der: &[u8]) -> Result<(), AttestationError> {
        let paa = AttestationCert::from_der(der, ChainLink::Paa)?;
        if !paa.issued_by(&paa) {
            return Err(AttestationError::IssuerMismatch(ChainLink::Paa));
        }
        paa.parsed
            .verify_signed_by(paa.public_key())
            .map_err(|_| AttestationError::BadSignature(ChainLink::Paa))?;
        check_ca_profile(&paa, ChainLink::Paa)?;
        self.roots.push(paa);
        Ok(())
    }

    /// Number of trusted PAAs.
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// True when nothing is trusted.
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    fn issuer_of(&self, pai: &AttestationCert) -> Option<&AttestationCert> {
        self.roots.iter().find(|paa| pai.issued_by(paa))
    }
}

fn check_critical_extensions(
    cert: &AttestationCert,
    link: ChainLink,
) -> Result<(), AttestationError> {
    if cert.parsed.has_unrecognised_critical_extension() {
        return Err(AttestationError::UnrecognisedCriticalExtension(link));
    }
    Ok(())
}

fn check_ca_profile(cert: &AttestationCert, link: ChainLink) -> Result<(), AttestationError> {
    check_critical_extensions(cert, link)?;
    let (is_ca, path_len) = cert
        .parsed
        .basic_constraints()
        .ok_or(AttestationError::Profile(link))?;
    let usage = cert
        .parsed
        .key_usage()
        .ok_or(AttestationError::Profile(link))?;
    let path_ok = match link {
        ChainLink::Pai => path_len == Some(0),
        ChainLink::Paa => path_len.is_none_or(|n| n <= 1),
        ChainLink::Dac => false,
    };
    if !is_ca || !path_ok || usage & key_usage::KEY_CERT_SIGN == 0 {
        return Err(AttestationError::Profile(link));
    }
    Ok(())
}

/// The ids a device reports in its Basic Information cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportedIdentity {
    /// `VendorID`.
    pub vendor_id: VendorId,
    /// `ProductID`.
    pub product_id: ProductId,
}

/// A device whose attestation chain checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedDevice {
    /// Vendor id from the DAC.
    pub vendor_id: VendorId,
    /// Product id from the DAC.
    pub product_id: ProductId,
    /// The DAC public key, which signs the attestation and CSR responses.
    pub dac_public_key: P256PublicKey,
}

/// Verifies a DAC and PAI (DER) against the trust store at time `at`, and against the
/// device's reported identity when known.
pub fn verify_device_attestation(
    dac_der: &[u8],
    pai_der: &[u8],
    trust: &PaaTrustStore,
    at: UnixTime,
    reported: Option<ReportedIdentity>,
) -> Result<AttestedDevice, AttestationError> {
    let dac = AttestationCert::from_der(dac_der, ChainLink::Dac)?;
    let pai = AttestationCert::from_der(pai_der, ChainLink::Pai)?;

    // Anchor and names.
    let paa = trust
        .issuer_of(&pai)
        .ok_or(AttestationError::UntrustedPaa)?;
    if !dac.issued_by(&pai) {
        return Err(AttestationError::IssuerMismatch(ChainLink::Dac));
    }

    // Signatures, before any claim inside the certificates is trusted.
    pai.parsed
        .verify_signed_by(paa.public_key())
        .map_err(|_| AttestationError::BadSignature(ChainLink::Pai))?;
    dac.parsed
        .verify_signed_by(pai.public_key())
        .map_err(|_| AttestationError::BadSignature(ChainLink::Dac))?;

    // Profile.
    check_ca_profile(&pai, ChainLink::Pai)?;
    check_critical_extensions(&dac, ChainLink::Dac)?;
    let (dac_is_ca, _) = dac
        .parsed
        .basic_constraints()
        .ok_or(AttestationError::Profile(ChainLink::Dac))?;
    let dac_usage = dac
        .parsed
        .key_usage()
        .ok_or(AttestationError::Profile(ChainLink::Dac))?;
    if dac_is_ca
        || dac_usage & key_usage::DIGITAL_SIGNATURE == 0
        || dac_usage & (key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN) != 0
    {
        return Err(AttestationError::Profile(ChainLink::Dac));
    }

    // Validity at the injected time.
    dac.check_time(at, ChainLink::Dac)?;
    pai.check_time(at, ChainLink::Pai)?;
    paa.check_time(at, ChainLink::Paa)?;

    // Vendor and product ids.
    let vendor_id = dac
        .vendor_id
        .ok_or(AttestationError::MissingVendorId(ChainLink::Dac))?;
    let product_id = dac.product_id.ok_or(AttestationError::MissingProductId)?;
    let pai_vendor = pai
        .vendor_id
        .ok_or(AttestationError::MissingVendorId(ChainLink::Pai))?;
    if pai_vendor != vendor_id {
        return Err(AttestationError::VendorIdMismatch(ChainLink::Pai));
    }
    if pai.product_id.is_some_and(|p| p != product_id) {
        return Err(AttestationError::ProductIdMismatch);
    }
    if paa.vendor_id.is_some_and(|v| v != vendor_id) {
        return Err(AttestationError::VendorIdMismatch(ChainLink::Paa));
    }
    if let Some(reported) = reported {
        if reported.vendor_id != vendor_id {
            return Err(AttestationError::ReportedVendorIdMismatch {
                dac: vendor_id.get(),
                reported: reported.vendor_id.get(),
            });
        }
        if reported.product_id != product_id {
            return Err(AttestationError::ReportedProductIdMismatch {
                dac: product_id.get(),
                reported: reported.product_id.get(),
            });
        }
    }
    Ok(AttestedDevice {
        vendor_id,
        product_id,
        dac_public_key: dac.public_key().clone(),
    })
}

/// Checks an `AttestationResponse` signature: ECDSA by the DAC key over
/// `AttestationElements || attestation challenge`.
pub fn verify_attestation_signature(
    attestation_elements: &[u8],
    signature: &EcdsaSignature,
    challenge: &AttestationChallenge,
    device: &AttestedDevice,
) -> Result<(), AttestationError> {
    let mut signed = attestation_elements.to_vec();
    signed.extend_from_slice(challenge.expose_secret());
    device
        .dac_public_key
        .verify(&signed, signature)
        .map_err(|_| AttestationError::AttestationSignature)
}
