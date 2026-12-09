//! Device attestation (Matter Core Specification 6.2 and 6.3): the DAC to PAI to PAA chain
//! a device presents during commissioning, revocation checks, and CMS Certification
//! Declaration verification against a trusted CSA signing store.
//!
//! [`verify_device_attestation_with_revocation`] fails closed with a typed error for every way
//! a chain can be wrong: a malformed certificate, a missing Authority Key Identifier on DAC or
//! PAI, a PAI not issued by a trusted PAA, a broken signature, a revoked DAC or PAI, a CA flag
//! or key usage out of profile, a repeated extension or an unrecognised critical one
//! (RFC 5280 4.2), a certificate outside its validity window at the injected time, or vendor
//! and product ids that disagree along the chain or with what the device reports in Basic
//! Information.
//!
//! [`verify_certification_declaration`] parses a DER CMS `SignedData` Certification
//! Declaration, verifies its ECDSA P-256 signature over the encapsulated Matter TLV payload
//! against [`CdTrustStore`] before trusting any field inside, checks signer validity at the
//! injected time, and confirms vendor, product and authorized PAA consistency with the
//! attested device.

use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::OctetString;
use der::{Decode, Tag, Tagged};

use crate::clock::UnixTime;
use crate::crypto::{EcdsaSignature, P256PublicKey};
use crate::ids::{ProductId, VendorId};
use crate::secret::AttestationChallenge;
use crate::tlv::{TlvElement, TlvValue};
use crate::x509::{key_usage, oid, ParsedCertificate, StringKind, X509Error};

/// Which certificate in the attestation chain an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainLink {
    /// Device Attestation Certificate.
    Dac,
    /// Product Attestation Intermediate.
    Pai,
    /// Product Attestation Authority.
    Paa,
    /// Certification Declaration signing certificate.
    CdSigner,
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
    /// A DAC or PAI omits the required Authority Key Identifier extension.
    #[error("{0:?} carries no authority key identifier")]
    MissingAuthorityKeyId(ChainLink),
    /// A signature does not verify.
    #[error("{0:?} signature does not verify")]
    BadSignature(ChainLink),
    /// A certificate has been revoked.
    #[error("{0:?} is revoked")]
    Revoked(ChainLink),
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
    /// The Certification Declaration CMS envelope or TLV payload is malformed.
    #[error("certification declaration is malformed: {0}")]
    MalformedCertificationDeclaration(String),
    /// No trusted CD signing certificate matches the CMS SignerIdentifier.
    #[error("certification declaration signer is not trusted")]
    UntrustedCdSigner,
    /// The Certification Declaration's vendor id disagrees with the DAC.
    #[error("certification declaration vendor id {cd:#06x} does not match DAC {dac:#06x}")]
    CdVendorIdMismatch {
        /// Expected vendor id from the Certification Declaration.
        cd: u16,
        /// Vendor id from the DAC.
        dac: u16,
    },
    /// The DAC's product id is not listed in the Certification Declaration.
    #[error("DAC product id {dac:#06x} is not authorized by the certification declaration")]
    CdProductIdMismatch {
        /// Product id from the DAC.
        dac: u16,
    },
    /// The attested PAA is not listed in the Certification Declaration's authorized PAA list.
    #[error("PAA is not in the certification declaration's authorized PAA list")]
    CdUnauthorizedPaa,
}

/// Certificate identity passed to a [`RevocationChecker`] (for example a DCL revocation
/// list or CRL).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RevocationTarget<'a> {
    /// Which link in the attestation chain is being checked (`Dac` or `Pai`).
    pub link: ChainLink,
    /// Certificate serial number content octets.
    pub serial: &'a [u8],
    /// Subject Key Identifier bytes, if present.
    pub subject_key_id: Option<&'a [u8]>,
    /// Authority Key Identifier bytes, if present.
    pub authority_key_id: Option<&'a [u8]>,
    /// Vendor id from the certificate, if present.
    pub vendor_id: Option<VendorId>,
    /// Product id from the certificate, if present.
    pub product_id: Option<ProductId>,
}

/// Hook for checking whether a DAC or PAI has been revoked (such as via Distributed
/// Compliance Ledger revocation entries).
pub trait RevocationChecker {
    /// Returns `true` when `target` is revoked and must be refused.
    fn is_revoked(&self, target: &RevocationTarget<'_>) -> bool;
}

/// An in-memory set of revoked attestation certificates keyed by serial number,
/// `(authority_key_id, serial)` pair, or Subject Key Identifier.
///
/// Defaults to empty (revokes nothing).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationList {
    serials: Vec<Vec<u8>>,
    issuer_serials: Vec<(Vec<u8>, Vec<u8>)>,
    subject_key_ids: Vec<Vec<u8>>,
}

impl RevocationList {
    /// An empty revocation list.
    pub fn new() -> Self {
        RevocationList::default()
    }

    /// Marks any certificate with `serial` as revoked.
    pub fn revoke_serial(&mut self, serial: impl Into<Vec<u8>>) {
        self.serials.push(serial.into());
    }

    /// Marks the certificate with `serial` issued by the CA identified by `authority_key_id`
    /// as revoked.
    pub fn revoke_issuer_serial(
        &mut self,
        authority_key_id: impl Into<Vec<u8>>,
        serial: impl Into<Vec<u8>>,
    ) {
        self.issuer_serials
            .push((authority_key_id.into(), serial.into()));
    }

    /// Marks any certificate whose Subject Key Identifier equals `subject_key_id` as revoked.
    pub fn revoke_subject_key_id(&mut self, subject_key_id: impl Into<Vec<u8>>) {
        self.subject_key_ids.push(subject_key_id.into());
    }

    /// True when no revocation entries are configured.
    pub fn is_empty(&self) -> bool {
        self.serials.is_empty()
            && self.issuer_serials.is_empty()
            && self.subject_key_ids.is_empty()
    }

    /// Total number of revocation entries.
    pub fn len(&self) -> usize {
        self.serials
            .len()
            .saturating_add(self.issuer_serials.len())
            .saturating_add(self.subject_key_ids.len())
    }
}

impl RevocationChecker for RevocationList {
    fn is_revoked(&self, target: &RevocationTarget<'_>) -> bool {
        if self.serials.iter().any(|s| s.as_slice() == target.serial) {
            return true;
        }
        if let Some(aki) = target.authority_key_id {
            if self
                .issuer_serials
                .iter()
                .any(|(issuer_aki, serial)| {
                    issuer_aki.as_slice() == aki && serial.as_slice() == target.serial
                })
            {
                return true;
            }
        }
        if let Some(ski) = target.subject_key_id {
            if self
                .subject_key_ids
                .iter()
                .any(|revoked_ski| revoked_ski.as_slice() == ski)
            {
                return true;
            }
        }
        false
    }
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
                if !matches!(a.kind, StringKind::Utf8 | StringKind::Printable) {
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
                _ => false,
            }
    }

    fn is_self_issued_root(&self) -> bool {
        if self.parsed.tbs.issuer != self.parsed.tbs.subject {
            return false;
        }
        let Some(ski) = self.parsed.subject_key_id() else {
            return false;
        };
        match self.parsed.authority_key_id() {
            Some(aki) => aki == ski,
            None => true,
        }
    }

    fn revocation_target(&self, link: ChainLink) -> RevocationTarget<'_> {
        RevocationTarget {
            link,
            serial: self.parsed.tbs.serial.as_slice(),
            subject_key_id: self.parsed.subject_key_id(),
            authority_key_id: self.parsed.authority_key_id(),
            vendor_id: self.vendor_id,
            product_id: self.product_id,
        }
    }

    fn check_time(&self, at: UnixTime, link: ChainLink) -> Result<(), AttestationError> {
        check_parsed_time(&self.parsed, at, link)
    }
}

fn check_parsed_time(
    parsed: &ParsedCertificate,
    at: UnixTime,
    link: ChainLink,
) -> Result<(), AttestationError> {
    if at < parsed.tbs.not_before {
        return Err(AttestationError::NotYetValid(link));
    }
    if at > parsed.tbs.not_after {
        return Err(AttestationError::Expired(link));
    }
    Ok(())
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
        if !paa.is_self_issued_root() {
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

    fn matching_issuers<'a>(
        &'a self,
        pai: &'a AttestationCert,
    ) -> impl Iterator<Item = &'a AttestationCert> {
        self.roots.iter().filter(move |paa| pai.issued_by(paa))
    }
}

/// The trusted CSA Certification Declaration signing certificates.
#[derive(Debug, Clone, Default)]
pub struct CdTrustStore {
    signers: Vec<ParsedCertificate>,
}

impl CdTrustStore {
    /// An empty store (trusts no CD signers).
    pub fn new() -> Self {
        CdTrustStore::default()
    }

    /// Adds a DER-encoded CD signing certificate to the trust store.
    ///
    /// Rejects certificates that are malformed, carry unrecognised critical extensions, omit
    /// Subject Key Identifier, or fail self-signature verification when self-issued.
    pub fn add_der(&mut self, der: &[u8]) -> Result<(), AttestationError> {
        let parsed = ParsedCertificate::from_der(der)
            .map_err(|e| AttestationError::Malformed(ChainLink::CdSigner, e))?;
        if parsed.has_unrecognised_critical_extension() {
            return Err(AttestationError::UnrecognisedCriticalExtension(
                ChainLink::CdSigner,
            ));
        }
        if parsed.subject_key_id().is_none() {
            return Err(AttestationError::Profile(ChainLink::CdSigner));
        }
        if parsed.tbs.issuer == parsed.tbs.subject {
            parsed
                .verify_signed_by(&parsed.tbs.public_key)
                .map_err(|_| AttestationError::BadSignature(ChainLink::CdSigner))?;
        }
        self.signers.push(parsed);
        Ok(())
    }

    /// Number of trusted CD signing certificates.
    pub fn len(&self) -> usize {
        self.signers.len()
    }

    /// True when no CD signers are trusted.
    pub fn is_empty(&self) -> bool {
        self.signers.is_empty()
    }

    fn matching_signers<'a>(
        &'a self,
        ski: &'a [u8],
    ) -> impl Iterator<Item = &'a ParsedCertificate> {
        self.signers
            .iter()
            .filter(move |cert| cert.subject_key_id() == Some(ski))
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
        ChainLink::Dac | ChainLink::CdSigner => false,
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
    /// Subject Key Identifier of the trusted PAA that anchored this chain.
    pub paa_subject_key_id: Vec<u8>,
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
    verify_device_attestation_with_revocation(
        dac_der,
        pai_der,
        trust,
        &RevocationList::new(),
        at,
        reported,
    )
}

/// Verifies a DAC and PAI (DER) against the trust store and `revocation` checker at time `at`,
/// and against the device's reported identity when known.
pub fn verify_device_attestation_with_revocation(
    dac_der: &[u8],
    pai_der: &[u8],
    trust: &PaaTrustStore,
    revocation: &dyn RevocationChecker,
    at: UnixTime,
    reported: Option<ReportedIdentity>,
) -> Result<AttestedDevice, AttestationError> {
    let dac = AttestationCert::from_der(dac_der, ChainLink::Dac)?;
    let pai = AttestationCert::from_der(pai_der, ChainLink::Pai)?;

    if pai.parsed.authority_key_id().is_none() {
        return Err(AttestationError::MissingAuthorityKeyId(ChainLink::Pai));
    }
    if dac.parsed.authority_key_id().is_none() {
        return Err(AttestationError::MissingAuthorityKeyId(ChainLink::Dac));
    }

    // Anchor and names: try every candidate PAA matching subject and AKI (supports key rollover).
    let mut candidates = trust.matching_issuers(&pai).peekable();
    if candidates.peek().is_none() {
        return Err(AttestationError::UntrustedPaa);
    }
    if !dac.issued_by(&pai) {
        return Err(AttestationError::IssuerMismatch(ChainLink::Dac));
    }

    // Signatures, before any claim inside the certificates is trusted.
    let paa = candidates
        .find(|paa| pai.parsed.verify_signed_by(paa.public_key()).is_ok())
        .ok_or(AttestationError::BadSignature(ChainLink::Pai))?;
    dac.parsed
        .verify_signed_by(pai.public_key())
        .map_err(|_| AttestationError::BadSignature(ChainLink::Dac))?;

    // Revocation check on PAI and DAC.
    if revocation.is_revoked(&pai.revocation_target(ChainLink::Pai)) {
        return Err(AttestationError::Revoked(ChainLink::Pai));
    }
    if revocation.is_revoked(&dac.revocation_target(ChainLink::Dac)) {
        return Err(AttestationError::Revoked(ChainLink::Dac));
    }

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
    let paa_subject_key_id = paa.parsed.subject_key_id().unwrap_or_default().to_vec();
    Ok(AttestedDevice {
        vendor_id,
        product_id,
        dac_public_key: dac.public_key().clone(),
        paa_subject_key_id,
    })
}

/// Certification status declared in a Matter Certification Declaration (Matter 1.4 section 6.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificationType {
    /// Development and test (`0`).
    Development,
    /// Provisional (`1`).
    Provisional,
    /// Official CSA certification (`2`).
    Official,
}

/// Parsed payload of a Matter Certification Declaration (Matter 1.4 section 6.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificationDeclaration {
    /// Format version (must be `1`).
    pub format_version: u16,
    /// Vendor id certified by this declaration.
    pub vendor_id: VendorId,
    /// Product ids certified by this declaration (1 to 100 entries).
    pub product_id_array: Vec<ProductId>,
    /// Primary Matter device type id.
    pub device_type_id: u32,
    /// 19-character CSA certificate identifier.
    pub certificate_id: String,
    /// Security level (`0`).
    pub security_level: u8,
    /// Security information bitmask (`0`).
    pub security_information: u16,
    /// Version number.
    pub version_number: u16,
    /// Certification type (development, provisional, or official).
    pub certification_type: CertificationType,
    /// Optional DAC origin vendor id (present iff `dac_origin_product_id` is present).
    pub dac_origin_vendor_id: Option<VendorId>,
    /// Optional DAC origin product id (present iff `dac_origin_vendor_id` is present).
    pub dac_origin_product_id: Option<ProductId>,
    /// Optional list of authorized 20-byte PAA Subject Key Identifiers (1 to 10 entries).
    pub authorized_paa_list: Option<Vec<[u8; 20]>>,
}

fn cd_err(msg: &str) -> AttestationError {
    AttestationError::MalformedCertificationDeclaration(msg.to_string())
}

fn is_sha256_alg(alg: &x509_cert::spki::AlgorithmIdentifierOwned) -> bool {
    if alg.oid != oid::SHA256 {
        return false;
    }
    match &alg.parameters {
        None => true,
        Some(any) => any.tag() == Tag::Null && any.value().is_empty(),
    }
}

fn is_ecdsa_sha256_alg(alg: &x509_cert::spki::AlgorithmIdentifierOwned) -> bool {
    alg.oid == oid::ECDSA_WITH_SHA256 && alg.parameters.is_none()
}

impl CertificationDeclaration {
    /// Parses the encapsulated Matter TLV payload of a Certification Declaration.
    pub fn decode_tlv(tlv: &[u8]) -> Result<Self, AttestationError> {
        let elem = TlvElement::decode(tlv)
            .map_err(|_| cd_err("encapsulated CD payload is not valid TLV"))?;
        let TlvValue::Structure(s) = elem.value else {
            return Err(cd_err("encapsulated CD payload is not a TLV structure"));
        };

        let req_u16 = |tag: u8, label: &str| -> Result<u16, AttestationError> {
            let v = s
                .context(tag)
                .and_then(TlvValue::as_u64)
                .ok_or_else(|| cd_err(label))?;
            u16::try_from(v).map_err(|_| cd_err(label))
        };
        let req_u32 = |tag: u8, label: &str| -> Result<u32, AttestationError> {
            let v = s
                .context(tag)
                .and_then(TlvValue::as_u64)
                .ok_or_else(|| cd_err(label))?;
            u32::try_from(v).map_err(|_| cd_err(label))
        };
        let req_u8 = |tag: u8, label: &str| -> Result<u8, AttestationError> {
            let v = s
                .context(tag)
                .and_then(TlvValue::as_u64)
                .ok_or_else(|| cd_err(label))?;
            u8::try_from(v).map_err(|_| cd_err(label))
        };
        let opt_u16 = |tag: u8, label: &str| -> Result<Option<u16>, AttestationError> {
            match s.context(tag) {
                None => Ok(None),
                Some(v) => v
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .map(Some)
                    .ok_or_else(|| cd_err(label)),
            }
        };

        let format_version = req_u16(0, "missing or invalid format_version")?;
        if format_version != 1 {
            return Err(cd_err("unsupported format_version"));
        }
        let vendor_id = VendorId::new(req_u16(1, "missing or invalid vendor_id")?);

        let pid_list = match s.context(2) {
            Some(TlvValue::Array(items)) => items,
            _ => return Err(cd_err("missing or invalid product_id_array")),
        };
        if pid_list.is_empty() || pid_list.len() > 100 {
            return Err(cd_err("product_id_array length out of range"));
        }
        let mut product_id_array = Vec::with_capacity(pid_list.len());
        for item in pid_list {
            let pid = item
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| cd_err("invalid product_id_array entry"))?;
            product_id_array.push(ProductId::new(pid));
        }

        let device_type_id = req_u32(3, "missing or invalid device_type_id")?;
        let certificate_id = match s.context(4) {
            Some(TlvValue::Utf8(text)) if text.len() == 19 => text.clone(),
            _ => return Err(cd_err("missing or invalid certificate_id")),
        };
        let security_level = req_u8(5, "missing or invalid security_level")?;
        if security_level != 0 {
            return Err(cd_err("unsupported security_level"));
        }
        let security_information = req_u16(6, "missing or invalid security_information")?;
        if security_information != 0 {
            return Err(cd_err("unsupported security_information"));
        }
        let version_number = req_u16(7, "missing or invalid version_number")?;
        let certification_type = match req_u8(8, "missing or invalid certification_type")? {
            0 => CertificationType::Development,
            1 => CertificationType::Provisional,
            2 => CertificationType::Official,
            _ => return Err(cd_err("invalid certification_type")),
        };

        let dac_origin_vendor_id =
            opt_u16(9, "invalid dac_origin_vendor_id")?.map(VendorId::new);
        let dac_origin_product_id =
            opt_u16(10, "invalid dac_origin_product_id")?.map(ProductId::new);
        if dac_origin_vendor_id.is_some() != dac_origin_product_id.is_some() {
            return Err(cd_err(
                "dac_origin_vendor_id and dac_origin_product_id must both be present or absent",
            ));
        }

        let authorized_paa_list = match s.context(11) {
            None => None,
            Some(TlvValue::Array(items)) => {
                if items.is_empty() || items.len() > 10 {
                    return Err(cd_err("authorized_paa_list length out of range"));
                }
                let mut skis = Vec::with_capacity(items.len());
                for item in items {
                    let bytes = item
                        .as_bytes()
                        .ok_or_else(|| cd_err("invalid authorized_paa_list entry"))?;
                    let ski = <[u8; 20]>::try_from(bytes)
                        .map_err(|_| cd_err("authorized_paa_list entry must be 20 bytes"))?;
                    skis.push(ski);
                }
                Some(skis)
            }
            Some(_) => return Err(cd_err("authorized_paa_list must be an array")),
        };

        Ok(CertificationDeclaration {
            format_version,
            vendor_id,
            product_id_array,
            device_type_id,
            certificate_id,
            security_level,
            security_information,
            version_number,
            certification_type,
            dac_origin_vendor_id,
            dac_origin_product_id,
            authorized_paa_list,
        })
    }
}

/// Verifies a DER CMS `SignedData` Certification Declaration against `cd_trust` at time `at`,
/// and checks VID, PID and authorized PAA consistency with `device`.
///
/// The CMS signature is verified before any field inside the encapsulated TLV payload is
/// parsed or trusted.
pub fn verify_certification_declaration(
    cd_cms_der: &[u8],
    cd_trust: &CdTrustStore,
    at: UnixTime,
    device: &AttestedDevice,
) -> Result<CertificationDeclaration, AttestationError> {
    let content_info = ContentInfo::from_der(cd_cms_der)
        .map_err(|_| cd_err("CMS ContentInfo DER parse failed"))?;
    if content_info.content_type != oid::CMS_SIGNED_DATA {
        return Err(cd_err("CMS content_type is not id-signedData"));
    }

    let signed_data: SignedData = content_info
        .content
        .decode_as()
        .map_err(|_| cd_err("CMS SignedData DER parse failed"))?;
    if signed_data.version != CmsVersion::V3 {
        return Err(cd_err("CMS SignedData version must be 3"));
    }

    let digest_algs = signed_data.digest_algorithms.as_slice();
    if digest_algs.len() != 1 || !digest_algs.iter().all(is_sha256_alg) {
        return Err(cd_err("CMS digestAlgorithms must contain only SHA-256"));
    }

    if signed_data.encap_content_info.econtent_type != oid::CMS_DATA {
        return Err(cd_err("CMS eContentType is not id-data"));
    }
    let econtent_any = signed_data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| cd_err("CMS eContent is missing"))?;
    let econtent_octets: OctetString = econtent_any
        .decode_as()
        .map_err(|_| cd_err("CMS eContent is not an OCTET STRING"))?;
    let cd_tlv = econtent_octets.as_bytes();

    let signers = signed_data.signer_infos.0.as_slice();
    if signers.len() != 1 {
        return Err(cd_err("CMS SignerInfos must contain exactly one SignerInfo"));
    }
    let Some(signer_info) = signers.first() else {
        return Err(cd_err("CMS SignerInfos is empty"));
    };
    if signer_info.version != CmsVersion::V3 {
        return Err(cd_err("CMS SignerInfo version must be 3"));
    }
    if !is_sha256_alg(&signer_info.digest_alg) {
        return Err(cd_err("CMS SignerInfo digestAlgorithm is not SHA-256"));
    }
    if signer_info.signed_attrs.is_some() {
        return Err(cd_err("Matter Certification Declaration must not carry signedAttrs"));
    }
    if !is_ecdsa_sha256_alg(&signer_info.signature_algorithm) {
        return Err(cd_err(
            "CMS SignerInfo signatureAlgorithm is not ecdsa-with-SHA256",
        ));
    }

    let ski = match &signer_info.sid {
        SignerIdentifier::SubjectKeyIdentifier(ski) => ski.0.as_bytes(),
        SignerIdentifier::IssuerAndSerialNumber(_) => {
            return Err(cd_err(
                "CMS SignerIdentifier must be SubjectKeyIdentifier",
            ));
        }
    };

    let signature = EcdsaSignature::from_der(signer_info.signature.as_bytes())
        .map_err(|_| AttestationError::BadSignature(ChainLink::CdSigner))?;

    let mut candidates = cd_trust.matching_signers(ski).peekable();
    if candidates.peek().is_none() {
        return Err(AttestationError::UntrustedCdSigner);
    }

    // Verify signature over the raw encapsulated CD TLV bytes before inspecting its contents.
    let signer_cert = candidates
        .find(|cert| cert.tbs.public_key.verify(cd_tlv, &signature).is_ok())
        .ok_or(AttestationError::BadSignature(ChainLink::CdSigner))?;

    // Check signer validity window at the injected time.
    check_parsed_time(signer_cert, at, ChainLink::CdSigner)?;

    // Parse and validate the CD TLV payload and consistency with the attested DAC.
    let cd = CertificationDeclaration::decode_tlv(cd_tlv)?;

    match (cd.dac_origin_vendor_id, cd.dac_origin_product_id) {
        (Some(origin_vid), Some(origin_pid)) => {
            if device.vendor_id != origin_vid {
                return Err(AttestationError::CdVendorIdMismatch {
                    cd: origin_vid.get(),
                    dac: device.vendor_id.get(),
                });
            }
            if device.product_id != origin_pid {
                return Err(AttestationError::CdProductIdMismatch {
                    dac: device.product_id.get(),
                });
            }
        }
        _ => {
            if device.vendor_id != cd.vendor_id {
                return Err(AttestationError::CdVendorIdMismatch {
                    cd: cd.vendor_id.get(),
                    dac: device.vendor_id.get(),
                });
            }
            if !cd.product_id_array.contains(&device.product_id) {
                return Err(AttestationError::CdProductIdMismatch {
                    dac: device.product_id.get(),
                });
            }
        }
    }

    if let Some(authorized_paas) = &cd.authorized_paa_list {
        if !authorized_paas
            .iter()
            .any(|allowed_ski| allowed_ski.as_slice() == device.paa_subject_key_id.as_slice())
        {
            return Err(AttestationError::CdUnauthorizedPaa);
        }
    }

    Ok(cd)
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