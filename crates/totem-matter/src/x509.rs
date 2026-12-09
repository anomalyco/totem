//! The subset of X.509 Matter needs: ECDSA P-256 / SHA-256 certificates whose names are one
//! attribute per RDN, built from and parsed into plain Rust values.
//!
//! Parsing goes through `x509-cert` (strict DER); building goes through `der` and the
//! `x509-cert` extension types. The signed bytes are always the raw `TBSCertificate` sliced
//! out of the input, never a re-encoding, so a verifier checks exactly what the issuer signed.

use der::asn1::{
    AnyRef, BitString, BitStringRef, Ia5StringRef, ObjectIdentifier, OctetString,
    PrintableStringRef, Utf8StringRef,
};
use der::{Any, Decode, Encode, SliceReader, Tag, Tagged};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, SubjectKeyIdentifier,
};
use x509_cert::name::{RdnSequence, RelativeDistinguishedName};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::Certificate;

use crate::clock::UnixTime;
use crate::crypto::{CryptoError, EcdsaSignature, P256PublicKey, Signer};

/// Object identifiers used by Matter certificates.
pub mod oid {
    use der::asn1::ObjectIdentifier;

    /// `id-ecPublicKey`.
    pub const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    /// `prime256v1`.
    pub const PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    /// `ecdsa-with-SHA256`.
    pub const ECDSA_WITH_SHA256: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    /// `basicConstraints`.
    pub const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
    /// `keyUsage`.
    pub const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
    /// `extKeyUsage`.
    pub const EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
    /// `subjectKeyIdentifier`.
    pub const SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
    /// `authorityKeyIdentifier`.
    pub const AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
    /// `id-kp-serverAuth`.
    pub const SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
    /// `id-kp-clientAuth`.
    pub const CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
    /// `id-kp-codeSigning`.
    pub const CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
    /// `id-kp-emailProtection`.
    pub const EMAIL_PROTECTION: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4");
    /// `id-kp-timeStamping`.
    pub const TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
    /// `id-kp-OCSPSigning`.
    pub const OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
    /// `commonName`.
    pub const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
    /// Matter node id.
    pub const MATTER_NODE_ID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.1");
    /// Matter firmware signing id.
    pub const MATTER_FIRMWARE_SIGNING_ID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.2");
    /// Matter ICAC id.
    pub const MATTER_ICAC_ID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.3");
    /// Matter RCAC id.
    pub const MATTER_RCAC_ID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.4");
    /// Matter fabric id.
    pub const MATTER_FABRIC_ID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.5");
    /// Matter CASE Authenticated Tag.
    pub const MATTER_NOC_CAT: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.6");
    /// Matter vendor id (device attestation certificates).
    pub const MATTER_VID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.2.1");
    /// Matter product id (device attestation certificates).
    pub const MATTER_PID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.2.2");
    /// `id-data` (RFC 5652 CMS encapsulated data).
    pub const CMS_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
    /// `id-signedData` (RFC 5652 CMS SignedData).
    pub const CMS_SIGNED_DATA: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
    /// `id-sha256` (RFC 5754).
    pub const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
}

/// Why a certificate could not be built or parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum X509Error {
    /// Not valid DER, or not the expected ASN.1 shape.
    #[error("malformed DER: {0}")]
    Der(String),
    /// Not an X.509 v3 certificate.
    #[error("not an X.509 v3 certificate")]
    NotV3,
    /// A signature algorithm other than `ecdsa-with-SHA256`.
    #[error("signature algorithm is not ecdsa-with-SHA256")]
    UnsupportedSignatureAlgorithm,
    /// A public key that is not an uncompressed P-256 point.
    #[error("public key is not an uncompressed P-256 point")]
    UnsupportedPublicKey,
    /// An RDN with more or fewer than one attribute.
    #[error("each RDN must hold exactly one attribute")]
    MultiValuedRdn,
    /// A name attribute value that is not a UTF8String, PrintableString or IA5String.
    #[error("unsupported name attribute string type")]
    UnsupportedStringType,
    /// A key usage bit past `decipherOnly`.
    #[error("key usage has bits beyond decipherOnly")]
    KeyUsageOverflow,
    /// A time outside what X.509 or this crate can represent.
    #[error("time out of range")]
    TimeOutOfRange,
    /// The same extension appears more than once (RFC 5280 4.2).
    #[error("extension {0} appears more than once")]
    DuplicateExtension(ObjectIdentifier),
    /// A single-valued subject attribute (VID, PID or common name) appears more than once.
    #[error("subject attribute {0} appears more than once")]
    DuplicateSubjectAttribute(ObjectIdentifier),
    /// A signature or key problem.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl From<der::Error> for X509Error {
    fn from(e: der::Error) -> Self {
        X509Error::Der(e.to_string())
    }
}

/// How a name attribute value is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StringKind {
    /// `UTF8String`.
    Utf8,
    /// `PrintableString`.
    Printable,
    /// `IA5String`.
    Ia5,
}

/// One name attribute, alone in its RDN.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NameAttribute {
    /// The attribute type.
    pub oid: ObjectIdentifier,
    /// The string type.
    pub kind: StringKind,
    /// The value.
    pub value: String,
}

impl NameAttribute {
    /// A UTF8String attribute.
    pub fn utf8(oid: ObjectIdentifier, value: impl Into<String>) -> Self {
        NameAttribute {
            oid,
            kind: StringKind::Utf8,
            value: value.into(),
        }
    }

    /// A PrintableString attribute.
    pub fn printable(oid: ObjectIdentifier, value: impl Into<String>) -> Self {
        NameAttribute {
            oid,
            kind: StringKind::Printable,
            value: value.into(),
        }
    }

    fn to_atv(&self) -> Result<AttributeTypeAndValue, X509Error> {
        let bytes = self.value.as_bytes();
        let tag = match self.kind {
            StringKind::Utf8 => {
                Utf8StringRef::new(&self.value)?;
                Tag::Utf8String
            }
            StringKind::Printable => {
                PrintableStringRef::new(bytes)?;
                Tag::PrintableString
            }
            StringKind::Ia5 => {
                Ia5StringRef::new(bytes)?;
                Tag::Ia5String
            }
        };
        Ok(AttributeTypeAndValue {
            oid: self.oid,
            value: Any::new(tag, bytes)?,
        })
    }

    fn from_atv(atv: &AttributeTypeAndValue) -> Result<Self, X509Error> {
        let (kind, value) = match atv.value.tag() {
            Tag::Utf8String => (
                StringKind::Utf8,
                atv.value
                    .decode_as::<Utf8StringRef<'_>>()?
                    .as_str()
                    .to_owned(),
            ),
            Tag::PrintableString => (
                StringKind::Printable,
                atv.value
                    .decode_as::<PrintableStringRef<'_>>()?
                    .as_str()
                    .to_owned(),
            ),
            Tag::Ia5String => (
                StringKind::Ia5,
                atv.value
                    .decode_as::<Ia5StringRef<'_>>()?
                    .as_str()
                    .to_owned(),
            ),
            _ => return Err(X509Error::UnsupportedStringType),
        };
        Ok(NameAttribute {
            oid: atv.oid,
            kind,
            value,
        })
    }
}

/// A distinguished name: attributes in order, one per RDN.
pub type DistinguishedName = Vec<NameAttribute>;

fn rdn_sequence(name: &[NameAttribute]) -> Result<RdnSequence, X509Error> {
    let mut sequence = RdnSequence::default();
    for attribute in name {
        let mut rdn = RelativeDistinguishedName::default();
        rdn.insert(attribute.to_atv()?)?;
        sequence.push(rdn);
    }
    Ok(sequence)
}

fn check_unique_subject_attributes(subject: &[NameAttribute]) -> Result<(), X509Error> {
    const UNIQUE_OIDS: [ObjectIdentifier; 3] = [
        oid::COMMON_NAME,
        oid::MATTER_VID,
        oid::MATTER_PID,
    ];
    for target in UNIQUE_OIDS {
        if subject.iter().filter(|a| a.oid == target).count() > 1 {
            return Err(X509Error::DuplicateSubjectAttribute(target));
        }
    }
    Ok(())
}

fn parse_name(name: &x509_cert::name::Name) -> Result<DistinguishedName, X509Error> {
    name.iter_rdn()
        .map(|rdn| {
            let mut iter = rdn.iter();
            match (iter.next(), iter.next()) {
                (Some(atv), None) => NameAttribute::from_atv(atv),
                _ => Err(X509Error::MultiValuedRdn),
            }
        })
        .collect()
}

/// An X.509 extension Matter knows, or any other extension kept as its DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X509Extension {
    /// `basicConstraints` (critical).
    BasicConstraints {
        /// `cA`.
        is_ca: bool,
        /// `pathLenConstraint`.
        path_len: Option<u8>,
    },
    /// `keyUsage` (critical): bit `i` is RFC 5280 named bit `i` (`digitalSignature` = bit 0).
    KeyUsage(u16),
    /// `extKeyUsage` (critical).
    ExtendedKeyUsage(Vec<ObjectIdentifier>),
    /// `subjectKeyIdentifier` (not critical).
    SubjectKeyId(Vec<u8>),
    /// `authorityKeyIdentifier` with only `keyIdentifier` (not critical).
    AuthorityKeyId(Vec<u8>),
    /// Any other extension (or a known one with unusual criticality), as its full DER.
    Other(Vec<u8>),
}

/// Key usage bits.
pub mod key_usage {
    /// `digitalSignature`.
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    /// `nonRepudiation`.
    pub const NON_REPUDIATION: u16 = 1 << 1;
    /// `keyEncipherment`.
    pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
    /// `dataEncipherment`.
    pub const DATA_ENCIPHERMENT: u16 = 1 << 3;
    /// `keyAgreement`.
    pub const KEY_AGREEMENT: u16 = 1 << 4;
    /// `keyCertSign`.
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    /// `cRLSign`.
    pub const CRL_SIGN: u16 = 1 << 6;
    /// `encipherOnly`.
    pub const ENCIPHER_ONLY: u16 = 1 << 7;
    /// `decipherOnly`.
    pub const DECIPHER_ONLY: u16 = 1 << 8;
}

fn key_usage_der(bits: u16) -> Result<Vec<u8>, X509Error> {
    // Named bit list: bit i is the (i % 8)-th most significant bit of byte i / 8, and
    // trailing zero bits are dropped.
    let highest = (0u32..16).rev().find(|i| bits & 1u16.wrapping_shl(*i) != 0);
    let Some(highest) = highest else {
        return Ok(BitString::new(0, Vec::new())?.to_der()?);
    };
    let len = usize::try_from(highest / 8).unwrap_or(0).saturating_add(1);
    let mut bytes = vec![0u8; len];
    for i in 0..=highest {
        if bits & 1u16.wrapping_shl(i) != 0 {
            if let Some(byte) = bytes.get_mut(usize::try_from(i / 8).unwrap_or(0)) {
                *byte |= 0x80u8.wrapping_shr(i % 8);
            }
        }
    }
    let unused = u8::try_from(7u32.saturating_sub(highest % 8)).unwrap_or(0);
    Ok(BitString::new(unused, bytes)?.to_der()?)
}

fn key_usage_from_der(der: &[u8]) -> Result<u16, X509Error> {
    let bits = BitStringRef::from_der(der)?;
    let mut out = 0u16;
    for (i, bit) in bits.bits().enumerate() {
        if bit {
            let shift = u32::try_from(i).map_err(|_| X509Error::KeyUsageOverflow)?;
            if shift >= 9 {
                return Err(X509Error::KeyUsageOverflow);
            }
            out |= 1u16.wrapping_shl(shift);
        }
    }
    Ok(out)
}

impl X509Extension {
    /// True for an extension this crate does not model that its issuer marked critical.
    /// RFC 5280 4.2: a verifier must reject a certificate carrying one. A known extension
    /// with unusual criticality is kept as [`X509Extension::Other`] and so counts here too
    /// when marked critical. An `Other` that does not parse also counts, failing closed.
    pub fn is_unrecognised_critical(&self) -> bool {
        match self {
            X509Extension::Other(der) => {
                x509_cert::ext::Extension::from_der(der).map_or(true, |ext| ext.critical)
            }
            _ => false,
        }
    }

    /// The extension's OID, or `None` for an [`X509Extension::Other`] that does not parse.
    pub fn oid(&self) -> Option<ObjectIdentifier> {
        Some(match self {
            X509Extension::BasicConstraints { .. } => oid::BASIC_CONSTRAINTS,
            X509Extension::KeyUsage(_) => oid::KEY_USAGE,
            X509Extension::ExtendedKeyUsage(_) => oid::EXT_KEY_USAGE,
            X509Extension::SubjectKeyId(_) => oid::SUBJECT_KEY_ID,
            X509Extension::AuthorityKeyId(_) => oid::AUTHORITY_KEY_ID,
            X509Extension::Other(der) => x509_cert::ext::Extension::from_der(der).ok()?.extn_id,
        })
    }

    fn to_extension(&self) -> Result<x509_cert::ext::Extension, X509Error> {
        let (extn_id, critical, value) = match self {
            X509Extension::BasicConstraints { is_ca, path_len } => (
                oid::BASIC_CONSTRAINTS,
                true,
                BasicConstraints {
                    ca: *is_ca,
                    path_len_constraint: *path_len,
                }
                .to_der()?,
            ),
            X509Extension::KeyUsage(bits) => (oid::KEY_USAGE, true, key_usage_der(*bits)?),
            X509Extension::ExtendedKeyUsage(purposes) => (
                oid::EXT_KEY_USAGE,
                true,
                ExtendedKeyUsage(purposes.clone()).to_der()?,
            ),
            X509Extension::SubjectKeyId(id) => (
                oid::SUBJECT_KEY_ID,
                false,
                SubjectKeyIdentifier(OctetString::new(id.clone())?).to_der()?,
            ),
            X509Extension::AuthorityKeyId(id) => (
                oid::AUTHORITY_KEY_ID,
                false,
                AuthorityKeyIdentifier {
                    key_identifier: Some(OctetString::new(id.clone())?),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                }
                .to_der()?,
            ),
            X509Extension::Other(der) => return Ok(x509_cert::ext::Extension::from_der(der)?),
        };
        Ok(x509_cert::ext::Extension {
            extn_id,
            critical,
            extn_value: OctetString::new(value)?,
        })
    }

    fn from_extension(ext: &x509_cert::ext::Extension) -> Result<Self, X509Error> {
        let value = ext.extn_value.as_bytes();
        let known = match (ext.extn_id, ext.critical) {
            (id, true) if id == oid::BASIC_CONSTRAINTS => {
                let bc = BasicConstraints::from_der(value)?;
                Some(X509Extension::BasicConstraints {
                    is_ca: bc.ca,
                    path_len: bc.path_len_constraint,
                })
            }
            (id, true) if id == oid::KEY_USAGE => {
                Some(X509Extension::KeyUsage(key_usage_from_der(value)?))
            }
            (id, true) if id == oid::EXT_KEY_USAGE => Some(X509Extension::ExtendedKeyUsage(
                ExtendedKeyUsage::from_der(value)?.0,
            )),
            (id, false) if id == oid::SUBJECT_KEY_ID => Some(X509Extension::SubjectKeyId(
                SubjectKeyIdentifier::from_der(value)?.0.as_bytes().to_vec(),
            )),
            (id, false) if id == oid::AUTHORITY_KEY_ID => {
                let aki = AuthorityKeyIdentifier::from_der(value)?;
                match aki {
                    AuthorityKeyIdentifier {
                        key_identifier: Some(id),
                        authority_cert_issuer: None,
                        authority_cert_serial_number: None,
                    } => Some(X509Extension::AuthorityKeyId(id.as_bytes().to_vec())),
                    _ => None,
                }
            }
            _ => None,
        };
        match known {
            Some(ext) => Ok(ext),
            None => Ok(X509Extension::Other(ext.to_der()?)),
        }
    }
}

/// `99991231235959Z`: "no well-defined expiration" (RFC 5280 4.1.2.5).
pub const NO_WELL_DEFINED_EXPIRATION: UnixTime = UnixTime::from_unix_seconds(253_402_300_799);

fn x509_time(time: UnixTime) -> Result<Time, X509Error> {
    if time == NO_WELL_DEFINED_EXPIRATION {
        return Ok(Time::INFINITY);
    }
    let duration = core::time::Duration::from_secs(time.as_unix_seconds());
    let date = der::DateTime::from_unix_duration(duration)?;
    // RFC 5280: UTCTime through 2049, GeneralizedTime from 2050.
    if date.year() < 2050 {
        Ok(Time::UtcTime(der::asn1::UtcTime::from_date_time(date)?))
    } else {
        Ok(Time::GeneralTime(
            der::asn1::GeneralizedTime::from_date_time(date),
        ))
    }
}

fn unix_time(time: &Time) -> UnixTime {
    UnixTime::from_unix_seconds(time.to_unix_duration().as_secs())
}

/// The fields of an ECDSA P-256 `TBSCertificate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TbsCertificate {
    /// Serial number, as the INTEGER's content octets.
    pub serial: Vec<u8>,
    /// Issuer.
    pub issuer: DistinguishedName,
    /// Start of validity.
    pub not_before: UnixTime,
    /// End of validity ([`NO_WELL_DEFINED_EXPIRATION`] for none).
    pub not_after: UnixTime,
    /// Subject.
    pub subject: DistinguishedName,
    /// Subject public key.
    pub public_key: P256PublicKey,
    /// Extensions, in order.
    pub extensions: Vec<X509Extension>,
}

#[derive(der::Sequence)]
struct TbsDer<'a> {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: u8,
    serial: AnyRef<'a>,
    signature: AlgorithmIdentifierOwned,
    issuer: RdnSequence,
    validity: Validity,
    subject: RdnSequence,
    spki: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<x509_cert::ext::Extension>>,
}

#[derive(der::Sequence)]
struct CertificateDer<'a> {
    tbs: AnyRef<'a>,
    algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

fn ecdsa_with_sha256() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid::ECDSA_WITH_SHA256,
        parameters: None,
    }
}

pub(crate) fn spki(public_key: &P256PublicKey) -> Result<SubjectPublicKeyInfoOwned, X509Error> {
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: oid::EC_PUBLIC_KEY,
            parameters: Some(Any::encode_from(&oid::PRIME256V1)?),
        },
        subject_public_key: BitString::from_bytes(public_key.as_bytes())?,
    })
}

pub(crate) fn p256_key_from_spki(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<P256PublicKey, X509Error> {
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
    if spki.algorithm.oid != oid::EC_PUBLIC_KEY || curve != Some(oid::PRIME256V1) {
        return Err(X509Error::UnsupportedPublicKey);
    }
    let bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(X509Error::UnsupportedPublicKey)?;
    P256PublicKey::from_uncompressed(bytes).map_err(|_| X509Error::UnsupportedPublicKey)
}

impl TbsCertificate {
    /// The DER `TBSCertificate`: the bytes the issuer signs.
    pub fn to_der(&self) -> Result<Vec<u8>, X509Error> {
        let extensions = self
            .extensions
            .iter()
            .map(X509Extension::to_extension)
            .collect::<Result<Vec<_>, _>>()?;
        let tbs = TbsDer {
            version: 2,
            serial: AnyRef::new(Tag::Integer, &self.serial)?,
            signature: ecdsa_with_sha256(),
            issuer: rdn_sequence(&self.issuer)?,
            validity: Validity::new(x509_time(self.not_before)?, x509_time(self.not_after)?),
            subject: rdn_sequence(&self.subject)?,
            spki: spki(&self.public_key)?,
            extensions: (!extensions.is_empty()).then_some(extensions),
        };
        Ok(tbs.to_der()?)
    }

    /// Signs the TBS and returns the whole certificate DER.
    pub fn sign(&self, signer: &dyn Signer) -> Result<Vec<u8>, X509Error> {
        let tbs = self.to_der()?;
        let signature = signer.sign(&tbs)?;
        assemble_certificate(&tbs, &signature)
    }
}

/// Wraps a TBS and its signature into a `Certificate`.
pub fn assemble_certificate(
    tbs_der: &[u8],
    signature: &EcdsaSignature,
) -> Result<Vec<u8>, X509Error> {
    let certificate = CertificateDer {
        tbs: AnyRef::from_der(tbs_der)?,
        algorithm: ecdsa_with_sha256(),
        signature: BitString::from_bytes(&signature.to_der())?,
    };
    Ok(certificate.to_der()?)
}

/// A parsed ECDSA P-256 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertificate {
    /// The TBS fields.
    pub tbs: TbsCertificate,
    /// The TBS exactly as it appears in the input: the signed bytes.
    pub tbs_der: Vec<u8>,
    /// The issuer's signature.
    pub signature: EcdsaSignature,
}

fn raw_tbs(der: &[u8]) -> Result<&[u8], X509Error> {
    let outer = AnyRef::from_der(der)?;
    let inner = outer.value();
    let mut reader = SliceReader::new(inner)?;
    let tbs = AnyRef::decode(&mut reader)?;
    let len = usize::try_from(tbs.encoded_len()?)?;
    inner
        .get(..len)
        .ok_or_else(|| X509Error::Der("TBS longer than certificate".into()))
}

impl ParsedCertificate {
    /// Parses a DER certificate, accepting only X.509 v3, ECDSA with SHA-256, P-256 keys and
    /// single-attribute RDNs.
    pub fn from_der(der: &[u8]) -> Result<Self, X509Error> {
        let certificate = Certificate::from_der(der)?;
        let tbs = certificate.tbs_certificate();
        if tbs.version() != x509_cert::Version::V3 {
            return Err(X509Error::NotV3);
        }
        let ecdsa = ecdsa_with_sha256();
        if certificate.signature_algorithm() != &ecdsa || tbs.signature() != &ecdsa {
            return Err(X509Error::UnsupportedSignatureAlgorithm);
        }
        let public_key = p256_key_from_spki(tbs.subject_public_key_info())?;
        if let Some(exts) = tbs.extensions() {
            for (i, ext) in exts.iter().enumerate() {
                if exts
                    .iter()
                    .skip(i.saturating_add(1))
                    .any(|e| e.extn_id == ext.extn_id)
                {
                    return Err(X509Error::DuplicateExtension(ext.extn_id));
                }
            }
        }
        let extensions = tbs
            .extensions()
            .map(|exts| {
                exts.iter()
                    .map(X509Extension::from_extension)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        let subject = parse_name(tbs.subject())?;
        check_unique_subject_attributes(&subject)?;
        let signature_bytes = certificate
            .signature()
            .as_bytes()
            .ok_or(CryptoError::MalformedSignature)?;
        Ok(ParsedCertificate {
            tbs: TbsCertificate {
                serial: tbs.serial_number().as_bytes().to_vec(),
                issuer: parse_name(tbs.issuer())?,
                not_before: unix_time(&tbs.validity().not_before),
                not_after: unix_time(&tbs.validity().not_after),
                subject,
                public_key,
                extensions,
            },
            tbs_der: raw_tbs(der)?.to_vec(),
            signature: EcdsaSignature::from_der(signature_bytes)?,
        })
    }

    /// Checks the signature against an issuer key.
    pub fn verify_signed_by(&self, issuer: &P256PublicKey) -> Result<(), CryptoError> {
        issuer.verify(&self.tbs_der, &self.signature)
    }

    /// The basic constraints, if present.
    pub fn basic_constraints(&self) -> Option<(bool, Option<u8>)> {
        self.tbs.extensions.iter().find_map(|e| match e {
            X509Extension::BasicConstraints { is_ca, path_len } => Some((*is_ca, *path_len)),
            _ => None,
        })
    }

    /// The key usage bits, if present.
    pub fn key_usage(&self) -> Option<u16> {
        self.tbs.extensions.iter().find_map(|e| match e {
            X509Extension::KeyUsage(bits) => Some(*bits),
            _ => None,
        })
    }

    /// The subject key identifier, if present.
    pub fn subject_key_id(&self) -> Option<&[u8]> {
        self.tbs.extensions.iter().find_map(|e| match e {
            X509Extension::SubjectKeyId(id) => Some(id.as_slice()),
            _ => None,
        })
    }

    /// True when the certificate carries a critical extension this crate does not
    /// recognise; such a certificate must not be accepted (RFC 5280 4.2).
    pub fn has_unrecognised_critical_extension(&self) -> bool {
        self.tbs
            .extensions
            .iter()
            .any(X509Extension::is_unrecognised_critical)
    }

    /// The authority key identifier, if present.
    pub fn authority_key_id(&self) -> Option<&[u8]> {
        self.tbs.extensions.iter().find_map(|e| match e {
            X509Extension::AuthorityKeyId(id) => Some(id.as_slice()),
            _ => None,
        })
    }
}

/// A key identifier for `public_key`: the leftmost 160 bits of SHA-256 over the
/// uncompressed point (RFC 7093 section 2, method 1).
pub fn key_identifier(public_key: &P256PublicKey) -> [u8; 20] {
    let digest = crate::crypto::sha256(&[public_key.as_bytes()]);
    let mut out = [0u8; 20];
    if let Some(src) = digest.get(..20) {
        out.copy_from_slice(src);
    }
    out
}
