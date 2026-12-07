//! Matter operational certificates (Core Specification 6.5): the TLV form that travels on
//! the wire, its X.509 DER equivalent (which is what gets signed), chain validation, and the
//! fabric CA: RCAC generation and NOC issuance from a verified CSR.
//!
//! A [`MatterCert`] is parsed once and then trusted to be well formed: the algorithms are
//! ECDSA P-256 / SHA-256, the key is an on-curve point, the signature is 64 bytes of in-range
//! scalars, the subject names exactly one role (root, intermediate, node or firmware
//! signing), and the basic constraints, key usage and key identifiers are present exactly
//! once. Whether it is *trusted* is a separate question answered by [`verify_chain`].

use rand_core::CryptoRng;

use crate::clock::UnixTime;
use crate::crypto::{CryptoError, EcdsaSignature, P256PublicKey, PrivateKey, Signer};
use crate::ids::{FabricId, IdError, NodeId};
use crate::secret::{AttestationChallenge, RootKey};
use crate::tlv::{TlvElement, TlvError, TlvStructure, TlvTag, TlvValue};
use crate::x509::{
    self, key_identifier, key_usage, oid, NameAttribute, StringKind, TbsCertificate, X509Error,
    X509Extension, NO_WELL_DEFINED_EXPIRATION,
};

/// Why a certificate is malformed, or why a chain is not trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    /// The TLV did not parse.
    #[error(transparent)]
    Tlv(#[from] TlvError),
    /// The DER did not parse or could not be built.
    #[error(transparent)]
    X509(#[from] X509Error),
    /// A key or signature problem.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A field is missing, has the wrong type, or is out of range.
    #[error("certificate field {0} is missing or invalid")]
    InvalidField(&'static str),
    /// A distinguished name is malformed (unknown attribute, bad value, too many entries).
    #[error("distinguished name: {0}")]
    InvalidName(&'static str),
    /// An extension is missing, repeated or malformed.
    #[error("extension: {0}")]
    InvalidExtension(&'static str),
    /// A critical extension this crate does not recognise (RFC 5280 4.2).
    #[error("{0} carries an unrecognised critical extension")]
    UnrecognisedCriticalExtension(&'static str),
    /// The certificate's role does not fit its place in the chain.
    #[error("certificate role: {0}")]
    WrongRole(&'static str),
    /// The issuer's subject or key identifier does not match.
    #[error("{0} is not issued by the certificate above it")]
    IssuerMismatch(&'static str),
    /// A signature in the chain does not verify.
    #[error("{0} signature does not verify")]
    BadSignature(&'static str),
    /// A certificate is not yet valid at the given time.
    #[error("{0} is not yet valid")]
    NotYetValid(&'static str),
    /// A certificate has expired at the given time.
    #[error("{0} has expired")]
    Expired(&'static str),
    /// Fabric ids disagree along the chain.
    #[error("fabric id differs along the chain")]
    FabricMismatch,
    /// The CSR nonce is not the one sent.
    #[error("CSR nonce does not match the request")]
    CsrNonceMismatch,
    /// The CSR's own signature (proof of possession) does not verify.
    #[error("CSR self-signature does not verify")]
    CsrSignature,
    /// The NOCSR elements are not signed by the device attestation key over the challenge.
    #[error("NOCSR attestation signature does not verify")]
    CsrAttestationSignature,
    /// The signing key is not the RCAC's key.
    #[error("signing key does not match the RCAC")]
    KeyMismatch,
    /// A node or fabric id out of range.
    #[error(transparent)]
    Id(#[from] IdError),
}

/// A CASE Authenticated Tag: a 16-bit identifier and a 16-bit version, version non-zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CaseAuthTag(u32);

impl CaseAuthTag {
    /// Parses a raw tag, rejecting version 0.
    pub const fn new(raw: u32) -> Option<Self> {
        if raw & 0xFFFF == 0 {
            None
        } else {
            Some(CaseAuthTag(raw))
        }
    }

    /// The raw 32-bit tag.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A standard (non-Matter) text attribute in a Matter distinguished name, by TLV tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextAttribute {
    /// `commonName` (tag 1).
    CommonName,
    /// `surname` (tag 2).
    Surname,
    /// `serialNumber` (tag 3).
    SerialNumber,
    /// `countryName` (tag 4).
    CountryName,
    /// `localityName` (tag 5).
    LocalityName,
    /// `stateOrProvinceName` (tag 6).
    StateOrProvinceName,
    /// `organizationName` (tag 7).
    OrganizationName,
    /// `organizationalUnitName` (tag 8).
    OrganizationalUnitName,
    /// `title` (tag 9).
    Title,
    /// `name` (tag 10).
    Name,
    /// `givenName` (tag 11).
    GivenName,
    /// `initials` (tag 12).
    Initials,
    /// `generationQualifier` (tag 13).
    GenerationQualifier,
    /// `dnQualifier` (tag 14).
    DnQualifier,
    /// `pseudonym` (tag 15).
    Pseudonym,
    /// `domainComponent` (tag 16, always IA5String).
    DomainComponent,
}

const TEXT_ATTRIBUTES: [(u8, TextAttribute, &str); 16] = [
    (1, TextAttribute::CommonName, "2.5.4.3"),
    (2, TextAttribute::Surname, "2.5.4.4"),
    (3, TextAttribute::SerialNumber, "2.5.4.5"),
    (4, TextAttribute::CountryName, "2.5.4.6"),
    (5, TextAttribute::LocalityName, "2.5.4.7"),
    (6, TextAttribute::StateOrProvinceName, "2.5.4.8"),
    (7, TextAttribute::OrganizationName, "2.5.4.10"),
    (8, TextAttribute::OrganizationalUnitName, "2.5.4.11"),
    (9, TextAttribute::Title, "2.5.4.12"),
    (10, TextAttribute::Name, "2.5.4.41"),
    (11, TextAttribute::GivenName, "2.5.4.42"),
    (12, TextAttribute::Initials, "2.5.4.43"),
    (13, TextAttribute::GenerationQualifier, "2.5.4.44"),
    (14, TextAttribute::DnQualifier, "2.5.4.46"),
    (15, TextAttribute::Pseudonym, "2.5.4.65"),
    (
        16,
        TextAttribute::DomainComponent,
        "0.9.2342.19200300.100.1.25",
    ),
];

const PRINTABLE_FLAG: u8 = 0x80;

impl TextAttribute {
    fn tag(self) -> u8 {
        TEXT_ATTRIBUTES
            .iter()
            .find(|(_, a, _)| *a == self)
            .map_or(0, |(t, _, _)| *t)
    }

    fn from_tag(tag: u8) -> Option<Self> {
        TEXT_ATTRIBUTES
            .iter()
            .find(|(t, _, _)| *t == tag)
            .map(|(_, a, _)| *a)
    }

    fn oid(self) -> Option<der::asn1::ObjectIdentifier> {
        TEXT_ATTRIBUTES
            .iter()
            .find(|(_, a, _)| *a == self)
            .and_then(|(_, _, o)| der::asn1::ObjectIdentifier::new(o).ok())
    }

    fn from_oid(oid: &der::asn1::ObjectIdentifier) -> Option<Self> {
        TEXT_ATTRIBUTES
            .iter()
            .find(|(_, _, o)| der::asn1::ObjectIdentifier::new(o).ok().as_ref() == Some(oid))
            .map(|(_, a, _)| *a)
    }
}

/// One attribute of a Matter distinguished name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DnAttribute {
    /// `matter-node-id` (tag 17).
    NodeId(u64),
    /// `matter-firmware-signing-id` (tag 18).
    FirmwareSigningId(u64),
    /// `matter-icac-id` (tag 19).
    IcacId(u64),
    /// `matter-rcac-id` (tag 20).
    RcacId(u64),
    /// `matter-fabric-id` (tag 21).
    FabricId(u64),
    /// `matter-noc-cat` (tag 22).
    CaseAuthTag(CaseAuthTag),
    /// A standard attribute; `printable` selects PrintableString over UTF8String.
    Text {
        /// The attribute.
        attribute: TextAttribute,
        /// PrintableString (TLV tag | 0x80) rather than UTF8String.
        printable: bool,
        /// The value.
        value: String,
    },
}

const TAG_NODE_ID: u8 = 17;
const TAG_FW_SIGNING_ID: u8 = 18;
const TAG_ICAC_ID: u8 = 19;
const TAG_RCAC_ID: u8 = 20;
const TAG_FABRIC_ID: u8 = 21;
const TAG_NOC_CAT: u8 = 22;

/// Most attributes a Matter distinguished name may hold.
pub const MAX_DN_ATTRIBUTES: usize = 5;

/// A Matter distinguished name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct MatterDn(Vec<DnAttribute>);

fn hex_upper(value: u64, digits: u32) -> String {
    let mut out = String::new();
    for i in (0..digits).rev() {
        let nibble = value.wrapping_shr(i.wrapping_mul(4)) & 0xF;
        let c = char::from_digit(u32::try_from(nibble).unwrap_or(0), 16)
            .unwrap_or('0')
            .to_ascii_uppercase();
        out.push(c);
    }
    out
}

fn parse_hex_upper(text: &str, digits: usize) -> Option<u64> {
    if text.len() != digits {
        return None;
    }
    let mut value: u64 = 0;
    for byte in text.bytes() {
        let digit = match byte {
            b'0'..=b'9' => byte.checked_sub(b'0')?,
            b'A'..=b'F' => byte.checked_sub(b'A')?.checked_add(10)?,
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(u64::from(digit))?;
    }
    Some(value)
}

impl MatterDn {
    /// Builds a name, checking the attribute count.
    pub fn new(attributes: Vec<DnAttribute>) -> Result<Self, CertError> {
        if attributes.is_empty() || attributes.len() > MAX_DN_ATTRIBUTES {
            return Err(CertError::InvalidName("must hold 1 to 5 attributes"));
        }
        let cats = attributes
            .iter()
            .filter(|a| matches!(a, DnAttribute::CaseAuthTag(_)))
            .count();
        if cats > 3 {
            return Err(CertError::InvalidName(
                "more than three CASE Authenticated Tags",
            ));
        }
        for unique in [
            |a: &DnAttribute| matches!(a, DnAttribute::NodeId(_)),
            |a: &DnAttribute| matches!(a, DnAttribute::FabricId(_)),
            |a: &DnAttribute| matches!(a, DnAttribute::RcacId(_)),
            |a: &DnAttribute| matches!(a, DnAttribute::IcacId(_)),
            |a: &DnAttribute| matches!(a, DnAttribute::FirmwareSigningId(_)),
        ] {
            if attributes.iter().filter(|a| unique(a)).count() > 1 {
                return Err(CertError::InvalidName("a Matter id attribute repeats"));
            }
        }
        Ok(MatterDn(attributes))
    }

    /// The attributes, in order.
    pub fn attributes(&self) -> &[DnAttribute] {
        &self.0
    }

    /// The node id attribute, if present.
    pub fn node_id(&self) -> Option<u64> {
        self.0.iter().find_map(|a| match a {
            DnAttribute::NodeId(v) => Some(*v),
            _ => None,
        })
    }

    /// The fabric id attribute, if present.
    pub fn fabric_id(&self) -> Option<u64> {
        self.0.iter().find_map(|a| match a {
            DnAttribute::FabricId(v) => Some(*v),
            _ => None,
        })
    }

    /// The CASE Authenticated Tags.
    pub fn case_auth_tags(&self) -> Vec<CaseAuthTag> {
        self.0
            .iter()
            .filter_map(|a| match a {
                DnAttribute::CaseAuthTag(t) => Some(*t),
                _ => None,
            })
            .collect()
    }

    fn role(&self) -> Option<CertRole> {
        let has = |f: fn(&DnAttribute) -> bool| self.0.iter().any(f);
        let roles = [
            (has(|a| matches!(a, DnAttribute::RcacId(_))), CertRole::Root),
            (
                has(|a| matches!(a, DnAttribute::IcacId(_))),
                CertRole::Intermediate,
            ),
            (has(|a| matches!(a, DnAttribute::NodeId(_))), CertRole::Node),
            (
                has(|a| matches!(a, DnAttribute::FirmwareSigningId(_))),
                CertRole::FirmwareSigning,
            ),
        ];
        let mut found = roles.iter().filter(|(present, _)| *present);
        match (found.next(), found.next()) {
            (Some((_, role)), None) => Some(*role),
            _ => None,
        }
    }

    fn from_tlv(value: &TlvValue) -> Result<Self, CertError> {
        let TlvValue::List(elements) = value else {
            return Err(CertError::InvalidName("not a TLV list"));
        };
        let mut attributes = Vec::new();
        for element in elements {
            let TlvTag::Context(tag) = element.tag else {
                return Err(CertError::InvalidName("attribute without a context tag"));
            };
            let uint = || {
                element
                    .value
                    .as_u64()
                    .ok_or(CertError::InvalidName("expected an integer"))
            };
            let attribute = match tag {
                TAG_NODE_ID => DnAttribute::NodeId(uint()?),
                TAG_FW_SIGNING_ID => DnAttribute::FirmwareSigningId(uint()?),
                TAG_ICAC_ID => DnAttribute::IcacId(uint()?),
                TAG_RCAC_ID => DnAttribute::RcacId(uint()?),
                TAG_FABRIC_ID => DnAttribute::FabricId(uint()?),
                TAG_NOC_CAT => DnAttribute::CaseAuthTag(
                    u32::try_from(uint()?)
                        .ok()
                        .and_then(CaseAuthTag::new)
                        .ok_or(CertError::InvalidName(
                            "CASE Authenticated Tag out of range",
                        ))?,
                ),
                other => {
                    let printable = other & PRINTABLE_FLAG != 0;
                    let attribute = TextAttribute::from_tag(other & !PRINTABLE_FLAG)
                        .ok_or(CertError::InvalidName("unknown attribute tag"))?;
                    if printable && attribute == TextAttribute::DomainComponent {
                        return Err(CertError::InvalidName("domainComponent is IA5String only"));
                    }
                    let value = element
                        .value
                        .as_str()
                        .ok_or(CertError::InvalidName("expected a UTF-8 string"))?
                        .to_owned();
                    DnAttribute::Text {
                        attribute,
                        printable,
                        value,
                    }
                }
            };
            attributes.push(attribute);
        }
        MatterDn::new(attributes)
    }

    fn to_tlv(&self) -> TlvValue {
        let elements = self
            .0
            .iter()
            .map(|a| {
                let (tag, value) = match a {
                    DnAttribute::NodeId(v) => (TAG_NODE_ID, TlvValue::UInt(*v)),
                    DnAttribute::FirmwareSigningId(v) => (TAG_FW_SIGNING_ID, TlvValue::UInt(*v)),
                    DnAttribute::IcacId(v) => (TAG_ICAC_ID, TlvValue::UInt(*v)),
                    DnAttribute::RcacId(v) => (TAG_RCAC_ID, TlvValue::UInt(*v)),
                    DnAttribute::FabricId(v) => (TAG_FABRIC_ID, TlvValue::UInt(*v)),
                    DnAttribute::CaseAuthTag(t) => {
                        (TAG_NOC_CAT, TlvValue::UInt(u64::from(t.get())))
                    }
                    DnAttribute::Text {
                        attribute,
                        printable,
                        value,
                    } => {
                        let flag = if *printable { PRINTABLE_FLAG } else { 0 };
                        (attribute.tag() | flag, TlvValue::Utf8(value.clone()))
                    }
                };
                TlvElement::new(TlvTag::Context(tag), value)
            })
            .collect();
        TlvValue::List(elements)
    }

    fn to_x509(&self) -> Result<Vec<NameAttribute>, CertError> {
        self.0
            .iter()
            .map(|a| {
                let matter =
                    |oid, value: u64, digits| NameAttribute::utf8(oid, hex_upper(value, digits));
                Ok(match a {
                    DnAttribute::NodeId(v) => matter(oid::MATTER_NODE_ID, *v, 16),
                    DnAttribute::FirmwareSigningId(v) => {
                        matter(oid::MATTER_FIRMWARE_SIGNING_ID, *v, 16)
                    }
                    DnAttribute::IcacId(v) => matter(oid::MATTER_ICAC_ID, *v, 16),
                    DnAttribute::RcacId(v) => matter(oid::MATTER_RCAC_ID, *v, 16),
                    DnAttribute::FabricId(v) => matter(oid::MATTER_FABRIC_ID, *v, 16),
                    DnAttribute::CaseAuthTag(t) => {
                        matter(oid::MATTER_NOC_CAT, u64::from(t.get()), 8)
                    }
                    DnAttribute::Text {
                        attribute,
                        printable,
                        value,
                    } => NameAttribute {
                        oid: attribute
                            .oid()
                            .ok_or(CertError::InvalidName("attribute without an OID"))?,
                        kind: if *attribute == TextAttribute::DomainComponent {
                            StringKind::Ia5
                        } else if *printable {
                            StringKind::Printable
                        } else {
                            StringKind::Utf8
                        },
                        value: value.clone(),
                    },
                })
            })
            .collect()
    }

    fn from_x509(name: &[NameAttribute]) -> Result<Self, CertError> {
        let mut attributes = Vec::new();
        for attr in name {
            let matter_id = |digits: usize| -> Result<u64, CertError> {
                if attr.kind != StringKind::Utf8 {
                    return Err(CertError::InvalidName("Matter ids are UTF8String"));
                }
                parse_hex_upper(&attr.value, digits)
                    .ok_or(CertError::InvalidName("Matter id is not upper-case hex"))
            };
            let attribute = match attr.oid {
                o if o == oid::MATTER_NODE_ID => DnAttribute::NodeId(matter_id(16)?),
                o if o == oid::MATTER_FIRMWARE_SIGNING_ID => {
                    DnAttribute::FirmwareSigningId(matter_id(16)?)
                }
                o if o == oid::MATTER_ICAC_ID => DnAttribute::IcacId(matter_id(16)?),
                o if o == oid::MATTER_RCAC_ID => DnAttribute::RcacId(matter_id(16)?),
                o if o == oid::MATTER_FABRIC_ID => DnAttribute::FabricId(matter_id(16)?),
                o if o == oid::MATTER_NOC_CAT => DnAttribute::CaseAuthTag(
                    u32::try_from(matter_id(8)?)
                        .ok()
                        .and_then(CaseAuthTag::new)
                        .ok_or(CertError::InvalidName(
                            "CASE Authenticated Tag out of range",
                        ))?,
                ),
                o => {
                    let attribute = TextAttribute::from_oid(&o)
                        .ok_or(CertError::InvalidName("unsupported attribute type"))?;
                    let printable = match (attribute, attr.kind) {
                        (TextAttribute::DomainComponent, StringKind::Ia5) => false,
                        (TextAttribute::DomainComponent, _) | (_, StringKind::Ia5) => {
                            return Err(CertError::InvalidName("unexpected string type"))
                        }
                        (_, StringKind::Printable) => true,
                        (_, StringKind::Utf8) => false,
                    };
                    DnAttribute::Text {
                        attribute,
                        printable,
                        value: attr.value.clone(),
                    }
                }
            };
            attributes.push(attribute);
        }
        MatterDn::new(attributes)
    }
}

/// What a certificate is for, from its subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertRole {
    /// Root CA (RCAC): `matter-rcac-id`.
    Root,
    /// Intermediate CA (ICAC): `matter-icac-id`.
    Intermediate,
    /// Node operational certificate (NOC): `matter-node-id`.
    Node,
    /// Firmware signing: `matter-firmware-signing-id`.
    FirmwareSigning,
}

/// The end of a certificate's validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotAfter {
    /// No well-defined expiration (TLV 0, X.509 `99991231235959Z`).
    Never,
    /// Seconds since the Matter epoch.
    At(u32),
}

/// A Matter extended key usage purpose (TLV value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyPurpose {
    /// `serverAuth` (1).
    ServerAuth,
    /// `clientAuth` (2).
    ClientAuth,
    /// `codeSigning` (3).
    CodeSigning,
    /// `emailProtection` (4).
    EmailProtection,
    /// `timeStamping` (5).
    TimeStamping,
    /// `OCSPSigning` (6).
    OcspSigning,
}

const KEY_PURPOSES: [(u64, KeyPurpose); 6] = [
    (1, KeyPurpose::ServerAuth),
    (2, KeyPurpose::ClientAuth),
    (3, KeyPurpose::CodeSigning),
    (4, KeyPurpose::EmailProtection),
    (5, KeyPurpose::TimeStamping),
    (6, KeyPurpose::OcspSigning),
];

impl KeyPurpose {
    fn value(self) -> u64 {
        KEY_PURPOSES
            .iter()
            .find(|(_, p)| *p == self)
            .map_or(0, |(v, _)| *v)
    }

    fn from_value(value: u64) -> Option<Self> {
        KEY_PURPOSES
            .iter()
            .find(|(v, _)| *v == value)
            .map(|(_, p)| *p)
    }

    fn oid(self) -> der::asn1::ObjectIdentifier {
        match self {
            KeyPurpose::ServerAuth => oid::SERVER_AUTH,
            KeyPurpose::ClientAuth => oid::CLIENT_AUTH,
            KeyPurpose::CodeSigning => oid::CODE_SIGNING,
            KeyPurpose::EmailProtection => oid::EMAIL_PROTECTION,
            KeyPurpose::TimeStamping => oid::TIME_STAMPING,
            KeyPurpose::OcspSigning => oid::OCSP_SIGNING,
        }
    }

    fn from_oid(o: &der::asn1::ObjectIdentifier) -> Option<Self> {
        KEY_PURPOSES.iter().map(|(_, p)| *p).find(|p| p.oid() == *o)
    }
}

/// A certificate extension, in the TLV form's vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatterExtension {
    /// Basic constraints (TLV tag 1).
    BasicConstraints {
        /// `is-ca`.
        is_ca: bool,
        /// `path-len-constraint`.
        path_len: Option<u8>,
    },
    /// Key usage bits (TLV tag 2), same bit numbering as [`x509::key_usage`].
    KeyUsage(u16),
    /// Extended key usage (TLV tag 3).
    ExtendedKeyUsage(Vec<KeyPurpose>),
    /// Subject key identifier, 20 bytes (TLV tag 4).
    SubjectKeyId([u8; 20]),
    /// Authority key identifier, 20 bytes (TLV tag 5).
    AuthorityKeyId([u8; 20]),
    /// Any other extension as its DER (TLV tag 6).
    Future(Vec<u8>),
}

const TAG_BASIC_CONSTRAINTS: u8 = 1;
const TAG_KEY_USAGE: u8 = 2;
const TAG_EXT_KEY_USAGE: u8 = 3;
const TAG_SKI: u8 = 4;
const TAG_AKI: u8 = 5;
const TAG_FUTURE: u8 = 6;

impl MatterExtension {
    fn tag(&self) -> u8 {
        match self {
            MatterExtension::BasicConstraints { .. } => TAG_BASIC_CONSTRAINTS,
            MatterExtension::KeyUsage(_) => TAG_KEY_USAGE,
            MatterExtension::ExtendedKeyUsage(_) => TAG_EXT_KEY_USAGE,
            MatterExtension::SubjectKeyId(_) => TAG_SKI,
            MatterExtension::AuthorityKeyId(_) => TAG_AKI,
            MatterExtension::Future(_) => TAG_FUTURE,
        }
    }

    fn from_tlv(element: &TlvElement) -> Result<Self, CertError> {
        let TlvTag::Context(tag) = element.tag else {
            return Err(CertError::InvalidExtension(
                "extension without a context tag",
            ));
        };
        let key_id = |v: &TlvValue| -> Result<[u8; 20], CertError> {
            v.as_bytes()
                .and_then(|b| <[u8; 20]>::try_from(b).ok())
                .ok_or(CertError::InvalidExtension(
                    "key identifier is not 20 bytes",
                ))
        };
        Ok(match tag {
            TAG_BASIC_CONSTRAINTS => {
                let s = element
                    .value
                    .as_structure()
                    .ok_or(CertError::InvalidExtension(
                        "basic constraints is not a structure",
                    ))?;
                let is_ca = s
                    .context(1)
                    .and_then(TlvValue::as_bool)
                    .ok_or(CertError::InvalidExtension("basic constraints lacks is-ca"))?;
                let path_len = s
                    .context(2)
                    .map(|v| {
                        v.as_u64()
                            .and_then(|n| u8::try_from(n).ok())
                            .ok_or(CertError::InvalidExtension("path length out of range"))
                    })
                    .transpose()?;
                if s.members()
                    .iter()
                    .any(|m| !matches!(m.tag, TlvTag::Context(1 | 2)))
                {
                    return Err(CertError::InvalidExtension(
                        "unknown basic constraints member",
                    ));
                }
                MatterExtension::BasicConstraints { is_ca, path_len }
            }
            TAG_KEY_USAGE => MatterExtension::KeyUsage(
                element
                    .value
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|v| *v != 0 && *v < 0x200)
                    .ok_or(CertError::InvalidExtension("key usage out of range"))?,
            ),
            TAG_EXT_KEY_USAGE => {
                let TlvValue::Array(values) = &element.value else {
                    return Err(CertError::InvalidExtension(
                        "extended key usage is not an array",
                    ));
                };
                let purposes = values
                    .iter()
                    .map(|v| {
                        v.as_u64()
                            .and_then(KeyPurpose::from_value)
                            .ok_or(CertError::InvalidExtension("unknown key purpose"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if purposes.is_empty() {
                    return Err(CertError::InvalidExtension("empty extended key usage"));
                }
                MatterExtension::ExtendedKeyUsage(purposes)
            }
            TAG_SKI => MatterExtension::SubjectKeyId(key_id(&element.value)?),
            TAG_AKI => MatterExtension::AuthorityKeyId(key_id(&element.value)?),
            TAG_FUTURE => MatterExtension::Future(
                element
                    .value
                    .as_bytes()
                    .ok_or(CertError::InvalidExtension("future extension is not bytes"))?
                    .to_vec(),
            ),
            _ => return Err(CertError::InvalidExtension("unknown extension tag")),
        })
    }

    fn to_tlv(&self) -> Result<TlvElement, CertError> {
        let value = match self {
            MatterExtension::BasicConstraints { is_ca, path_len } => {
                let mut s = TlvStructure::new().with_context(1, TlvValue::Bool(*is_ca))?;
                if let Some(len) = path_len {
                    s.push(TlvTag::Context(2), TlvValue::UInt(u64::from(*len)))?;
                }
                TlvValue::Structure(s)
            }
            MatterExtension::KeyUsage(bits) => TlvValue::UInt(u64::from(*bits)),
            MatterExtension::ExtendedKeyUsage(purposes) => {
                TlvValue::Array(purposes.iter().map(|p| TlvValue::UInt(p.value())).collect())
            }
            MatterExtension::SubjectKeyId(id) | MatterExtension::AuthorityKeyId(id) => {
                TlvValue::Bytes(id.to_vec())
            }
            MatterExtension::Future(der) => TlvValue::Bytes(der.clone()),
        };
        Ok(TlvElement::new(TlvTag::Context(self.tag()), value))
    }

    fn to_x509(&self) -> X509Extension {
        match self {
            MatterExtension::BasicConstraints { is_ca, path_len } => {
                X509Extension::BasicConstraints {
                    is_ca: *is_ca,
                    path_len: *path_len,
                }
            }
            MatterExtension::KeyUsage(bits) => X509Extension::KeyUsage(*bits),
            MatterExtension::ExtendedKeyUsage(purposes) => {
                X509Extension::ExtendedKeyUsage(purposes.iter().map(|p| p.oid()).collect())
            }
            MatterExtension::SubjectKeyId(id) => X509Extension::SubjectKeyId(id.to_vec()),
            MatterExtension::AuthorityKeyId(id) => X509Extension::AuthorityKeyId(id.to_vec()),
            MatterExtension::Future(der) => X509Extension::Other(der.clone()),
        }
    }

    fn from_x509(ext: &X509Extension) -> Result<Self, CertError> {
        let key_id = |id: &[u8]| {
            <[u8; 20]>::try_from(id)
                .map_err(|_| CertError::InvalidExtension("key identifier is not 20 bytes"))
        };
        Ok(match ext {
            X509Extension::BasicConstraints { is_ca, path_len } => {
                MatterExtension::BasicConstraints {
                    is_ca: *is_ca,
                    path_len: *path_len,
                }
            }
            X509Extension::KeyUsage(bits) => MatterExtension::KeyUsage(*bits),
            X509Extension::ExtendedKeyUsage(oids) => MatterExtension::ExtendedKeyUsage(
                oids.iter()
                    .map(|o| {
                        KeyPurpose::from_oid(o)
                            .ok_or(CertError::InvalidExtension("unsupported key purpose"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            X509Extension::SubjectKeyId(id) => MatterExtension::SubjectKeyId(key_id(id)?),
            X509Extension::AuthorityKeyId(id) => MatterExtension::AuthorityKeyId(key_id(id)?),
            X509Extension::Other(der) => MatterExtension::Future(der.clone()),
        })
    }
}

/// A Matter operational certificate (RCAC, ICAC or NOC), parsed and structurally valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatterCert {
    serial: Vec<u8>,
    issuer: MatterDn,
    not_before: u32,
    not_after: NotAfter,
    subject: MatterDn,
    public_key: P256PublicKey,
    extensions: Vec<MatterExtension>,
    signature: EcdsaSignature,
    role: CertRole,
}

const TAG_SERIAL: u8 = 1;
const TAG_SIG_ALGO: u8 = 2;
const TAG_ISSUER: u8 = 3;
const TAG_NOT_BEFORE: u8 = 4;
const TAG_NOT_AFTER: u8 = 5;
const TAG_SUBJECT: u8 = 6;
const TAG_PUBKEY_ALGO: u8 = 7;
const TAG_CURVE: u8 = 8;
const TAG_PUBKEY: u8 = 9;
const TAG_EXTENSIONS: u8 = 10;
const TAG_SIGNATURE: u8 = 11;

const SIG_ALGO_ECDSA_SHA256: u64 = 1;
const PUBKEY_ALGO_EC: u64 = 1;
const CURVE_PRIME256V1: u64 = 1;

/// Validity in Matter epoch seconds, as passed to the CA functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertValidity {
    /// Start, seconds since the Matter epoch.
    pub not_before: u32,
    /// End.
    pub not_after: NotAfter,
}

impl CertValidity {
    /// Validity from `not_before` (Unix time) for `seconds`, or with no expiration.
    pub fn from_unix(not_before: UnixTime, seconds: Option<u32>) -> Result<Self, CertError> {
        let start = matter_seconds(not_before)?;
        let not_after = match seconds {
            None => NotAfter::Never,
            Some(s) => NotAfter::At(
                start
                    .checked_add(s)
                    .ok_or(CertError::InvalidField("not-after"))?,
            ),
        };
        Ok(CertValidity {
            not_before: start,
            not_after,
        })
    }
}

fn matter_seconds(time: UnixTime) -> Result<u32, CertError> {
    time.as_unix_seconds()
        .checked_sub(UnixTime::MATTER_EPOCH.as_unix_seconds())
        .and_then(|s| u32::try_from(s).ok())
        .ok_or(CertError::InvalidField(
            "time outside the Matter epoch range",
        ))
}

fn unix_from_matter(seconds: u32) -> UnixTime {
    UnixTime::from_unix_seconds(
        UnixTime::MATTER_EPOCH
            .as_unix_seconds()
            .saturating_add(u64::from(seconds)),
    )
}

impl MatterCert {
    fn new(
        serial: Vec<u8>,
        issuer: MatterDn,
        validity: CertValidity,
        subject: MatterDn,
        public_key: P256PublicKey,
        extensions: Vec<MatterExtension>,
        signature: EcdsaSignature,
    ) -> Result<Self, CertError> {
        if serial.is_empty() || serial.len() > 20 {
            return Err(CertError::InvalidField("serial-num"));
        }
        let role = subject.role().ok_or(CertError::InvalidName(
            "subject must name exactly one certificate role",
        ))?;
        for tag in [TAG_BASIC_CONSTRAINTS, TAG_KEY_USAGE, TAG_SKI, TAG_AKI] {
            if extensions.iter().filter(|e| e.tag() == tag).count() != 1 {
                return Err(CertError::InvalidExtension(
                    "basic constraints, key usage and both key identifiers must appear once",
                ));
            }
        }
        if extensions
            .iter()
            .filter(|e| e.tag() == TAG_EXT_KEY_USAGE)
            .count()
            > 1
        {
            return Err(CertError::InvalidExtension("extended key usage repeats"));
        }
        // A future extension may carry any OID, including one of the known ones; every
        // extension must still appear at most once (RFC 5280 4.2).
        let oids = extensions
            .iter()
            .map(|e| {
                e.to_x509()
                    .oid()
                    .ok_or(CertError::InvalidExtension("future extension is not DER"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (i, id) in oids.iter().enumerate() {
            if oids.iter().skip(i.saturating_add(1)).any(|o| o == id) {
                return Err(CertError::InvalidExtension("an extension repeats"));
            }
        }
        if let NotAfter::At(end) = validity.not_after {
            if end < validity.not_before {
                return Err(CertError::InvalidField("not-after precedes not-before"));
            }
        }
        Ok(MatterCert {
            serial,
            issuer,
            not_before: validity.not_before,
            not_after: validity.not_after,
            subject,
            public_key,
            extensions,
            signature,
            role,
        })
    }

    /// Parses the Matter TLV form.
    pub fn decode_tlv(bytes: &[u8]) -> Result<Self, CertError> {
        let TlvValue::Structure(s) = TlvElement::decode(bytes)?.value else {
            return Err(CertError::InvalidField(
                "certificate is not a TLV structure",
            ));
        };
        if s.members()
            .iter()
            .any(|m| !matches!(m.tag, TlvTag::Context(1..=11)))
        {
            return Err(CertError::InvalidField("unknown certificate member"));
        }
        let get = |tag: u8, name: &'static str| s.context(tag).ok_or(CertError::InvalidField(name));
        let uint = |tag: u8, name: &'static str| {
            get(tag, name)?
                .as_u64()
                .ok_or(CertError::InvalidField(name))
        };
        let bytes_of = |tag: u8, name: &'static str| {
            get(tag, name)?
                .as_bytes()
                .ok_or(CertError::InvalidField(name))
        };
        if uint(TAG_SIG_ALGO, "sig-algo")? != SIG_ALGO_ECDSA_SHA256 {
            return Err(CertError::InvalidField("sig-algo"));
        }
        if uint(TAG_PUBKEY_ALGO, "pub-key-algo")? != PUBKEY_ALGO_EC {
            return Err(CertError::InvalidField("pub-key-algo"));
        }
        if uint(TAG_CURVE, "ec-curve-id")? != CURVE_PRIME256V1 {
            return Err(CertError::InvalidField("ec-curve-id"));
        }
        let not_before = u32::try_from(uint(TAG_NOT_BEFORE, "not-before")?)
            .map_err(|_| CertError::InvalidField("not-before"))?;
        let not_after = match u32::try_from(uint(TAG_NOT_AFTER, "not-after")?) {
            Ok(0) => NotAfter::Never,
            Ok(v) => NotAfter::At(v),
            Err(_) => return Err(CertError::InvalidField("not-after")),
        };
        let TlvValue::List(ext_elements) = get(TAG_EXTENSIONS, "extensions")? else {
            return Err(CertError::InvalidField("extensions"));
        };
        let extensions = ext_elements
            .iter()
            .map(MatterExtension::from_tlv)
            .collect::<Result<Vec<_>, _>>()?;
        MatterCert::new(
            bytes_of(TAG_SERIAL, "serial-num")?.to_vec(),
            MatterDn::from_tlv(get(TAG_ISSUER, "issuer")?)?,
            CertValidity {
                not_before,
                not_after,
            },
            MatterDn::from_tlv(get(TAG_SUBJECT, "subject")?)?,
            P256PublicKey::from_uncompressed(bytes_of(TAG_PUBKEY, "ec-pub-key")?)?,
            extensions,
            EcdsaSignature::from_raw(bytes_of(TAG_SIGNATURE, "signature")?)?,
        )
    }

    /// Encodes the Matter TLV form.
    pub fn encode_tlv(&self) -> Result<Vec<u8>, CertError> {
        let extensions = self
            .extensions
            .iter()
            .map(MatterExtension::to_tlv)
            .collect::<Result<Vec<_>, _>>()?;
        let not_after = match self.not_after {
            NotAfter::Never => 0,
            NotAfter::At(v) => v,
        };
        let s = TlvStructure::new()
            .with_context(TAG_SERIAL, TlvValue::Bytes(self.serial.clone()))?
            .with_context(TAG_SIG_ALGO, TlvValue::UInt(SIG_ALGO_ECDSA_SHA256))?
            .with_context(TAG_ISSUER, self.issuer.to_tlv())?
            .with_context(TAG_NOT_BEFORE, TlvValue::UInt(u64::from(self.not_before)))?
            .with_context(TAG_NOT_AFTER, TlvValue::UInt(u64::from(not_after)))?
            .with_context(TAG_SUBJECT, self.subject.to_tlv())?
            .with_context(TAG_PUBKEY_ALGO, TlvValue::UInt(PUBKEY_ALGO_EC))?
            .with_context(TAG_CURVE, TlvValue::UInt(CURVE_PRIME256V1))?
            .with_context(
                TAG_PUBKEY,
                TlvValue::Bytes(self.public_key.to_bytes().to_vec()),
            )?
            .with_context(TAG_EXTENSIONS, TlvValue::List(extensions))?
            .with_context(
                TAG_SIGNATURE,
                TlvValue::Bytes(self.signature.to_raw().to_vec()),
            )?;
        Ok(TlvElement::anonymous(TlvValue::Structure(s)).to_bytes())
    }

    /// The X.509 `TBSCertificate` fields this certificate stands for.
    pub fn to_x509_tbs(&self) -> Result<TbsCertificate, CertError> {
        Ok(TbsCertificate {
            serial: self.serial.clone(),
            issuer: self.issuer.to_x509()?,
            not_before: unix_from_matter(self.not_before),
            not_after: match self.not_after {
                NotAfter::Never => NO_WELL_DEFINED_EXPIRATION,
                NotAfter::At(v) => unix_from_matter(v),
            },
            subject: self.subject.to_x509()?,
            public_key: self.public_key.clone(),
            extensions: self
                .extensions
                .iter()
                .map(MatterExtension::to_x509)
                .collect(),
        })
    }

    /// The DER `TBSCertificate`: the bytes the signature covers.
    pub fn tbs_der(&self) -> Result<Vec<u8>, CertError> {
        Ok(self.to_x509_tbs()?.to_der()?)
    }

    /// The whole certificate as X.509 DER.
    pub fn to_x509_der(&self) -> Result<Vec<u8>, CertError> {
        Ok(x509::assemble_certificate(
            &self.tbs_der()?,
            &self.signature,
        )?)
    }

    /// Converts an X.509 DER certificate to its Matter form.
    pub fn from_x509_der(der: &[u8]) -> Result<Self, CertError> {
        let parsed = x509::ParsedCertificate::from_der(der)?;
        let tbs = parsed.tbs;
        let not_before = matter_seconds(tbs.not_before)?;
        let not_after = if tbs.not_after == NO_WELL_DEFINED_EXPIRATION {
            NotAfter::Never
        } else {
            NotAfter::At(matter_seconds(tbs.not_after)?)
        };
        MatterCert::new(
            tbs.serial,
            MatterDn::from_x509(&tbs.issuer)?,
            CertValidity {
                not_before,
                not_after,
            },
            MatterDn::from_x509(&tbs.subject)?,
            tbs.public_key,
            tbs.extensions
                .iter()
                .map(MatterExtension::from_x509)
                .collect::<Result<Vec<_>, _>>()?,
            parsed.signature,
        )
    }

    /// The role, from the subject.
    pub fn role(&self) -> CertRole {
        self.role
    }

    /// The serial number bytes.
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// The issuer.
    pub fn issuer(&self) -> &MatterDn {
        &self.issuer
    }

    /// The subject.
    pub fn subject(&self) -> &MatterDn {
        &self.subject
    }

    /// The subject public key.
    pub fn public_key(&self) -> &P256PublicKey {
        &self.public_key
    }

    /// The extensions, in order.
    pub fn extensions(&self) -> &[MatterExtension] {
        &self.extensions
    }

    /// The signature.
    pub fn signature(&self) -> &EcdsaSignature {
        &self.signature
    }

    /// The start of validity.
    pub fn not_before(&self) -> UnixTime {
        unix_from_matter(self.not_before)
    }

    /// The end of validity (`None` for no expiration).
    pub fn not_after(&self) -> Option<UnixTime> {
        match self.not_after {
            NotAfter::Never => None,
            NotAfter::At(v) => Some(unix_from_matter(v)),
        }
    }

    fn basic_constraints(&self) -> (bool, Option<u8>) {
        self.extensions
            .iter()
            .find_map(|e| match e {
                MatterExtension::BasicConstraints { is_ca, path_len } => Some((*is_ca, *path_len)),
                _ => None,
            })
            .unwrap_or((false, None))
    }

    fn key_usage(&self) -> u16 {
        self.extensions
            .iter()
            .find_map(|e| match e {
                MatterExtension::KeyUsage(bits) => Some(*bits),
                _ => None,
            })
            .unwrap_or(0)
    }

    fn purposes(&self) -> &[KeyPurpose] {
        self.extensions
            .iter()
            .find_map(|e| match e {
                MatterExtension::ExtendedKeyUsage(p) => Some(p.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    /// The subject key identifier.
    pub fn subject_key_id(&self) -> [u8; 20] {
        self.extensions
            .iter()
            .find_map(|e| match e {
                MatterExtension::SubjectKeyId(id) => Some(*id),
                _ => None,
            })
            .unwrap_or([0; 20])
    }

    /// The authority key identifier.
    pub fn authority_key_id(&self) -> [u8; 20] {
        self.extensions
            .iter()
            .find_map(|e| match e {
                MatterExtension::AuthorityKeyId(id) => Some(*id),
                _ => None,
            })
            .unwrap_or([0; 20])
    }

    /// Checks this certificate's signature against `issuer`'s key.
    pub fn verify_signed_by(&self, issuer: &P256PublicKey) -> Result<(), CertError> {
        issuer.verify(&self.tbs_der()?, &self.signature)?;
        Ok(())
    }

    fn check_time(&self, at: UnixTime, name: &'static str) -> Result<(), CertError> {
        if at < self.not_before() {
            return Err(CertError::NotYetValid(name));
        }
        if let Some(end) = self.not_after() {
            if at > end {
                return Err(CertError::Expired(name));
            }
        }
        Ok(())
    }
}

/// What a trusted NOC says about its holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNoc {
    /// The node id.
    pub node_id: NodeId,
    /// The fabric id.
    pub fabric_id: FabricId,
    /// CASE Authenticated Tags.
    pub case_auth_tags: Vec<CaseAuthTag>,
    /// The node's operational public key.
    pub public_key: P256PublicKey,
}

fn check_issued(
    child: &MatterCert,
    issuer: &MatterCert,
    name: &'static str,
) -> Result<(), CertError> {
    if child.issuer != issuer.subject || child.authority_key_id() != issuer.subject_key_id() {
        return Err(CertError::IssuerMismatch(name));
    }
    child
        .verify_signed_by(&issuer.public_key)
        .map_err(|_| CertError::BadSignature(name))
}

fn check_critical_extensions(cert: &MatterCert, name: &'static str) -> Result<(), CertError> {
    if cert
        .extensions
        .iter()
        .any(|e| e.to_x509().is_unrecognised_critical())
    {
        return Err(CertError::UnrecognisedCriticalExtension(name));
    }
    Ok(())
}

fn check_ca(cert: &MatterCert, role: CertRole, name: &'static str) -> Result<(), CertError> {
    check_critical_extensions(cert, name)?;
    if cert.role != role {
        return Err(CertError::WrongRole(name));
    }
    let (is_ca, _) = cert.basic_constraints();
    if !is_ca || cert.key_usage() & key_usage::KEY_CERT_SIGN == 0 {
        return Err(CertError::WrongRole(name));
    }
    Ok(())
}

/// Validates `noc` (through `icac`, if any) up to the trusted `rcac`, at `at` when a time
/// is known. Checks roles, CA flags, key usage, issuer names and key identifiers, every
/// signature (including the RCAC's own), fabric id consistency, and validity windows.
pub fn verify_chain(
    noc: &MatterCert,
    icac: Option<&MatterCert>,
    rcac: &MatterCert,
    at: Option<UnixTime>,
) -> Result<VerifiedNoc, CertError> {
    check_ca(rcac, CertRole::Root, "RCAC")?;
    check_issued(rcac, rcac, "RCAC")?;
    let signer = match icac {
        Some(icac) => {
            check_ca(icac, CertRole::Intermediate, "ICAC")?;
            check_issued(icac, rcac, "ICAC")?;
            icac
        }
        None => rcac,
    };
    if noc.role != CertRole::Node {
        return Err(CertError::WrongRole("NOC"));
    }
    check_critical_extensions(noc, "NOC")?;
    let (is_ca, _) = noc.basic_constraints();
    if is_ca || noc.key_usage() & key_usage::DIGITAL_SIGNATURE == 0 {
        return Err(CertError::WrongRole("NOC"));
    }
    let purposes = noc.purposes();
    if !purposes.contains(&KeyPurpose::ClientAuth) || !purposes.contains(&KeyPurpose::ServerAuth) {
        return Err(CertError::WrongRole("NOC"));
    }
    check_issued(noc, signer, "NOC")?;

    let fabric = noc
        .subject
        .fabric_id()
        .ok_or(CertError::InvalidName("NOC has no fabric id"))?;
    for ca in [Some(rcac), icac].into_iter().flatten() {
        if ca.subject.fabric_id().is_some_and(|f| f != fabric) {
            return Err(CertError::FabricMismatch);
        }
    }
    if let Some(at) = at {
        rcac.check_time(at, "RCAC")?;
        if let Some(icac) = icac {
            icac.check_time(at, "ICAC")?;
        }
        noc.check_time(at, "NOC")?;
    }
    let node_id = NodeId::new(
        noc.subject
            .node_id()
            .ok_or(CertError::InvalidName("NOC has no node id"))?,
    )?;
    Ok(VerifiedNoc {
        node_id,
        fabric_id: FabricId::new(fabric)?,
        case_auth_tags: noc.subject.case_auth_tags(),
        public_key: noc.public_key.clone(),
    })
}

fn random_serial<R: CryptoRng + ?Sized>(rng: &mut R) -> Vec<u8> {
    let mut serial = [0u8; 8];
    rng.fill_bytes(&mut serial);
    // A positive INTEGER with no redundant leading zero.
    if let Some(first) = serial.first_mut() {
        *first &= 0x7F;
        if *first == 0 {
            *first = 0x01;
        }
    }
    serial.to_vec()
}

fn sign_cert(
    signer: &dyn Signer,
    serial: Vec<u8>,
    issuer: MatterDn,
    validity: CertValidity,
    subject: MatterDn,
    public_key: P256PublicKey,
    extensions: Vec<MatterExtension>,
) -> Result<MatterCert, CertError> {
    // Build once with a placeholder signature to reuse the TBS encoder, then sign.
    let placeholder = EcdsaSignature::from_raw(&[1u8; 64])?;
    let unsigned = MatterCert::new(
        serial,
        issuer,
        validity,
        subject,
        public_key,
        extensions,
        placeholder,
    )?;
    let signature = signer.sign(&unsigned.tbs_der()?)?;
    Ok(MatterCert {
        signature,
        ..unsigned
    })
}

/// Parameters for a new fabric root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RcacParams {
    /// `matter-rcac-id`.
    pub rcac_id: u64,
    /// `matter-fabric-id`, if the root is scoped to one fabric.
    pub fabric_id: Option<FabricId>,
    /// Validity.
    pub validity: CertValidity,
}

/// Creates a fabric root: a fresh P-256 key and its self-signed RCAC.
pub fn generate_rcac<R: CryptoRng + ?Sized>(
    rng: &mut R,
    params: RcacParams,
) -> Result<(MatterCert, RootKey), CertError> {
    let key = RootKey::new(PrivateKey::generate(rng));
    let mut attributes = vec![DnAttribute::RcacId(params.rcac_id)];
    if let Some(fabric) = params.fabric_id {
        attributes.push(DnAttribute::FabricId(fabric.get()));
    }
    let name = MatterDn::new(attributes)?;
    let public_key = key.public_key();
    let key_id = key_identifier(&public_key);
    let extensions = vec![
        MatterExtension::BasicConstraints {
            is_ca: true,
            path_len: None,
        },
        MatterExtension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
        MatterExtension::SubjectKeyId(key_id),
        MatterExtension::AuthorityKeyId(key_id),
    ];
    let cert = sign_cert(
        &key,
        random_serial(rng),
        name.clone(),
        params.validity,
        name,
        public_key,
        extensions,
    )?;
    Ok((cert, key))
}

/// A certificate signing request whose proof of possession has been checked: the
/// requester holds the private key for [`VerifiedCsr::public_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCsr {
    public_key: P256PublicKey,
}

impl VerifiedCsr {
    /// Parses a PKCS#10 CSR and checks its ECDSA P-256 self-signature.
    pub fn from_der(der: &[u8]) -> Result<Self, CertError> {
        use der::{Decode, Encode};
        let request = x509_cert::request::CertReq::from_der(der).map_err(X509Error::from)?;
        if request.algorithm.oid != oid::ECDSA_WITH_SHA256 || request.algorithm.parameters.is_some()
        {
            return Err(X509Error::UnsupportedSignatureAlgorithm.into());
        }
        let public_key = x509::p256_key_from_spki(&request.info.public_key)?;
        let info = request.info.to_der().map_err(X509Error::from)?;
        let signature = request
            .signature
            .as_bytes()
            .ok_or(CryptoError::MalformedSignature)
            .and_then(EcdsaSignature::from_der)?;
        public_key
            .verify(&info, &signature)
            .map_err(|_| CertError::CsrSignature)?;
        Ok(VerifiedCsr { public_key })
    }

    /// For a key this node holds itself (the hub's own NOC): possession is direct.
    pub fn for_own_key(key: &PrivateKey) -> Self {
        VerifiedCsr {
            public_key: key.public_key(),
        }
    }

    /// The requested public key.
    pub fn public_key(&self) -> &P256PublicKey {
        &self.public_key
    }
}

/// Builds a PKCS#10 CSR (empty subject) signed by `key`. Devices do this; the controller
/// uses it in tests and simulators.
pub fn build_csr(key: &PrivateKey) -> Result<Vec<u8>, CertError> {
    use der::Encode;
    let info = x509_cert::request::CertReqInfo {
        version: x509_cert::request::Version::V1,
        subject: x509_cert::name::Name::default(),
        public_key: x509::spki(&key.public_key())?,
        attributes: Default::default(),
    };
    let info_der = info.to_der().map_err(X509Error::from)?;
    let signature = key.sign(&info_der)?;
    let request = x509_cert::request::CertReq {
        info,
        algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
            oid: oid::ECDSA_WITH_SHA256,
            parameters: None,
        },
        signature: der::asn1::BitString::from_bytes(&signature.to_der())
            .map_err(X509Error::from)?,
    };
    Ok(request.to_der().map_err(X509Error::from)?)
}

/// `NOCSRElements` (section 11.18.5.6): the TLV a device returns from `CSRRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NocsrElements {
    /// The PKCS#10 CSR, DER.
    pub csr: Vec<u8>,
    /// The nonce the commissioner sent in `CSRRequest`.
    pub csr_nonce: [u8; 32],
}

impl NocsrElements {
    /// Parses the TLV.
    pub fn decode(bytes: &[u8]) -> Result<Self, CertError> {
        let TlvValue::Structure(s) = TlvElement::decode(bytes)?.value else {
            return Err(CertError::InvalidField("NOCSR elements is not a structure"));
        };
        let csr = s
            .context(1)
            .and_then(TlvValue::as_bytes)
            .ok_or(CertError::InvalidField("csr"))?
            .to_vec();
        let csr_nonce = s
            .context(2)
            .and_then(TlvValue::as_bytes)
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or(CertError::InvalidField("CSRNonce"))?;
        Ok(NocsrElements { csr, csr_nonce })
    }

    /// Encodes the TLV.
    pub fn encode(&self) -> Result<Vec<u8>, CertError> {
        let s = TlvStructure::new()
            .with_context(1, TlvValue::Bytes(self.csr.clone()))?
            .with_context(2, TlvValue::Bytes(self.csr_nonce.to_vec()))?;
        Ok(TlvElement::anonymous(TlvValue::Structure(s)).to_bytes())
    }
}

/// Checks a `CSRResponse`: the attestation signature by the device's DAC key over
/// `NOCSRElements || attestation challenge`, the nonce, and the CSR's own signature.
pub fn verify_csr_response(
    nocsr_elements: &[u8],
    attestation_signature: &EcdsaSignature,
    attestation_challenge: &AttestationChallenge,
    dac_public_key: &P256PublicKey,
    expected_nonce: &[u8; 32],
) -> Result<VerifiedCsr, CertError> {
    let mut signed = nocsr_elements.to_vec();
    signed.extend_from_slice(attestation_challenge.expose_secret());
    dac_public_key
        .verify(&signed, attestation_signature)
        .map_err(|_| CertError::CsrAttestationSignature)?;
    let elements = NocsrElements::decode(nocsr_elements)?;
    if &elements.csr_nonce != expected_nonce {
        return Err(CertError::CsrNonceMismatch);
    }
    VerifiedCsr::from_der(&elements.csr)
}

/// Parameters for a node operational certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NocParams {
    /// The node id.
    pub node_id: NodeId,
    /// The fabric id.
    pub fabric_id: FabricId,
    /// Up to three CASE Authenticated Tags.
    pub case_auth_tags: Vec<CaseAuthTag>,
    /// Validity.
    pub validity: CertValidity,
}

/// Issues a NOC for a verified CSR, signed by the fabric root.
pub fn issue_noc<R: CryptoRng + ?Sized>(
    rng: &mut R,
    root: &RootKey,
    rcac: &MatterCert,
    csr: &VerifiedCsr,
    params: &NocParams,
) -> Result<MatterCert, CertError> {
    check_ca(rcac, CertRole::Root, "RCAC")?;
    if &root.public_key() != rcac.public_key() {
        return Err(CertError::KeyMismatch);
    }
    if rcac
        .subject
        .fabric_id()
        .is_some_and(|f| f != params.fabric_id.get())
    {
        return Err(CertError::FabricMismatch);
    }
    let mut attributes = vec![
        DnAttribute::NodeId(params.node_id.get()),
        DnAttribute::FabricId(params.fabric_id.get()),
    ];
    attributes.extend(
        params
            .case_auth_tags
            .iter()
            .copied()
            .map(DnAttribute::CaseAuthTag),
    );
    let subject = MatterDn::new(attributes)?;
    let extensions = vec![
        MatterExtension::BasicConstraints {
            is_ca: false,
            path_len: None,
        },
        MatterExtension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
        MatterExtension::ExtendedKeyUsage(vec![KeyPurpose::ClientAuth, KeyPurpose::ServerAuth]),
        MatterExtension::SubjectKeyId(key_identifier(csr.public_key())),
        MatterExtension::AuthorityKeyId(rcac.subject_key_id()),
    ];
    sign_cert(
        root,
        random_serial(rng),
        rcac.subject.clone(),
        params.validity,
        subject,
        csr.public_key().clone(),
        extensions,
    )
}
