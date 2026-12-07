//! Typed wrappers over the vetted RustCrypto primitives the protocol layers compose.
//!
//! Nothing here implements curve, field or cipher arithmetic: points and scalars come from
//! `p256`, hashes from `sha2`, MACs from `hmac`, key derivation from `hkdf` and `pbkdf2`,
//! signatures from `ecdsa` (through `p256::ecdsa`). This module gives those primitives the
//! narrow shapes Matter uses (uncompressed P-256 points, raw `r || s` signatures, 16-byte
//! symmetric keys) so the protocol code above never handles an unchecked byte string.

use core::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::elliptic_curve::{Generate, Group};
use p256::{FieldBytes, NonZeroScalar, ProjectivePoint, PublicKey, SecretKey};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::ZeroizeOnDrop;

use crate::secret::SharedSecret;

/// HMAC-SHA-256.
pub(crate) type HmacSha256 = Hmac<Sha256>;

/// Length of an uncompressed SEC1 P-256 point.
pub const UNCOMPRESSED_POINT_LEN: usize = 65;
/// Length of a raw `r || s` ECDSA P-256 signature.
pub const RAW_SIGNATURE_LEN: usize = 64;

/// Why a cryptographic input was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Bytes that are not an uncompressed, on-curve, non-identity P-256 point.
    #[error("not a valid uncompressed P-256 point")]
    InvalidPoint,
    /// A signature that is not 64 bytes of two scalars in range, or not valid DER.
    #[error("malformed ECDSA signature")]
    MalformedSignature,
    /// A signature that does not verify.
    #[error("ECDSA signature does not verify")]
    BadSignature,
    /// Signing failed inside the ECDSA implementation.
    #[error("ECDSA signing failed")]
    SigningFailed,
    /// A private key that is zero or not below the group order.
    #[error("invalid P-256 private key")]
    InvalidPrivateKey,
}

/// SHA-256 over the concatenation of `parts`.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// HMAC-SHA-256 of `message` under `key`.
pub(crate) fn hmac_sha256(key: &[u8], message: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length, so construction cannot fail; an error would only
    // produce an all-zero tag that no peer could match.
    match <HmacSha256 as KeyInit>::new_from_slice(key) {
        Ok(mut mac) => {
            for part in message {
                mac.update(part);
            }
            mac.finalize().into_bytes().into()
        }
        Err(_) => [0; 32],
    }
}

/// Constant-time check that `tag` is the HMAC-SHA-256 of `message` under `key`.
pub(crate) fn hmac_sha256_verify(key: &[u8], message: &[&[u8]], tag: &[u8]) -> bool {
    match <HmacSha256 as KeyInit>::new_from_slice(key) {
        Ok(mut mac) => {
            for part in message {
                mac.update(part);
            }
            mac.verify_slice(tag).is_ok()
        }
        Err(_) => false,
    }
}

/// HKDF-SHA-256 (RFC 5869) filling `okm`. `okm` is always far below the 8160-byte limit in
/// this crate; a longer request is reported rather than truncated.
pub(crate) fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> bool {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, okm)
        .is_ok()
}

/// An on-curve, non-identity P-256 point in its uncompressed SEC1 form. Public keys and
/// SPAKE2+ shares both travel this way.
#[derive(Clone, PartialEq, Eq)]
pub struct P256Point {
    key: PublicKey,
    bytes: [u8; UNCOMPRESSED_POINT_LEN],
}

impl P256Point {
    /// Parses an uncompressed point (`0x04 || x || y`), rejecting compressed encodings, the
    /// identity, and points not on the curve.
    pub fn from_uncompressed(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; UNCOMPRESSED_POINT_LEN] =
            bytes.try_into().map_err(|_| CryptoError::InvalidPoint)?;
        if bytes.first() != Some(&0x04) {
            return Err(CryptoError::InvalidPoint);
        }
        let key = PublicKey::from_sec1_bytes(&bytes).map_err(|_| CryptoError::InvalidPoint)?;
        Ok(P256Point { key, bytes })
    }

    /// The point from projective coordinates, or `None` for the identity.
    pub(crate) fn from_projective(point: &ProjectivePoint) -> Option<Self> {
        let encoded = point.to_affine().to_sec1_point(false);
        Self::from_uncompressed(encoded.as_bytes()).ok()
    }

    /// The 65-byte uncompressed encoding.
    pub fn to_bytes(&self) -> [u8; UNCOMPRESSED_POINT_LEN] {
        self.bytes
    }

    /// The 65-byte uncompressed encoding, borrowed.
    pub fn as_bytes(&self) -> &[u8; UNCOMPRESSED_POINT_LEN] {
        &self.bytes
    }

    pub(crate) fn to_projective(&self) -> ProjectivePoint {
        self.key.to_projective()
    }

    /// Checks an ECDSA-with-SHA-256 signature over `message` made by this key.
    pub fn verify(&self, message: &[u8], signature: &EcdsaSignature) -> Result<(), CryptoError> {
        let verifying = VerifyingKey::from(&self.key);
        verifying
            .verify(message, &signature.0)
            .map_err(|_| CryptoError::BadSignature)
    }
}

impl fmt::Debug for P256Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("P256Point(")?;
        for byte in self.bytes.iter().take(9) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("..)")
    }
}

/// A P-256 public key. The same type as [`P256Point`]; the alias names its role.
pub type P256PublicKey = P256Point;

/// An ECDSA P-256 signature, as the raw `r || s` Matter carries in TLV.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EcdsaSignature(Signature);

impl EcdsaSignature {
    /// Parses 64 raw bytes, rejecting a zero or out-of-range `r` or `s`.
    pub fn from_raw(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != RAW_SIGNATURE_LEN {
            return Err(CryptoError::MalformedSignature);
        }
        Signature::from_slice(bytes)
            .map(EcdsaSignature)
            .map_err(|_| CryptoError::MalformedSignature)
    }

    /// Parses an X.509 / PKCS#10 `ECDSA-Sig-Value` DER encoding.
    pub fn from_der(bytes: &[u8]) -> Result<Self, CryptoError> {
        Signature::from_der(bytes)
            .map(EcdsaSignature)
            .map_err(|_| CryptoError::MalformedSignature)
    }

    /// The raw 64-byte `r || s` form.
    pub fn to_raw(&self) -> [u8; RAW_SIGNATURE_LEN] {
        self.0.to_bytes().into()
    }

    /// The DER `ECDSA-Sig-Value` form.
    pub fn to_der(&self) -> Vec<u8> {
        let der: DerSignature = self.0.to_der();
        der.as_bytes().to_vec()
    }
}

impl fmt::Debug for EcdsaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EcdsaSignature(")?;
        for byte in self.to_raw().iter().take(8) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("..)")
    }
}

/// Something that can sign with a P-256 key: the fabric root key today, an HSM or keychain
/// backend tomorrow. The core only ever asks for signatures, never for key bytes.
pub trait Signer {
    /// The public half of the signing key.
    fn public_key(&self) -> P256PublicKey;
    /// ECDSA-with-SHA-256 over `message`.
    fn sign(&self, message: &[u8]) -> Result<EcdsaSignature, CryptoError>;
}

/// A P-256 private key. Zeroized on drop; `Debug` never prints it.
#[derive(Clone)]
pub struct PrivateKey(SecretKey);

impl PrivateKey {
    /// A fresh key from the injected random source.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        PrivateKey(<SecretKey as Generate>::generate_from_rng(rng))
    }

    /// Restores a key from its 32-byte big-endian scalar (as kept in the vault).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        SecretKey::from_slice(bytes)
            .map(PrivateKey)
            .map_err(|_| CryptoError::InvalidPrivateKey)
    }

    /// The 32-byte big-endian scalar, wrapped so the copy is wiped too. Only the vault
    /// should ever ask for this.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes().into())
    }
}

impl Signer for PrivateKey {
    fn public_key(&self) -> P256PublicKey {
        let key = self.0.public_key();
        let encoded = key.to_sec1_point(false);
        let mut bytes = [0u8; UNCOMPRESSED_POINT_LEN];
        if let Some(src) = encoded.as_bytes().get(..UNCOMPRESSED_POINT_LEN) {
            bytes.copy_from_slice(src);
        }
        P256Point { key, bytes }
    }

    fn sign(&self, message: &[u8]) -> Result<EcdsaSignature, CryptoError> {
        // RFC 6979 deterministic nonces: no randomness, so signing stays a pure function.
        let signing = SigningKey::from(&self.0);
        let signature: Signature = signing
            .try_sign(message)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(EcdsaSignature(signature))
    }
}

/// An ephemeral P-256 key for one ECDH exchange (CASE). The scalar is wiped on drop and
/// `Debug` prints only the public half.
pub struct EphemeralKey {
    scalar: NonZeroScalar,
    public: P256Point,
}

impl EphemeralKey {
    /// A fresh key from the injected random source.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self, CryptoError> {
        Self::from_scalar(<NonZeroScalar as Generate>::generate_from_rng(rng))
    }

    /// A key from a given 32-byte big-endian scalar (fixtures and known-answer tests).
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let scalar =
            Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(FieldBytes::from(*bytes)))
                .ok_or(CryptoError::InvalidPrivateKey)?;
        Self::from_scalar(scalar)
    }

    fn from_scalar(scalar: NonZeroScalar) -> Result<Self, CryptoError> {
        let point = core::ops::Mul::mul(ProjectivePoint::GENERATOR, &*scalar);
        let public = P256Point::from_projective(&point).ok_or(CryptoError::InvalidPrivateKey)?;
        Ok(EphemeralKey { scalar, public })
    }

    /// The public half, sent to the peer.
    pub fn public_key(&self) -> &P256Point {
        &self.public
    }

    /// ECDH with the peer's (already validated) public key: the x-coordinate of
    /// `scalar * peer`. The identity is refused.
    pub fn diffie_hellman(&self, peer: &P256Point) -> Result<SharedSecret, CryptoError> {
        let shared =
            zeroize::Zeroizing::new(core::ops::Mul::mul(peer.to_projective(), &*self.scalar));
        if bool::from(shared.is_identity()) {
            return Err(CryptoError::InvalidPoint);
        }
        let x: zeroize::Zeroizing<[u8; 32]> =
            zeroize::Zeroizing::new(shared.to_affine().x().into());
        Ok(SharedSecret::from_bytes(*x))
    }
}

impl Drop for EphemeralKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.scalar);
    }
}

impl ZeroizeOnDrop for EphemeralKey {}

impl fmt::Debug for EphemeralKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

// `SecretKey` wipes its scalar when dropped.
impl ZeroizeOnDrop for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}
