//! SPAKE2+ (P256-SHA256-HKDF-HMAC) as Matter pins it: draft-bar-cfrg-spake2plus-01, the
//! version connectedhomeip and the Matter Core Specification (section 3.10) use.
//!
//! All group operations are `p256` points and scalars; hashing, MAC and KDF are `sha2`,
//! `hmac` and `hkdf`. This module only composes them:
//!
//! ```text
//! prover:   X = x*G + w0*M                verifier: Y = y*G + w0*N
//!           Z = x*(Y - w0*N)                        Z = y*(X - w0*M)
//!           V = w1*(Y - w0*N)                       V = y*L          (L = w1*G)
//! TT = len||Context || len||idProver || len||idVerifier || len||M || len||N
//!      || len||X || len||Y || len||Z || len||V || len||w0      (len: 8 bytes LE)
//! Ka || Ke = SHA-256(TT)                  (16 bytes each)
//! KcA || KcB = HKDF-SHA256(salt = [], Ka, "ConfirmationKeys", 32)
//! cA = HMAC-SHA256(KcA, Y)                cB = HMAC-SHA256(KcB, X)
//! ```
//!
//! For PASE, `Context = SHA-256("CHIP PAKE V1 Commissioning" || PBKDFParamRequest ||
//! PBKDFParamResponse)` and both identities are empty.

use core::fmt;

use p256::elliptic_curve::ff::PrimeField;
use p256::elliptic_curve::{Generate, Group};
use p256::{FieldBytes, NonZeroScalar, ProjectivePoint, Scalar};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::UNCOMPRESSED_POINT_LEN;
use crate::crypto::{hkdf_sha256, hmac_sha256, hmac_sha256_verify, sha256, P256Point};
use crate::onboarding::Passcode;
use crate::secret::PakeKey;
use crate::secure_channel::{Pbkdf2Iterations, Pbkdf2Salt};

/// The SPAKE2+ `M` point for P-256 (compressed SEC1).
pub const M_COMPRESSED: [u8; 33] = [
    0x02, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d, 0xd7, 0x24, 0x25, 0x79, 0xf2,
    0x99, 0x3b, 0x64, 0xe1, 0x6e, 0xf3, 0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1,
    0x2f,
];
/// The SPAKE2+ `N` point for P-256 (compressed SEC1).
pub const N_COMPRESSED: [u8; 33] = [
    0x03, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d, 0x99, 0x7f, 0x38, 0xc3, 0x77,
    0x07, 0x19, 0xc6, 0x29, 0xd7, 0x01, 0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b,
    0x49,
];

/// The PASE context prefix.
pub const PASE_CONTEXT_PREFIX: &[u8] = b"CHIP PAKE V1 Commissioning";

/// Length of the PBKDF2 output per half (`w0s`, `w1s`): the group order's size plus 64 bits.
pub const WS_LEN: usize = 40;

/// Why a SPAKE2+ step was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Spake2pError {
    /// The peer's share is not a usable point (off-curve, identity, or it cancels the
    /// password blinding to the identity).
    #[error("peer share is not a valid P-256 point")]
    InvalidShare,
    /// The peer's key confirmation did not match.
    #[error("key confirmation failed")]
    ConfirmationFailed,
    /// A scalar was zero or not below the group order.
    #[error("invalid scalar")]
    InvalidScalar,
    /// Key derivation failed (never for the fixed sizes used here).
    #[error("key derivation failed")]
    Kdf,
}

fn decode_constant(bytes: &[u8; 33]) -> ProjectivePoint {
    // M and N are fixed, valid curve points; a decode failure would only make every
    // handshake fail closed (the identity is rejected wherever a share is used).
    p256::PublicKey::from_sec1_bytes(bytes)
        .map(|k| k.to_projective())
        .unwrap_or(ProjectivePoint::IDENTITY)
}

fn point_m() -> ProjectivePoint {
    decode_constant(&M_COMPRESSED)
}

fn point_n() -> ProjectivePoint {
    decode_constant(&N_COMPRESSED)
}

fn uncompressed(point: &ProjectivePoint) -> Option<[u8; UNCOMPRESSED_POINT_LEN]> {
    P256Point::from_projective(point).map(|p| p.to_bytes())
}

/// Reduces a big-endian integer of any length modulo the P-256 group order, by Horner's
/// rule over `p256` scalar arithmetic (`s = s * 256 + byte`).
fn reduce_be(bytes: &[u8]) -> Scalar {
    let base = Scalar::from(256u64);
    bytes.iter().fold(Scalar::ZERO, |acc, byte| {
        let shifted: Scalar = core::ops::Mul::mul(acc, base);
        core::ops::Add::add(shifted, Scalar::from(u64::from(*byte)))
    })
}

fn scalar_from_be(bytes: &[u8; 32]) -> Option<Scalar> {
    Option::from(Scalar::from_repr(FieldBytes::from(*bytes)))
}

fn mul(point: ProjectivePoint, scalar: &Scalar) -> ProjectivePoint {
    core::ops::Mul::mul(point, scalar)
}

fn add(a: ProjectivePoint, b: ProjectivePoint) -> ProjectivePoint {
    core::ops::Add::add(a, b)
}

fn sub(a: ProjectivePoint, b: ProjectivePoint) -> ProjectivePoint {
    core::ops::Sub::sub(a, b)
}

/// The prover's password-derived secrets `w0` and `w1`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ProverSecrets {
    w0: Scalar,
    w1: Scalar,
}

impl ProverSecrets {
    /// `w0s || w1s = PBKDF2-HMAC-SHA256(passcode as 4 LE bytes, salt, iterations, 80)`, each
    /// half reduced modulo the group order.
    pub fn derive(passcode: Passcode, salt: &Pbkdf2Salt, iterations: Pbkdf2Iterations) -> Self {
        let mut ws = Zeroizing::new([0u8; 2 * WS_LEN]);
        let mut password = passcode.get().to_le_bytes();
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
            &password,
            salt.as_bytes(),
            iterations.get(),
            ws.as_mut(),
        );
        password.zeroize();
        let (w0s, w1s) = ws.split_at(WS_LEN);
        ProverSecrets {
            w0: reduce_be(w0s),
            w1: reduce_be(w1s),
        }
    }

    /// Secrets from already reduced 32-byte big-endian `w0` and `w1` (test vectors).
    pub fn from_scalars(w0: &[u8; 32], w1: &[u8; 32]) -> Result<Self, Spake2pError> {
        Ok(ProverSecrets {
            w0: scalar_from_be(w0).ok_or(Spake2pError::InvalidScalar)?,
            w1: scalar_from_be(w1).ok_or(Spake2pError::InvalidScalar)?,
        })
    }

    /// The verifier record a device stores: `w0` and `L = w1*G`.
    pub fn verifier(&self) -> Result<VerifierSecrets, Spake2pError> {
        let l = mul(ProjectivePoint::GENERATOR, &self.w1);
        let l = P256Point::from_projective(&l).ok_or(Spake2pError::InvalidScalar)?;
        Ok(VerifierSecrets { w0: self.w0, l })
    }

    /// `w0` as 32 big-endian bytes.
    pub fn w0_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.w0.to_repr().into())
    }
}

impl fmt::Debug for ProverSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProverSecrets(<redacted>)")
    }
}

/// The device's verifier record: `w0` and `L`. Serialized as `w0 (32) || L (65)`, the
/// layout connectedhomeip calls `Spake2pVerifierSerialized`.
#[derive(Clone)]
pub struct VerifierSecrets {
    w0: Scalar,
    l: P256Point,
}

impl VerifierSecrets {
    /// Length of the serialized record.
    pub const SERIALIZED_LEN: usize = 32 + UNCOMPRESSED_POINT_LEN;

    /// Parses a serialized record.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Spake2pError> {
        let (w0, l) = bytes
            .split_first_chunk::<32>()
            .ok_or(Spake2pError::InvalidScalar)?;
        Ok(VerifierSecrets {
            w0: scalar_from_be(w0).ok_or(Spake2pError::InvalidScalar)?,
            l: P256Point::from_uncompressed(l).map_err(|_| Spake2pError::InvalidShare)?,
        })
    }

    /// The serialized record. Wiped when the returned buffer drops.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::SERIALIZED_LEN));
        let w0: [u8; 32] = self.w0.to_repr().into();
        out.extend_from_slice(&w0);
        out.extend_from_slice(self.l.as_bytes());
        out
    }

    /// `L = w1*G`.
    pub fn l(&self) -> &P256Point {
        &self.l
    }
}

impl Drop for VerifierSecrets {
    fn drop(&mut self) {
        self.w0.zeroize();
    }
}

impl ZeroizeOnDrop for VerifierSecrets {}

impl fmt::Debug for VerifierSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifierSecrets(<redacted>)")
    }
}

/// Everything bound into the transcript besides the protocol points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transcript {
    context: Vec<u8>,
    prover_identity: Vec<u8>,
    verifier_identity: Vec<u8>,
}

impl Transcript {
    /// A transcript with an explicit context and identities (test vectors).
    pub fn new(context: &[u8], prover_identity: &[u8], verifier_identity: &[u8]) -> Self {
        Transcript {
            context: context.to_vec(),
            prover_identity: prover_identity.to_vec(),
            verifier_identity: verifier_identity.to_vec(),
        }
    }

    /// The PASE transcript: the hashed context over both PBKDF messages, empty identities.
    pub fn pase(pbkdf_param_request: &[u8], pbkdf_param_response: &[u8]) -> Self {
        let context = sha256(&[
            PASE_CONTEXT_PREFIX,
            pbkdf_param_request,
            pbkdf_param_response,
        ]);
        Transcript::new(&context, &[], &[])
    }

    fn derive(
        &self,
        x: &[u8; UNCOMPRESSED_POINT_LEN],
        y: &[u8; UNCOMPRESSED_POINT_LEN],
        z: &ProjectivePoint,
        v: &ProjectivePoint,
        w0: &Scalar,
    ) -> Result<DerivedKeys, Spake2pError> {
        let m = uncompressed(&point_m()).ok_or(Spake2pError::InvalidShare)?;
        let n = uncompressed(&point_n()).ok_or(Spake2pError::InvalidShare)?;
        let z = Zeroizing::new(uncompressed(z).ok_or(Spake2pError::InvalidShare)?);
        let v = Zeroizing::new(uncompressed(v).ok_or(Spake2pError::InvalidShare)?);
        let w0: Zeroizing<[u8; 32]> = Zeroizing::new(w0.to_repr().into());
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        let parts: [&[u8]; 10] = [
            &self.context,
            &self.prover_identity,
            &self.verifier_identity,
            &m,
            &n,
            x,
            y,
            z.as_ref(),
            v.as_ref(),
            w0.as_ref(),
        ];
        for part in parts {
            let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
            sha2::Digest::update(&mut hasher, len.to_le_bytes());
            sha2::Digest::update(&mut hasher, part);
        }
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(sha2::Digest::finalize(hasher).into());
        let (ka, ke) = digest.split_at(16);
        let mut kc = Zeroizing::new([0u8; 32]);
        if !hkdf_sha256(&[], ka, b"ConfirmationKeys", kc.as_mut()) {
            return Err(Spake2pError::Kdf);
        }
        let (kca, kcb) = kc.split_at(16);
        Ok(DerivedKeys {
            z: *z,
            v: *v,
            ka: copy16(ka),
            ke: copy16(ke),
            kca: copy16(kca),
            kcb: copy16(kcb),
        })
    }
}

fn copy16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Some(src) = bytes.get(..16) {
        out.copy_from_slice(src);
    }
    out
}

/// The values a completed exchange derives, exposed for known-answer tests.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeys {
    z: [u8; UNCOMPRESSED_POINT_LEN],
    v: [u8; UNCOMPRESSED_POINT_LEN],
    ka: [u8; 16],
    ke: [u8; 16],
    kca: [u8; 16],
    kcb: [u8; 16],
}

impl DerivedKeys {
    /// `Z`, uncompressed.
    pub fn z(&self) -> &[u8; UNCOMPRESSED_POINT_LEN] {
        &self.z
    }
    /// `V`, uncompressed.
    pub fn v(&self) -> &[u8; UNCOMPRESSED_POINT_LEN] {
        &self.v
    }
    /// `Ka`.
    pub fn ka(&self) -> &[u8; 16] {
        &self.ka
    }
    /// `Ke`.
    pub fn ke(&self) -> &[u8; 16] {
        &self.ke
    }
    /// `KcA`.
    pub fn kca(&self) -> &[u8; 16] {
        &self.kca
    }
    /// `KcB`.
    pub fn kcb(&self) -> &[u8; 16] {
        &self.kcb
    }
}

impl fmt::Debug for DerivedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKeys(<redacted>)")
    }
}

/// The prover after it has chosen `x` and computed its share `X`.
pub struct Prover {
    transcript: Transcript,
    secrets: ProverSecrets,
    x: NonZeroScalar,
    share: P256Point,
}

impl Prover {
    /// Starts the prover with a random `x`.
    pub fn start<R: CryptoRng + ?Sized>(
        transcript: Transcript,
        secrets: ProverSecrets,
        rng: &mut R,
    ) -> Result<Self, Spake2pError> {
        Self::with_scalar(
            transcript,
            secrets,
            <NonZeroScalar as Generate>::generate_from_rng(rng),
        )
    }

    /// Starts the prover with a given `x` (32 big-endian bytes; test vectors).
    pub fn with_scalar_bytes(
        transcript: Transcript,
        secrets: ProverSecrets,
        x: &[u8; 32],
    ) -> Result<Self, Spake2pError> {
        let x = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(FieldBytes::from(*x)))
            .ok_or(Spake2pError::InvalidScalar)?;
        Self::with_scalar(transcript, secrets, x)
    }

    fn with_scalar(
        transcript: Transcript,
        secrets: ProverSecrets,
        x: NonZeroScalar,
    ) -> Result<Self, Spake2pError> {
        let share = add(
            mul(ProjectivePoint::GENERATOR, &x),
            mul(point_m(), &secrets.w0),
        );
        let share = P256Point::from_projective(&share).ok_or(Spake2pError::InvalidScalar)?;
        Ok(Prover {
            transcript,
            secrets,
            x,
            share,
        })
    }

    /// `X`, sent to the verifier.
    pub fn share(&self) -> &P256Point {
        &self.share
    }

    /// Takes the verifier's share `Y` and derives the keys.
    pub fn finish(self, verifier_share: &P256Point) -> Result<ProverFinished, Spake2pError> {
        let y = verifier_share.to_projective();
        let unblinded = Zeroizing::new(sub(y, mul(point_n(), &self.secrets.w0)));
        if bool::from(unblinded.is_identity()) {
            return Err(Spake2pError::InvalidShare);
        }
        let z = Zeroizing::new(mul(*unblinded, &self.x));
        let v = Zeroizing::new(mul(*unblinded, &self.secrets.w1));
        let keys = self.transcript.derive(
            self.share.as_bytes(),
            verifier_share.as_bytes(),
            &z,
            &v,
            &self.secrets.w0,
        )?;
        Ok(ProverFinished {
            keys,
            x: self.share.to_bytes(),
            y: verifier_share.to_bytes(),
        })
    }
}

// `NonZeroScalar` implements `Zeroize` but does not wipe itself on drop.
impl Drop for Prover {
    fn drop(&mut self) {
        self.x.zeroize();
    }
}

impl ZeroizeOnDrop for Prover {}

impl fmt::Debug for Prover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prover")
            .field("share", &self.share)
            .finish_non_exhaustive()
    }
}

/// The prover after deriving the keys, before checking the verifier's confirmation.
#[derive(Debug)]
pub struct ProverFinished {
    keys: DerivedKeys,
    x: [u8; UNCOMPRESSED_POINT_LEN],
    y: [u8; UNCOMPRESSED_POINT_LEN],
}

impl ProverFinished {
    /// The derived values (for known-answer tests).
    pub fn keys(&self) -> &DerivedKeys {
        &self.keys
    }

    /// `cA = HMAC(KcA, Y)`, sent to the verifier.
    pub fn confirmation(&self) -> [u8; 32] {
        hmac_sha256(&self.keys.kca, &[&self.y])
    }

    /// Checks the verifier's `cB = HMAC(KcB, X)` in constant time and releases `Ke`.
    pub fn verify_peer(&self, cb: &[u8]) -> Result<PakeKey, Spake2pError> {
        if hmac_sha256_verify(&self.keys.kcb, &[&self.x], cb) {
            Ok(PakeKey::from_bytes(self.keys.ke))
        } else {
            Err(Spake2pError::ConfirmationFailed)
        }
    }
}

/// The verifier after it has chosen `y` and computed its share `Y`.
pub struct Verifier {
    transcript: Transcript,
    secrets: VerifierSecrets,
    y: NonZeroScalar,
    share: P256Point,
}

impl Verifier {
    /// Starts the verifier with a random `y`.
    pub fn start<R: CryptoRng + ?Sized>(
        transcript: Transcript,
        secrets: VerifierSecrets,
        rng: &mut R,
    ) -> Result<Self, Spake2pError> {
        Self::with_scalar(
            transcript,
            secrets,
            <NonZeroScalar as Generate>::generate_from_rng(rng),
        )
    }

    /// Starts the verifier with a given `y` (test vectors).
    pub fn with_scalar_bytes(
        transcript: Transcript,
        secrets: VerifierSecrets,
        y: &[u8; 32],
    ) -> Result<Self, Spake2pError> {
        let y = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(FieldBytes::from(*y)))
            .ok_or(Spake2pError::InvalidScalar)?;
        Self::with_scalar(transcript, secrets, y)
    }

    fn with_scalar(
        transcript: Transcript,
        secrets: VerifierSecrets,
        y: NonZeroScalar,
    ) -> Result<Self, Spake2pError> {
        let share = add(
            mul(ProjectivePoint::GENERATOR, &y),
            mul(point_n(), &secrets.w0),
        );
        let share = P256Point::from_projective(&share).ok_or(Spake2pError::InvalidScalar)?;
        Ok(Verifier {
            transcript,
            secrets,
            y,
            share,
        })
    }

    /// `Y`, sent to the prover.
    pub fn share(&self) -> &P256Point {
        &self.share
    }

    /// Takes the prover's share `X` and derives the keys.
    pub fn finish(self, prover_share: &P256Point) -> Result<VerifierFinished, Spake2pError> {
        let x = prover_share.to_projective();
        let unblinded = Zeroizing::new(sub(x, mul(point_m(), &self.secrets.w0)));
        if bool::from(unblinded.is_identity()) {
            return Err(Spake2pError::InvalidShare);
        }
        let z = Zeroizing::new(mul(*unblinded, &self.y));
        let v = Zeroizing::new(mul(self.secrets.l.to_projective(), &self.y));
        let keys = self.transcript.derive(
            prover_share.as_bytes(),
            self.share.as_bytes(),
            &z,
            &v,
            &self.secrets.w0,
        )?;
        Ok(VerifierFinished {
            keys,
            x: prover_share.to_bytes(),
            y: self.share.to_bytes(),
        })
    }
}

// `NonZeroScalar` implements `Zeroize` but does not wipe itself on drop.
impl Drop for Verifier {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

impl ZeroizeOnDrop for Verifier {}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("share", &self.share)
            .finish_non_exhaustive()
    }
}

/// The verifier after deriving the keys.
#[derive(Debug)]
pub struct VerifierFinished {
    keys: DerivedKeys,
    x: [u8; UNCOMPRESSED_POINT_LEN],
    y: [u8; UNCOMPRESSED_POINT_LEN],
}

impl VerifierFinished {
    /// The derived values (for known-answer tests).
    pub fn keys(&self) -> &DerivedKeys {
        &self.keys
    }

    /// `cB = HMAC(KcB, X)`, sent to the prover.
    pub fn confirmation(&self) -> [u8; 32] {
        hmac_sha256(&self.keys.kcb, &[&self.x])
    }

    /// Checks the prover's `cA = HMAC(KcA, Y)` in constant time and releases `Ke`.
    pub fn verify_peer(&self, ca: &[u8]) -> Result<PakeKey, Spake2pError> {
        if hmac_sha256_verify(&self.keys.kca, &[&self.y], ca) {
            Ok(PakeKey::from_bytes(self.keys.ke))
        } else {
            Err(Spake2pError::ConfirmationFailed)
        }
    }
}
