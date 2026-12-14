//! Clean-room HAP-IP cryptographic primitives:
//! - RFC 5054 3072-bit SRP-6a with SHA-512 (HAP R2 Section 4.7.2 / 5.5.1, generator g = 5)
//! - HKDF-SHA512 key derivation
//! - IETF ChaCha20-Poly1305 AEAD with HAP 12-byte nonces (4 zero bytes + 8-byte label or LE u64)
//!
//! # SRP value encodings (`A`, `B`, `S`)
//!
//! RFC 5054 Section 2.1 defines `PAD(x)` as the big-endian byte string of `x` "left-padded
//! with zeros (if necessary) until its length equals the implicitly-converted length of N",
//! while RFC 2945 Section 2 requires a canonical conversion to have a non-zero most
//! significant byte and states that "padding is considered to be a separate, independent
//! process". HAP R2 only pins down the two places where padding *is* mandatory
//! (`k = H(N | PAD(g))` and `u = H(PAD(A) | PAD(B))`, RFC 5054 Section 2.6); it says
//! nothing about which encoding of `A`, `B` and `S` a peer must feed into `M1`, `M2`
//! and `K = H(S)` (RFC 2945 Section 3).
//!
//! A 3072-bit value has a zero top byte roughly one time in 256, so an unpadded encoding
//! and a `PAD()` encoding of the *same* number are different byte strings and hash to
//! different proofs. This module therefore:
//!
//! 1. always puts `A` and `B` on the wire padded to exactly [`SRP_N_LEN`] bytes
//!    ([`SrpServer::public_key_bytes`], [`SrpClient::public_key_bytes`]);
//! 2. accepts both the padded and the unpadded encoding of `A` and `B` on input;
//! 3. verifies `M1`/`M2` against *every* combination of the two encodings of `A`, `B`
//!    and `S`, comparing all candidates in constant time.
//!
//! Accepting more than one candidate does not weaken the proof. `M1` is
//! `H(H(N) XOR H(g) | H(I) | s | A | B | K)` and `K = H(S)`; every candidate encoding
//! hashes the *same* `A`, `B`, `s` and the same premaster secret `S`, which the server
//! can only compute from the password-derived verifier `v` and its own ephemeral secret
//! `b` (RFC 5054 Sections 2.5.4 and 2.6). A party that does not know the setup code
//! cannot produce `S`, so it cannot produce `M1` under *any* encoding of `A`, `B` or
//! `S`; widening the accepted byte encodings adds no candidate that an attacker without
//! `x` could satisfy.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use num_bigint::BigUint;
use rand_core::RngCore;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Byte length of the RFC 5054 3072-bit SRP group modulus `N`.
pub const SRP_N_LEN: usize = 384;

/// HAP SRP username fixed by HAP R2 Section 4.7.2 (5.6.2 step 5 in the 2019-07-26 R2 PDF).
pub const HAP_SRP_USERNAME: &[u8] = b"Pair-Setup";

/// RFC 5054 Appendix A / RFC 3526 Group 15 3072-bit safe prime `N` (hex).
const RFC5054_3072_PRIME_HEX: &str = "\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08\
8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B\
302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9\
A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6\
49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8\
FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D\
670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C\
180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\
3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D\
04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D\
B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D226\
1AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C\
BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFC\
E0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";

/// Cryptographic errors returned by the HAP wire/pairing layer.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid SRP public key (zero modulo N, or not in 1..N-1)")]
    InvalidSrpPublicKey,

    /// The wire encoding of `A` or `B` was empty, longer than [`SRP_N_LEN`], or a short
    /// encoding carrying leading zero bytes (neither the RFC 5054 `PAD()` encoding nor
    /// the RFC 2945 Section 2 canonical encoding).
    #[error("invalid SRP public key encoding: {len} bytes")]
    InvalidSrpPublicKeyLength { len: usize },

    #[error("invalid SRP scrambling parameter u == 0")]
    InvalidSrpScrambler,

    #[error("SRP proof verification failed")]
    SrpProofMismatch,

    #[error("HKDF key derivation failed")]
    HkdfFailed,

    #[error("AEAD encryption failed")]
    AeadEncryptFailed,

    #[error("AEAD authentication/decryption failed")]
    AeadDecryptFailed,

    #[error("Ed25519 signature verification failed")]
    SignatureInvalid,

    #[error("invalid X25519 shared secret (all-zero contributor)")]
    WeakSharedSecret,

    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
}

/// Zeroized 32-byte symmetric key material.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey(pub [u8; 32]);

impl SymmetricKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Derives a 32-byte key via HKDF-SHA512 (`HAP R2 Section 4.7 / 4.8 / 6.5.2`).
pub fn hkdf_sha512_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SymmetricKey, CryptoError> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| CryptoError::HkdfFailed)?;
    Ok(SymmetricKey(okm))
}

/// Constructs a 12-byte HAP nonce from a fixed 8-byte ASCII label (e.g. `b"PS-Msg05"`).
pub fn hap_label_nonce(label: &[u8; 8]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(label);
    nonce
}

/// Constructs a 12-byte HAP session frame nonce from a 64-bit little-endian counter.
pub fn hap_counter_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Encrypts `plaintext` with IETF ChaCha20-Poly1305 using `key`, 12-byte `nonce`, and `aad`.
pub fn chacha20_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadEncryptFailed)
}

/// Decrypts `ciphertext_and_tag` with IETF ChaCha20-Poly1305 using `key`, 12-byte `nonce`, and `aad`.
pub fn chacha20_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadDecryptFailed)
}

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Returns RFC 5054 3072-bit prime `N`.
pub fn srp_modulus() -> BigUint {
    BigUint::parse_bytes(RFC5054_3072_PRIME_HEX.as_bytes(), 16)
        .expect("static RFC 5054 3072-bit hex prime is valid")
}

/// Returns HAP SRP generator `g = 5`.
pub fn srp_generator() -> BigUint {
    BigUint::from(5u8)
}

/// Pads a big-endian integer representation on the left with zero bytes to `SRP_N_LEN` (384 bytes),
/// i.e. RFC 5054 Section 2.1 `PAD()`.
///
/// Callers must only pass values that fit in [`SRP_N_LEN`] bytes; every value used here is
/// reduced modulo `N` first, so the most significant bytes are never truncated.
fn pad_n(v: &BigUint) -> [u8; SRP_N_LEN] {
    let raw = v.to_bytes_be();
    let mut padded = [0u8; SRP_N_LEN];
    let len = raw.len().min(SRP_N_LEN);
    padded[SRP_N_LEN - len..].copy_from_slice(&raw[raw.len() - len..]);
    padded
}

/// Byte encoding used when a 3072-bit SRP value is hashed into `M1`, `M2` or `K`.
///
/// See the module documentation for why both variants are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueEncoding {
    /// RFC 2945 Section 2 canonical encoding: minimal big-endian, no leading zero bytes.
    Minimal,
    /// RFC 5054 Section 2.1 `PAD()` encoding: exactly [`SRP_N_LEN`] bytes, left zero-padded.
    Padded,
}

impl ValueEncoding {
    /// All encodings a peer may legitimately use, in a fixed order.
    pub const ALL: [ValueEncoding; 2] = [ValueEncoding::Minimal, ValueEncoding::Padded];

    /// Encodes `v` in this encoding.
    fn encode(self, v: &BigUint) -> Vec<u8> {
        match self {
            ValueEncoding::Minimal => v.to_bytes_be(),
            ValueEncoding::Padded => pad_n(v).to_vec(),
        }
    }
}

/// The encodings one SRP peer uses for `A`, `B` and the premaster secret `S` when it
/// computes `M1 = H(H(N) XOR H(g) | H(I) | s | A | B | K)` and `M2 = H(A | M1 | K)`
/// (RFC 2945 Section 3).
///
/// HAP R2 does not specify which encoding to use, so [`SrpServer::verify_client`] accepts
/// every combination while [`SrpClient::respond`] defaults to [`SrpEncodings::PADDED`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrpEncodings {
    /// Encoding of the client's public value `A`.
    pub a: ValueEncoding,
    /// Encoding of the server's public value `B`.
    pub b: ValueEncoding,
    /// Encoding of the premaster secret `S` inside `K = H(S)`.
    pub s: ValueEncoding,
}

impl SrpEncodings {
    /// Every `A`/`B`/`S` encoding, i.e. the RFC 5054 `PAD()` encoding everywhere.
    pub const PADDED: Self = Self {
        a: ValueEncoding::Padded,
        b: ValueEncoding::Padded,
        s: ValueEncoding::Padded,
    };

    /// The RFC 2945 Section 2 canonical (unpadded) encoding everywhere.
    pub const MINIMAL: Self = Self {
        a: ValueEncoding::Minimal,
        b: ValueEncoding::Minimal,
        s: ValueEncoding::Minimal,
    };

    /// All eight combinations a peer may use, in a fixed order.
    pub const ALL: [SrpEncodings; 8] = [
        Self {
            a: ValueEncoding::Minimal,
            b: ValueEncoding::Minimal,
            s: ValueEncoding::Minimal,
        },
        Self {
            a: ValueEncoding::Minimal,
            b: ValueEncoding::Minimal,
            s: ValueEncoding::Padded,
        },
        Self {
            a: ValueEncoding::Minimal,
            b: ValueEncoding::Padded,
            s: ValueEncoding::Minimal,
        },
        Self {
            a: ValueEncoding::Minimal,
            b: ValueEncoding::Padded,
            s: ValueEncoding::Padded,
        },
        Self {
            a: ValueEncoding::Padded,
            b: ValueEncoding::Minimal,
            s: ValueEncoding::Minimal,
        },
        Self {
            a: ValueEncoding::Padded,
            b: ValueEncoding::Minimal,
            s: ValueEncoding::Padded,
        },
        Self {
            a: ValueEncoding::Padded,
            b: ValueEncoding::Padded,
            s: ValueEncoding::Minimal,
        },
        Self {
            a: ValueEncoding::Padded,
            b: ValueEncoding::Padded,
            s: ValueEncoding::Padded,
        },
    ];
}

/// Parses the wire encoding of a 3072-bit SRP public value (`A` or `B`).
///
/// Accepted:
/// * exactly [`SRP_N_LEN`] bytes (the RFC 5054 `PAD()` encoding, leading zeros allowed);
/// * a shorter canonical big-endian encoding whose first byte is non-zero
///   (RFC 2945 Section 2).
///
/// Rejected: empty input, anything longer than [`SRP_N_LEN`] (this also bounds the
/// big-integer work an unauthenticated peer can force), a short encoding that still
/// carries leading zero bytes (a truncated `PAD()` encoding), and any value that is
/// `0`, `>= N`, or `0 mod N` — RFC 5054 Sections 2.5.3, 2.5.4 and 3.1 require aborting
/// on `A % N == 0` and `B % N == 0`.
fn parse_public_value(bytes: &[u8], n: &BigUint) -> Result<BigUint, CryptoError> {
    if bytes.is_empty() || bytes.len() > SRP_N_LEN {
        return Err(CryptoError::InvalidSrpPublicKeyLength { len: bytes.len() });
    }
    if bytes.len() < SRP_N_LEN && bytes[0] == 0 {
        return Err(CryptoError::InvalidSrpPublicKeyLength { len: bytes.len() });
    }
    let value = BigUint::from_bytes_be(bytes);
    if value == BigUint::ZERO || &value >= n || &value % n == BigUint::ZERO {
        return Err(CryptoError::InvalidSrpPublicKey);
    }
    Ok(value)
}

/// Computes `k = H(N || PAD(g))` per RFC 5054 Section 2.5.3 / HAP R2.
fn compute_k(n: &BigUint, g: &BigUint) -> BigUint {
    let n_bytes = pad_n(n);
    let g_padded = pad_n(g);
    let digest = sha512(&[&n_bytes, &g_padded]);
    BigUint::from_bytes_be(&digest)
}

/// Computes `x = H(salt || H(username || ":" || password))` (RFC 2945 Section 3, SHA-512 per HAP R2).
fn compute_x(salt: &[u8], username: &[u8], password: &[u8]) -> BigUint {
    let inner = sha512(&[username, b":", password]);
    let digest = sha512(&[salt, &inner]);
    BigUint::from_bytes_be(&digest)
}

/// Computes `u = H(PAD(A) || PAD(B))` (RFC 5054 Section 2.6).
///
/// Padding is mandatory here, so `u` — and therefore the premaster secret `S` — is
/// identical for both accepted wire encodings of `A` and `B`.
fn compute_u(a_pub: &BigUint, b_pub: &BigUint) -> BigUint {
    let a_pad = pad_n(a_pub);
    let b_pad = pad_n(b_pub);
    let digest = sha512(&[&a_pad, &b_pad]);
    BigUint::from_bytes_be(&digest)
}

/// Computes `M1 = H((H(N) XOR H(g)) || H(I) || salt || A || B || K)` (RFC 2945 Section 3).
///
/// `a_bytes` and `b_bytes` are the exact byte strings the peer hashed, which is the only
/// degree of freedom the specification leaves open.
fn compute_m1(
    n: &BigUint,
    g: &BigUint,
    username: &[u8],
    salt: &[u8],
    a_bytes: &[u8],
    b_bytes: &[u8],
    session_key: &[u8; 64],
) -> [u8; 64] {
    let h_n = sha512(&[&n.to_bytes_be()]);
    let h_g = sha512(&[&g.to_bytes_be()]);
    let mut h_xor = [0u8; 64];
    for (dst, (lhs, rhs)) in h_xor.iter_mut().zip(h_n.iter().zip(h_g.iter())) {
        *dst = lhs ^ rhs;
    }
    let h_i = sha512(&[username]);
    sha512(&[&h_xor, &h_i, salt, a_bytes, b_bytes, session_key])
}

/// Computes `M2 = H(A || M1 || K)` (RFC 2945 Section 3).
fn compute_m2(a_bytes: &[u8], m1: &[u8; 64], session_key: &[u8; 64]) -> [u8; 64] {
    sha512(&[a_bytes, m1, session_key])
}

/// Server-side SRP-6a handshake state for HAP Pair-Setup (M1..M4).
///
/// Holds only the salt, the password-derived verifier and the ephemeral secret `b`;
/// both secrets are kept as fixed-size byte arrays and wiped in [`Drop`] so they never
/// outlive the handshake.
pub struct SrpServer {
    n: BigUint,
    g: BigUint,
    salt: [u8; 16],
    verifier_padded: [u8; SRP_N_LEN],
    b_priv_bytes: [u8; 32],
    b_pub: BigUint,
}

impl Drop for SrpServer {
    fn drop(&mut self) {
        self.verifier_padded.zeroize();
        self.b_priv_bytes.zeroize();
    }
}

/// Verified server SRP result containing the 64-byte shared session key `K` and proof `M2`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SrpServerProof {
    pub session_key: [u8; 64],
    pub server_proof: [u8; 64],
}

impl SrpServer {
    /// Initializes a fresh SRP-6a server challenge using `setup_code` (`XXX-XX-XXX`).
    pub fn start(setup_code: &str) -> Self {
        let mut rng = rand_core::OsRng;
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);

        // Generate a non-zero ephemeral private key `b` such that `B % N != 0`
        // (RFC 5054 Section 2.5.3).
        loop {
            let mut b_bytes = [0u8; 32];
            rng.fill_bytes(&mut b_bytes);
            if let Some(server) = Self::with_ephemeral(setup_code, salt, b_bytes, HAP_SRP_USERNAME)
            {
                return server;
            }
        }
    }

    /// Builds a server challenge from an explicit `salt`, ephemeral secret `b` and SRP username.
    ///
    /// Returns `None` when `b` is zero or `B % N == 0`, both of which RFC 5054
    /// Sections 2.5.3 and 3.1 forbid.
    fn with_ephemeral(
        setup_code: &str,
        salt: [u8; 16],
        b_priv_bytes: [u8; 32],
        username: &[u8],
    ) -> Option<Self> {
        let n = srp_modulus();
        let g = srp_generator();
        let k = compute_k(&n, &g);
        let x = compute_x(&salt, username, setup_code.as_bytes());
        let verifier = g.modpow(&x, &n);

        let b_priv = BigUint::from_bytes_be(&b_priv_bytes);
        if b_priv == BigUint::ZERO {
            return None;
        }
        let kv = (&k * &verifier) % &n;
        let gb = g.modpow(&b_priv, &n);
        let b_pub = (kv + gb) % &n;
        if b_pub == BigUint::ZERO {
            return None;
        }

        Some(Self {
            n,
            g,
            salt,
            verifier_padded: pad_n(&verifier),
            b_priv_bytes,
            b_pub,
        })
    }

    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// Returns the server ephemeral public key `B` as exactly [`SRP_N_LEN`] big-endian
    /// bytes, left zero-padded (RFC 5054 Section 2.1 `PAD()`).
    ///
    /// An unpadded encoding would be up to one byte shorter whenever `B` has a zero top
    /// byte, which happens for roughly 1 in 256 pairings and would make a peer hash a
    /// different byte string than this accessory did.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        pad_n(&self.b_pub).to_vec()
    }

    /// Derives the premaster secret `S` and both candidate session keys
    /// `K = H(S)` (unpadded and `PAD()`-encoded `S`).
    fn premaster_and_session_keys(
        &self,
        a_pub: &BigUint,
        u: &BigUint,
    ) -> (BigUint, [u8; 64], [u8; 64]) {
        let verifier = BigUint::from_bytes_be(&self.verifier_padded);
        let b_priv = BigUint::from_bytes_be(&self.b_priv_bytes);
        // S = (A * v^u)^b mod N   (RFC 5054 Section 2.6)
        let vu = verifier.modpow(u, &self.n);
        let base = (a_pub * vu) % &self.n;
        let s = base.modpow(&b_priv, &self.n);
        let k_minimal = sha512(&[&s.to_bytes_be()]);
        let k_padded = sha512(&[&pad_n(&s)]);
        (s, k_minimal, k_padded)
    }

    /// Processes client's public key `A` and proof `M1`, returning `(K, M2)` if valid.
    ///
    /// `M1` is compared against all eight `A`/`B`/`S` encoding combinations in constant
    /// time; the matching combination supplies the `A` encoding and `K` used to build
    /// `M2`, so the accessory answers with a proof the controller can verify whichever
    /// variant the controller used. No error path or early return distinguishes *which*
    /// candidate matched.
    pub fn verify_client(
        &self,
        client_public_key: &[u8],
        client_proof: &[u8],
    ) -> Result<SrpServerProof, CryptoError> {
        let a_pub = parse_public_value(client_public_key, &self.n)?;

        let u = compute_u(&a_pub, &self.b_pub);
        if u == BigUint::ZERO {
            return Err(CryptoError::InvalidSrpScrambler);
        }

        let (_s, k_minimal, k_padded) = self.premaster_and_session_keys(&a_pub, &u);
        let session_keys = [k_minimal, k_padded];

        if client_proof.len() != 64 {
            return Err(CryptoError::SrpProofMismatch);
        }

        let mut matched_any = 0u8;
        let mut selected_key = [0u8; 64];
        let mut selected_proof = [0u8; 64];

        for a_enc in ValueEncoding::ALL {
            let a_bytes = a_enc.encode(&a_pub);
            for b_enc in ValueEncoding::ALL {
                let b_bytes = b_enc.encode(&self.b_pub);
                for session_key in &session_keys {
                    let m1 = compute_m1(
                        &self.n,
                        &self.g,
                        HAP_SRP_USERNAME,
                        &self.salt,
                        &a_bytes,
                        &b_bytes,
                        session_key,
                    );
                    let eq = m1.ct_eq(client_proof).unwrap_u8();
                    // 0xFF when this candidate matched, 0x00 otherwise.
                    let mask = eq.wrapping_neg();
                    let m2 = compute_m2(&a_bytes, &m1, session_key);
                    for ((dst_proof, dst_key), (src_proof, src_key)) in selected_proof
                        .iter_mut()
                        .zip(selected_key.iter_mut())
                        .zip(m2.iter().zip(session_key.iter()))
                    {
                        *dst_proof |= src_proof & mask;
                        *dst_key |= src_key & mask;
                    }
                    matched_any |= eq;
                }
            }
        }

        if matched_any == 0 {
            return Err(CryptoError::SrpProofMismatch);
        }

        Ok(SrpServerProof {
            session_key: selected_key,
            server_proof: selected_proof,
        })
    }
}

/// Client-side SRP-6a implementation (used by our simulated Apple Home controller client).
pub struct SrpClient {
    a_pub: BigUint,
    m1: [u8; 64],
    k_minimal: [u8; 64],
    k_padded: [u8; 64],
    /// `M2` candidates over the client's own `M1`: `A` encoding x `K` encoding.
    expected_m2: [[u8; 64]; 4],
}

impl Drop for SrpClient {
    fn drop(&mut self) {
        self.m1.zeroize();
        self.k_minimal.zeroize();
        self.k_padded.zeroize();
        for candidate in &mut self.expected_m2 {
            candidate.zeroize();
        }
    }
}

impl SrpClient {
    /// Processes the accessory's `salt` and `B`, generating `(A, M1)` and deriving `K`.
    ///
    /// Uses [`SrpEncodings::PADDED`]; call [`SrpClient::respond_with_encodings`] to try
    /// another variant if a peer rejects the proof.
    pub fn respond(
        setup_code: &str,
        salt: &[u8],
        server_public_key: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::respond_with_encodings(setup_code, salt, server_public_key, SrpEncodings::PADDED)
    }

    /// Same as [`SrpClient::respond`] but hashes `A`, `B` and `S` with the given encodings.
    pub fn respond_with_encodings(
        setup_code: &str,
        salt: &[u8],
        server_public_key: &[u8],
        encodings: SrpEncodings,
    ) -> Result<Self, CryptoError> {
        let mut rng = rand_core::OsRng;
        loop {
            let mut a_bytes = [0u8; 32];
            rng.fill_bytes(&mut a_bytes);
            if a_bytes.iter().all(|b| *b == 0) {
                continue;
            }
            if let Some(client) =
                Self::with_private_key(setup_code, salt, server_public_key, a_bytes, encodings)?
            {
                return Ok(client);
            }
        }
    }

    /// Builds the client state from an explicit ephemeral secret `a`.
    ///
    /// Returns `Ok(None)` when `A % N == 0`, which RFC 5054 Sections 2.5.4 and 3.1
    /// require the server to reject.
    fn with_private_key(
        setup_code: &str,
        salt: &[u8],
        server_public_key: &[u8],
        a_priv_bytes: [u8; 32],
        encodings: SrpEncodings,
    ) -> Result<Option<Self>, CryptoError> {
        let n = srp_modulus();
        let g = srp_generator();
        let b_pub = parse_public_value(server_public_key, &n)?;

        let a_priv = BigUint::from_bytes_be(&a_priv_bytes);
        if a_priv == BigUint::ZERO {
            return Ok(None);
        }
        let a_pub = g.modpow(&a_priv, &n);
        if a_pub == BigUint::ZERO {
            return Ok(None);
        }

        let u = compute_u(&a_pub, &b_pub);
        if u == BigUint::ZERO {
            return Err(CryptoError::InvalidSrpScrambler);
        }

        let k = compute_k(&n, &g);
        let x = compute_x(salt, HAP_SRP_USERNAME, setup_code.as_bytes());
        let gx = g.modpow(&x, &n);
        let kgx = (&k * &gx) % &n;

        // base = (B - k * g^x) mod N
        let b_mod = &b_pub % &n;
        let base = if b_mod >= kgx {
            b_mod - kgx
        } else {
            &n - (kgx - b_mod)
        };
        let exp = &a_priv + (&u * &x);
        let s = base.modpow(&exp, &n);
        let k_minimal = sha512(&[&s.to_bytes_be()]);
        let k_padded = sha512(&[&pad_n(&s)]);
        let session_keys = [k_minimal, k_padded];

        let chosen_key = match encodings.s {
            ValueEncoding::Minimal => &k_minimal,
            ValueEncoding::Padded => &k_padded,
        };
        let a_bytes = encodings.a.encode(&a_pub);
        let b_bytes = encodings.b.encode(&b_pub);
        let m1 = compute_m1(
            &n,
            &g,
            HAP_SRP_USERNAME,
            salt,
            &a_bytes,
            &b_bytes,
            chosen_key,
        );

        let mut expected_m2 = [[0u8; 64]; 4];
        let mut idx = 0;
        for a_enc in ValueEncoding::ALL {
            let a_candidate = a_enc.encode(&a_pub);
            for session_key in &session_keys {
                expected_m2[idx] = compute_m2(&a_candidate, &m1, session_key);
                idx += 1;
            }
        }

        Ok(Some(Self {
            a_pub,
            m1,
            k_minimal,
            k_padded,
            expected_m2,
        }))
    }

    /// Returns the client ephemeral public key `A` as exactly [`SRP_N_LEN`] big-endian
    /// bytes, left zero-padded (RFC 5054 Section 2.1 `PAD()`).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        pad_n(&self.a_pub).to_vec()
    }

    pub fn client_proof(&self) -> &[u8; 64] {
        &self.m1
    }

    /// Verifies the accessory's `M2` proof in constant time and returns the shared session key `K`.
    ///
    /// `M2 = H(A | M1 | K)` is checked against all four `A` encoding x `K` encoding
    /// combinations; the `K` of the matching combination is returned so the caller derives
    /// the Pair-Setup encryption keys from the same session key the accessory used.
    pub fn verify_server_proof(&self, server_proof: &[u8]) -> Result<[u8; 64], CryptoError> {
        if server_proof.len() != 64 {
            return Err(CryptoError::SrpProofMismatch);
        }
        let session_keys = [self.k_minimal, self.k_padded];
        let mut matched_any = 0u8;
        let mut selected_key = [0u8; 64];
        for (idx, candidate) in self.expected_m2.iter().enumerate() {
            let eq = candidate.ct_eq(server_proof).unwrap_u8();
            let mask = eq.wrapping_neg();
            let key = &session_keys[idx % 2];
            for (dst, src) in selected_key.iter_mut().zip(key.iter()) {
                *dst |= src & mask;
            }
            matched_any |= eq;
        }
        if matched_any == 0 {
            return Err(CryptoError::SrpProofMismatch);
        }
        Ok(selected_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HAP R2 Section 4.7.2 / 5.5.2 SRP test vectors (SHA-512, 3072-bit group).
    const VECTOR_USERNAME: &[u8] = b"alice";
    const VECTOR_PASSWORD: &str = "password123";
    const VECTOR_SALT: [u8; 16] = [
        0xBE, 0xB2, 0x53, 0x79, 0xD1, 0xA8, 0x58, 0x1E, 0xB5, 0xA7, 0x27, 0x67, 0x3A, 0x24, 0x41,
        0xEE,
    ];
    const VECTOR_A_PRIV: [u8; 32] = [
        0x60, 0x97, 0x55, 0x27, 0x03, 0x5C, 0xF2, 0xAD, 0x19, 0x89, 0x80, 0x6F, 0x04, 0x07, 0x21,
        0x0B, 0xC8, 0x1E, 0xDC, 0x04, 0xE2, 0x76, 0x2A, 0x56, 0xAF, 0xD5, 0x29, 0xDD, 0xDA, 0x2D,
        0x43, 0x93,
    ];
    const VECTOR_B_PRIV: [u8; 32] = [
        0xE4, 0x87, 0xCB, 0x59, 0xD3, 0x1A, 0xC5, 0x50, 0x47, 0x1E, 0x81, 0xF0, 0x0F, 0x69, 0x28,
        0xE0, 0x1D, 0xDA, 0x08, 0xE9, 0x74, 0xA0, 0x04, 0xF4, 0x9E, 0x61, 0xF5, 0xD1, 0x05, 0x28,
        0x4D, 0x20,
    ];
    const VECTOR_A_PUB_HEX: &str =
        "FAB6F5D2615D1E323512E7991CC37443F487DA604CA8C9230FCB04E541DCE628\
0B27CA4680B0374F179DC3BDC7553FE62459798C701AD864A91390A28C93B644\
ADBF9C00745B942B79F9012A21B9B78782319D83A1F8362866FBD6F46BFC0DDB\
2E1AB6E4B45A9906B82E37F05D6F97F6A3EB6E182079759C4F6847837B62321A\
C1B4FA68641FCB4BB98DD697A0C73641385F4BAB25B793584CC39FC8D48D4BD8\
67A9A3C10F8EA12170268E34FE3BBE6FF89998D60DA2F3E4283CBEC1393D52AF\
724A57230C604E9FBCE583D7613E6BFFD67596AD121A8707EEC4694495703368\
6A155F644D5C5863B48F61BDBF19A53EAB6DAD0A186B8C152E5F5D8CAD4B0EF8\
AA4EA5008834C3CD342E5E0F167AD04592CD8BD279639398EF9E114DFAAAB919\
E14E850989224DDD98576D79385D2210902E9F9B1F2D86CFA47EE244635465F7\
1058421A0184BE51DD10CC9D079E6F1604E7AA9B7CF7883C7D4CE12B06EBE160\
81E23F27A231D18432D7D1BB55C28AE21FFCF005F57528D15A88881BB3BBB7FE";
    const VECTOR_B_PUB_HEX: &str =
        "40F57088A482D4C7733384FE0D301FDDCA9080AD7D4F6FDF09A01006C3CB6D56\
2E41639AE8FA21DE3B5DBA7585B275589BDB279863C562807B2B99083CD1429C\
DBE89E25BFBD7E3CAD3173B2E3C5A0B174DA6D5391E6A06E465F037A40062548\
39A56BF76DA84B1C94E0AE208576156FE5C140A4BA4FFC9E38C3B07B88845FC6\
F7DDDA93381FE0CA6084C4CD2D336E5451C464CCB6EC65E7D16E548A273E8262\
84AF2559B6264274215960FFF47BDD63D3AFF064D6137AF769661C9D4FEE4738\
2603C88EAA0980581D07758461B777E4356DDA5835198B51FEEA308D70F75450\
B71675C08C7D8302FD7539DD1FF2A11CB4258AA70D234436AA42B6A0615F3F91\
5D55CC3B966B2716B36E4D1A06CE5E5D2EA3BEE5A1270E8751DA45B60B997B0F\
FDB0F9962FEE4F03BEE780BA0A845B1D9271421783AE6601A61EA2E342E4F2E8\
BC935A409EAD19F221BD1B74E2964DD19FC845F60EFC09338B60B6B256D8CAC8\
89CCA306CC370A0B18C8B886E95DA0AF5235FEF4393020D2B7F3056904759042";
    const VECTOR_VERIFIER_HEX: &str =
        "9B5E061701EA7AEB39CF6E3519655A853CF94C75CAF2555EF1FAF759BB79CB47\
7014E04A88D68FFC05323891D4C205B8DE81C2F203D8FAD1B24D2C109737F1BE\
BBD71F912447C4A03C26B9FAD8EDB3E780778E302529ED1EE138CCFC36D4BA31\
3CC48B14EA8C22A0186B222E655F2DF5603FD75DF76B3B08FF8950069ADD03A7\
54EE4AE88587CCE1BFDE36794DBAE4592B7B904F442B041CB17AEBAD1E3AEBE3\
CBE99DE65F4BB1FA00B0E7AF06863DB53B02254EC66E781E3B62A8212C86BEB0\
D50B5BA6D0B478D8C4E9BBCEC21765326FBD14058D2BBDE2C33045F03873E539\
48D78B794F0790E48C36AED6E880F557427B2FC06DB5E1E2E1D7E661AC482D18\
E528D7295EF7437295FF1A72D402771713F16876DD050AE5B7AD53CCB90855C9\
3956648358ADFD966422F52498732D68D1D7FBEF10D78034AB8DCB6F0FCF885C\
C2B2EA2C3E6AC86609EA058A9DA8CC63531DC915414DF568B09482DDAC1954DE\
C7EB714F6FF7D44CD5B86F6BD115810930637C01D0F6013BC9740FA2C633BA89";
    const VECTOR_U_HEX: &str = "03AE5F3C3FA9EFF1A50D7DBB8D2F60A1EA66EA712D50AE976EE34641A1CD0E51\
C4683DA383E8595D6CB56A15D5FBC7543E07FBDDD316217E01A391A18EF06DFF";
    const VECTOR_K_HEX: &str = "5CBC219DB052138EE1148C71CD4498963D682549CE91CA24F098468F06015BEB\
6AF245C2093F98C3651BCA83AB8CAB2B580BBF02184FEFDF26142F73DF95AC50";

    fn hex_to_big(hex: &str) -> BigUint {
        BigUint::parse_bytes(hex.as_bytes(), 16).expect("valid hex vector")
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
            .collect()
    }

    /// Right-aligns a small ephemeral secret in a 32-byte big-endian buffer.
    fn secret_to_bytes32(secret: &BigUint) -> [u8; 32] {
        let raw = secret.to_bytes_be();
        assert!(raw.len() <= 32, "test secret must fit in 32 bytes");
        let mut out = [0u8; 32];
        out[32 - raw.len()..].copy_from_slice(&raw);
        out
    }

    /// Searches for a small ephemeral secret whose public value has a zero top byte, i.e.
    /// whose `PAD()` encoding is one byte longer than its canonical encoding.
    fn find_leading_zero_secret(g: &BigUint, n: &BigUint, add: &BigUint) -> BigUint {
        for i in 1u32..200_000 {
            let secret = BigUint::from(i);
            let public = (add + g.modpow(&secret, n)) % n;
            if pad_n(&public)[0] == 0 {
                return secret;
            }
        }
        panic!("no leading-zero public value found within the search bound");
    }

    #[test]
    fn rfc5054_modulus_is_3072_bits() {
        let n = srp_modulus();
        assert_eq!(n.bits(), 3072);
        assert_eq!(n.to_bytes_be().len(), SRP_N_LEN);
    }

    /// Cross-checks the whole derivation against the published HAP R2 SRP test vectors:
    /// `k = H(N | PAD(g))`, `x`, `v`, `B`, `u = H(PAD(A) | PAD(B))`, `S` and `K = H(S)`.
    #[test]
    fn hap_r2_srp_test_vectors_match() {
        let n = srp_modulus();
        let g = srp_generator();
        let a_pub = hex_to_big(VECTOR_A_PUB_HEX);
        let b_pub = hex_to_big(VECTOR_B_PUB_HEX);
        let verifier = hex_to_big(VECTOR_VERIFIER_HEX);

        // v = g^x % N with x = H(s | H(I | ":" | P)).
        let x = compute_x(&VECTOR_SALT, VECTOR_USERNAME, VECTOR_PASSWORD.as_bytes());
        assert_eq!(g.modpow(&x, &n), verifier);

        let server =
            SrpServer::with_ephemeral(VECTOR_PASSWORD, VECTOR_SALT, VECTOR_B_PRIV, VECTOR_USERNAME)
                .expect("vector b produces a valid B");
        assert_eq!(server.b_pub, b_pub);
        assert_eq!(BigUint::from_bytes_be(&server.verifier_padded), verifier);
        assert_eq!(pad_n(&server.b_pub).to_vec(), server.public_key_bytes());

        let u = compute_u(&a_pub, &b_pub);
        assert_eq!(u.to_bytes_be(), hex_to_bytes(VECTOR_U_HEX));

        let (s, k_minimal, k_padded) = server.premaster_and_session_keys(&a_pub, &u);
        let expected_k = hex_to_bytes(VECTOR_K_HEX);
        // The vector's S has a non-zero top byte, so both encodings of S coincide here.
        assert_eq!(s.to_bytes_be().len(), SRP_N_LEN);
        assert_eq!(k_minimal.to_vec(), expected_k);
        assert_eq!(k_padded.to_vec(), expected_k);

        // A = g^a and the client's premaster secret must agree with the server's.
        assert_eq!(g.modpow(&BigUint::from_bytes_be(&VECTOR_A_PRIV), &n), a_pub);
        let k = compute_k(&n, &g);
        let kgx = (&k * g.modpow(&x, &n)) % &n;
        let base = (&b_pub + &n - kgx) % &n;
        let exp = BigUint::from_bytes_be(&VECTOR_A_PRIV) + (&u * &x);
        assert_eq!(base.modpow(&exp, &n), s);
    }

    #[test]
    fn public_keys_are_always_padded_to_srp_n_len() {
        let server = SrpServer::start("111-22-333");
        assert_eq!(server.public_key_bytes().len(), SRP_N_LEN);

        let client = SrpClient::respond("111-22-333", server.salt(), &server.public_key_bytes())
            .expect("client respond");
        assert_eq!(client.public_key_bytes().len(), SRP_N_LEN);
    }

    #[test]
    fn srp6a_server_and_client_converge_on_same_session_key() {
        let setup_code = "111-22-333";
        let server = SrpServer::start(setup_code);
        let client = SrpClient::respond(setup_code, server.salt(), &server.public_key_bytes())
            .expect("client respond");

        let server_res = server
            .verify_client(&client.public_key_bytes(), client.client_proof())
            .expect("server verify");
        let client_key = client
            .verify_server_proof(&server_res.server_proof)
            .expect("client verify M2");

        assert_eq!(client_key, server_res.session_key);
    }

    /// Both `A` and `B` have a zero top byte, so the unpadded and `PAD()` encodings differ
    /// in length and would hash to different proofs.
    #[test]
    fn handshake_with_leading_zero_public_values() {
        let n = srp_modulus();
        let g = srp_generator();
        let setup_code = "424-24-242";
        let salt = [0x5Au8; 16];

        // B = (k*v + g^b) mod N with a zero top byte.
        let k = compute_k(&n, &g);
        let x = compute_x(&salt, HAP_SRP_USERNAME, setup_code.as_bytes());
        let kv = (&k * g.modpow(&x, &n)) % &n;
        let b_secret = find_leading_zero_secret(&g, &n, &kv);
        let server = SrpServer::with_ephemeral(
            setup_code,
            salt,
            secret_to_bytes32(&b_secret),
            HAP_SRP_USERNAME,
        )
        .expect("leading-zero B is a valid challenge");

        // A = g^a mod N with a zero top byte.
        let a_secret = find_leading_zero_secret(&g, &n, &BigUint::ZERO);
        let client = SrpClient::with_private_key(
            setup_code,
            &salt,
            &server.public_key_bytes(),
            secret_to_bytes32(&a_secret),
            SrpEncodings::PADDED,
        )
        .expect("client state")
        .expect("leading-zero A is acceptable");

        let b_wire = server.public_key_bytes();
        let a_wire = client.public_key_bytes();
        assert_eq!(b_wire.len(), SRP_N_LEN);
        assert_eq!(a_wire.len(), SRP_N_LEN);
        assert_eq!(
            b_wire[0], 0x00,
            "B must carry a leading zero byte on the wire"
        );
        assert_eq!(
            a_wire[0], 0x00,
            "A must carry a leading zero byte on the wire"
        );
        // The canonical encodings are strictly shorter, proving the two encodings differ.
        assert!(BigUint::from_bytes_be(&a_wire).to_bytes_be().len() < SRP_N_LEN);
        assert!(BigUint::from_bytes_be(&b_wire).to_bytes_be().len() < SRP_N_LEN);

        let server_res = server
            .verify_client(&a_wire, client.client_proof())
            .expect("server verify with padded A");
        let client_key = client
            .verify_server_proof(&server_res.server_proof)
            .expect("client verify M2");
        assert_eq!(client_key, server_res.session_key);

        // The unpadded encodings of the very same values are accepted too.
        let a_minimal = BigUint::from_bytes_be(&a_wire).to_bytes_be();
        let server_res_min = server
            .verify_client(&a_minimal, client.client_proof())
            .expect("server verify with unpadded A");
        assert_eq!(server_res_min.session_key, server_res.session_key);
        assert_eq!(server_res_min.server_proof, server_res.server_proof);
    }

    /// Whatever encoding combination a controller uses for `A`, `B` and `S`, the accessory
    /// accepts the proof and answers with a matching `M2`.
    #[test]
    fn server_accepts_every_encoding_variant() {
        let setup_code = "313-37-313";
        for encodings in SrpEncodings::ALL {
            let server = SrpServer::start(setup_code);
            let client = SrpClient::respond_with_encodings(
                setup_code,
                server.salt(),
                &server.public_key_bytes(),
                encodings,
            )
            .expect("client respond");

            let server_res = server
                .verify_client(&client.public_key_bytes(), client.client_proof())
                .unwrap_or_else(|err| panic!("server rejected {encodings:?}: {err}"));
            let client_key = client
                .verify_server_proof(&server_res.server_proof)
                .unwrap_or_else(|err| panic!("client rejected M2 for {encodings:?}: {err}"));
            assert_eq!(client_key, server_res.session_key, "encoding {encodings:?}");
        }
    }

    /// Mixed encodings across the two peers: the controller hashes padded `A`/`B` while a
    /// second controller hashes unpadded `A`/`B` for the same accessory challenge.
    #[test]
    fn padded_and_unpadded_peers_interoperate() {
        let setup_code = "555-55-555";
        let server = SrpServer::start(setup_code);
        let b_wire = server.public_key_bytes();
        let b_minimal = BigUint::from_bytes_be(&b_wire).to_bytes_be();

        for (peer_encodings, peer_b) in [
            (SrpEncodings::PADDED, b_wire.clone()),
            (SrpEncodings::MINIMAL, b_minimal.clone()),
        ] {
            let client = SrpClient::respond_with_encodings(
                setup_code,
                server.salt(),
                &peer_b,
                peer_encodings,
            )
            .expect("client respond");
            let server_res = server
                .verify_client(&client.public_key_bytes(), client.client_proof())
                .expect("server verify");
            let client_key = client
                .verify_server_proof(&server_res.server_proof)
                .expect("client verify M2");
            assert_eq!(client_key, server_res.session_key);
        }
    }

    #[test]
    fn srp6a_rejects_wrong_setup_code() {
        let server = SrpServer::start("111-22-333");
        let client = SrpClient::respond("999-88-777", server.salt(), &server.public_key_bytes())
            .expect("client respond");

        let err = server
            .verify_client(&client.public_key_bytes(), client.client_proof())
            .err()
            .expect("must fail with wrong setup code");
        assert_eq!(err, CryptoError::SrpProofMismatch);
    }

    #[test]
    fn rejects_malformed_public_keys() {
        let setup_code = "111-22-333";
        let server = SrpServer::start(setup_code);
        let client = SrpClient::respond(setup_code, server.salt(), &server.public_key_bytes())
            .expect("client respond");
        let a_wire = client.public_key_bytes();
        let proof = client.client_proof();

        // Over-long: longer than SRP_N_LEN.
        let mut over_long = vec![0u8; SRP_N_LEN + 1];
        over_long[1..].copy_from_slice(&a_wire);
        assert_eq!(
            server.verify_client(&over_long, proof).err(),
            Some(CryptoError::InvalidSrpPublicKeyLength { len: SRP_N_LEN + 1 })
        );

        // Empty.
        assert_eq!(
            server.verify_client(&[], proof).err(),
            Some(CryptoError::InvalidSrpPublicKeyLength { len: 0 })
        );

        // Truncated PAD() encoding: shorter than SRP_N_LEN but still carrying a leading zero.
        let mut truncated = vec![0u8; SRP_N_LEN - 1];
        truncated[1..].copy_from_slice(&a_wire[2..]);
        assert_eq!(
            server.verify_client(&truncated, proof).err(),
            Some(CryptoError::InvalidSrpPublicKeyLength { len: SRP_N_LEN - 1 })
        );

        // Truncated prefix of a real A: parses as a different value, so the proof fails.
        assert!(server.verify_client(&a_wire[..16], proof).is_err());

        // A == 0 and A % N == 0.
        assert_eq!(
            server.verify_client(&[0u8; SRP_N_LEN], proof).err(),
            Some(CryptoError::InvalidSrpPublicKey)
        );
        let n_bytes = pad_n(&srp_modulus());
        assert_eq!(
            server.verify_client(&n_bytes, proof).err(),
            Some(CryptoError::InvalidSrpPublicKey)
        );
        // A value just above N is out of range as well.
        let n_plus_one = pad_n(&(srp_modulus() + 1u32));
        assert_eq!(
            server.verify_client(&n_plus_one, proof).err(),
            Some(CryptoError::InvalidSrpPublicKey)
        );
        // A multiple of N does not fit in SRP_N_LEN bytes, so it is rejected as over-long.
        let twice_n = (srp_modulus() * 2u32).to_bytes_be();
        assert_eq!(
            server.verify_client(&twice_n, proof).err(),
            Some(CryptoError::InvalidSrpPublicKeyLength { len: SRP_N_LEN + 1 })
        );

        // Proof of the wrong length.
        assert_eq!(
            server.verify_client(&a_wire, &proof[..63]).err(),
            Some(CryptoError::SrpProofMismatch)
        );

        // The client applies the same rules to B.
        assert_eq!(
            SrpClient::respond(setup_code, server.salt(), &over_long).err(),
            Some(CryptoError::InvalidSrpPublicKeyLength { len: SRP_N_LEN + 1 })
        );
        assert_eq!(
            SrpClient::respond(setup_code, server.salt(), &[0u8; SRP_N_LEN]).err(),
            Some(CryptoError::InvalidSrpPublicKey)
        );
        assert_eq!(
            SrpClient::respond(setup_code, server.salt(), &truncated).err(),
            Some(CryptoError::InvalidSrpPublicKeyLength { len: SRP_N_LEN - 1 })
        );
    }

    #[test]
    fn chacha20_poly1305_roundtrip_and_tamper_detection() {
        let key = [0x11u8; 32];
        let nonce = hap_counter_nonce(42);
        let aad = 5u16.to_le_bytes();
        let ct = chacha20_encrypt(&key, &nonce, &aad, b"hello").unwrap();
        let pt = chacha20_decrypt(&key, &nonce, &aad, &ct).unwrap();
        assert_eq!(pt, b"hello");

        let mut tampered = ct.clone();
        tampered[0] ^= 0xFF;
        assert_eq!(
            chacha20_decrypt(&key, &nonce, &aad, &tampered),
            Err(CryptoError::AeadDecryptFailed)
        );
    }
}
