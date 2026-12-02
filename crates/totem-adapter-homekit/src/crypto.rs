//! Clean-room HAP-IP cryptographic primitives:
//! - RFC 5054 3072-bit SRP-6a with SHA-512 (HAP R2 Section 4.7.2, generator g = 5)
//! - HKDF-SHA512 key derivation
//! - IETF ChaCha20-Poly1305 AEAD with HAP 12-byte nonces (4 zero bytes + 8-byte label or LE u64)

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

/// HAP SRP username fixed by HAP R2 Section 4.7.2.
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
    #[error("invalid SRP public key (zero modulo N)")]
    InvalidSrpPublicKey,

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

/// Pads a big-endian integer representation on the left with zero bytes to `SRP_N_LEN` (384 bytes).
fn pad_n(v: &BigUint) -> [u8; SRP_N_LEN] {
    let raw = v.to_bytes_be();
    let mut padded = [0u8; SRP_N_LEN];
    let len = raw.len().min(SRP_N_LEN);
    padded[SRP_N_LEN - len..].copy_from_slice(&raw[raw.len() - len..]);
    padded
}

/// Computes `k = H(N || PAD(g))` per RFC 5054 / HAP R2.
fn compute_k(n: &BigUint, g: &BigUint) -> BigUint {
    let n_bytes = pad_n(n);
    let g_padded = pad_n(g);
    let digest = sha512(&[&n_bytes, &g_padded]);
    BigUint::from_bytes_be(&digest)
}

/// Computes `x = H(salt || H(username || ":" || password))`.
fn compute_x(salt: &[u8], username: &[u8], password: &[u8]) -> BigUint {
    let inner = sha512(&[username, b":", password]);
    let digest = sha512(&[salt, &inner]);
    BigUint::from_bytes_be(&digest)
}

/// Computes `u = H(PAD(A) || PAD(B))`.
fn compute_u(a_pub: &BigUint, b_pub: &BigUint) -> BigUint {
    let a_pad = pad_n(a_pub);
    let b_pad = pad_n(b_pub);
    let digest = sha512(&[&a_pad, &b_pad]);
    BigUint::from_bytes_be(&digest)
}

/// Computes `M1 = H((H(N) XOR H(g)) || H(I) || salt || A || B || K)`.
fn compute_m1(
    n: &BigUint,
    g: &BigUint,
    username: &[u8],
    salt: &[u8],
    a_pub: &BigUint,
    b_pub: &BigUint,
    session_key: &[u8; 64],
) -> [u8; 64] {
    let h_n = sha512(&[&n.to_bytes_be()]);
    let h_g = sha512(&[&g.to_bytes_be()]);
    let mut h_xor = [0u8; 64];
    for i in 0..64 {
        h_xor[i] = h_n[i] ^ h_g[i];
    }
    let h_i = sha512(&[username]);
    let a_bytes = a_pub.to_bytes_be();
    let b_bytes = b_pub.to_bytes_be();
    sha512(&[&h_xor, &h_i, salt, &a_bytes, &b_bytes, session_key])
}

/// Computes `M2 = H(A || M1 || K)`.
fn compute_m2(a_pub: &BigUint, m1: &[u8; 64], session_key: &[u8; 64]) -> [u8; 64] {
    let a_bytes = a_pub.to_bytes_be();
    sha512(&[&a_bytes, m1, session_key])
}

/// Server-side SRP-6a handshake state for HAP Pair-Setup (M1..M4).
pub struct SrpServer {
    n: BigUint,
    g: BigUint,
    salt: [u8; 16],
    verifier: BigUint,
    b_priv: BigUint,
    b_pub: BigUint,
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

        let n = srp_modulus();
        let g = srp_generator();
        let k = compute_k(&n, &g);
        let x = compute_x(&salt, HAP_SRP_USERNAME, setup_code.as_bytes());
        let verifier = g.modpow(&x, &n);

        // Generate non-zero ephemeral private key `b` such that B % N != 0.
        let (b_priv, b_pub) = loop {
            let mut b_bytes = [0u8; 32];
            rng.fill_bytes(&mut b_bytes);
            let b_priv = BigUint::from_bytes_be(&b_bytes);
            if b_priv == BigUint::ZERO {
                continue;
            }
            let kv = (&k * &verifier) % &n;
            let gb = g.modpow(&b_priv, &n);
            let b_pub = (kv + gb) % &n;
            if b_pub != BigUint::ZERO {
                break (b_priv, b_pub);
            }
        };

        Self {
            n,
            g,
            salt,
            verifier,
            b_priv,
            b_pub,
        }
    }

    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// Returns the server ephemeral public key `B` as big-endian bytes.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.b_pub.to_bytes_be()
    }

    /// Processes client's public key `A` and proof `M1`, returning `(K, M2)` if valid.
    pub fn verify_client(
        &self,
        client_public_key: &[u8],
        client_proof: &[u8],
    ) -> Result<SrpServerProof, CryptoError> {
        let a_pub = BigUint::from_bytes_be(client_public_key);
        if &a_pub % &self.n == BigUint::ZERO {
            return Err(CryptoError::InvalidSrpPublicKey);
        }

        let u = compute_u(&a_pub, &self.b_pub);
        if u == BigUint::ZERO {
            return Err(CryptoError::InvalidSrpScrambler);
        }

        // S = (A * v^u)^b mod N
        let vu = self.verifier.modpow(&u, &self.n);
        let base = (&a_pub * vu) % &self.n;
        let s = base.modpow(&self.b_priv, &self.n);
        let session_key = sha512(&[&s.to_bytes_be()]);

        let expected_m1 = compute_m1(
            &self.n,
            &self.g,
            HAP_SRP_USERNAME,
            &self.salt,
            &a_pub,
            &self.b_pub,
            &session_key,
        );

        if client_proof.len() != 64 || expected_m1.ct_eq(client_proof).unwrap_u8() != 1 {
            return Err(CryptoError::SrpProofMismatch);
        }

        let server_proof = compute_m2(&a_pub, &expected_m1, &session_key);
        Ok(SrpServerProof {
            session_key,
            server_proof,
        })
    }
}

/// Client-side SRP-6a implementation (used by our simulated Apple Home controller client).
pub struct SrpClient {
    a_pub: BigUint,
    m1: [u8; 64],
    expected_m2: [u8; 64],
    session_key: [u8; 64],
}

impl SrpClient {
    /// Processes the accessory's `salt` and `B`, generating `(A, M1)` and deriving `K`.
    pub fn respond(
        setup_code: &str,
        salt: &[u8],
        server_public_key: &[u8],
    ) -> Result<Self, CryptoError> {
        let n = srp_modulus();
        let g = srp_generator();
        let b_pub = BigUint::from_bytes_be(server_public_key);
        if &b_pub % &n == BigUint::ZERO {
            return Err(CryptoError::InvalidSrpPublicKey);
        }

        let mut rng = rand_core::OsRng;
        let (a_priv, a_pub) = loop {
            let mut a_bytes = [0u8; 32];
            rng.fill_bytes(&mut a_bytes);
            let a_priv = BigUint::from_bytes_be(&a_bytes);
            if a_priv == BigUint::ZERO {
                continue;
            }
            let a_pub = g.modpow(&a_priv, &n);
            if a_pub != BigUint::ZERO {
                break (a_priv, a_pub);
            }
        };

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
        let session_key = sha512(&[&s.to_bytes_be()]);

        let m1 = compute_m1(
            &n,
            &g,
            HAP_SRP_USERNAME,
            salt,
            &a_pub,
            &b_pub,
            &session_key,
        );
        let expected_m2 = compute_m2(&a_pub, &m1, &session_key);

        Ok(Self {
            a_pub,
            m1,
            expected_m2,
            session_key,
        })
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.a_pub.to_bytes_be()
    }

    pub fn client_proof(&self) -> &[u8; 64] {
        &self.m1
    }

    /// Verifies the accessory's `M2` proof in constant time and returns the shared session key `K`.
    pub fn verify_server_proof(&self, server_proof: &[u8]) -> Result<[u8; 64], CryptoError> {
        if server_proof.len() != 64 || self.expected_m2.ct_eq(server_proof).unwrap_u8() != 1 {
            return Err(CryptoError::SrpProofMismatch);
        }
        Ok(self.session_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5054_modulus_is_3072_bits() {
        let n = srp_modulus();
        assert_eq!(n.bits(), 3072);
        assert_eq!(n.to_bytes_be().len(), SRP_N_LEN);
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
