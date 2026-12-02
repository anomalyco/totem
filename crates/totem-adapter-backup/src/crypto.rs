//! Cryptographic primitives for `totem-adapter-backup`.
//!
//! Argon2id (RFC 9106) key derivation with a fresh random salt per archive, ChaCha20-Poly1305
//! (RFC 8439) AEAD with a fresh random nonce per archive, and SHA-256 (FIPS 180-4) digests for
//! the per-file manifest. All code is original; only the published specifications were used.
//!
//! Key material is returned in [`zeroize::Zeroizing`] wrappers so derived keys and decrypted
//! plaintext are wiped on drop. No secret is ever logged or placed in an error message.
//!
//! Randomness is read from the operating system CSPRNG and every failure is reported to the caller
//! as a typed [`crate::error::BackupError`]: this crate never aborts or exits the host process, so
//! a failing CSPRNG cannot take down the other adapters sharing the daemon.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{BackupError, BackupResult};

/// Length in bytes of the per-archive Argon2id salt.
pub const SALT_LEN: usize = 32;

/// Length in bytes of the per-archive ChaCha20-Poly1305 nonce (96 bits).
pub const NONCE_LEN: usize = 12;

/// Length in bytes of a derived archive key.
pub const KEY_LEN: usize = 32;

/// Minimum accepted passphrase length in bytes.
pub const MIN_PASSPHRASE_LEN: usize = 12;

/// Maximum accepted passphrase length in bytes (bounds key-derivation work on hostile input).
pub const MAX_PASSPHRASE_LEN: usize = 1024;

/// Minimum accepted Argon2id memory cost in KiB when *opening* an archive.
///
/// This is the widest bound: an archive written by an older build (or by a deliberately cheap
/// profile) must still be openable. Creating an archive is held to the much higher
/// [`MIN_CREATION_MEMORY_KIB`] floor by [`KdfParams::validate_for_creation`].
pub const MIN_MEMORY_KIB: u32 = 1024;

/// Maximum accepted Argon2id memory cost in KiB.
pub const MAX_MEMORY_KIB: u32 = 262_144;

/// Minimum accepted Argon2id iteration count when *opening* an archive.
///
/// See [`MIN_MEMORY_KIB`] for why the opening floor is lower than the creation floor.
pub const MIN_ITERATIONS: u32 = 1;

/// Maximum accepted Argon2id iteration count.
pub const MAX_ITERATIONS: u32 = 16;

/// Minimum Argon2id memory cost in KiB required to *create* an archive.
///
/// This is the OWASP Argon2id baseline (19 MiB) that [`KdfParams::default`] uses. A production
/// archive is never written below it, so a misconfiguration cannot silently produce archives whose
/// passphrase is far cheaper to attack offline.
pub const MIN_CREATION_MEMORY_KIB: u32 = 19_456;

/// Minimum Argon2id iteration count required to *create* an archive.
pub const MIN_CREATION_ITERATIONS: u32 = 2;

/// Minimum accepted Argon2id lane (parallelism) count.
pub const MIN_PARALLELISM: u32 = 1;

/// Maximum accepted Argon2id lane (parallelism) count.
pub const MAX_PARALLELISM: u32 = 8;

/// Length in bytes of the Poly1305 authentication tag appended to every sealed payload.
const TAG_LEN: usize = 16;

/// Number of attempts made to read from the operating system CSPRNG before giving up.
///
/// A persistent failure is a hard, fail-closed stop for the operation that needed the bytes: an
/// archive key must never be derived from predictable bytes, and the alternative — returning weak
/// "randomness" — would silently destroy the confidentiality of every archive written afterwards.
/// The failure is reported to the caller as a typed error; this crate never terminates the host
/// process, because it runs inside a supervised daemon alongside every other adapter.
const CSPRNG_ATTEMPTS: u32 = 3;

/// Argon2id key-derivation parameters recorded in every archive header.
///
/// Two different bounds apply:
///
/// - [`KdfParams::validate`] is the wide bound used when **opening** an archive. It exists so a
///   hostile header can never ask for unbounded work, and so an archive written with other
///   parameters still opens.
/// - [`KdfParams::validate_for_creation`] additionally enforces the production floor
///   ([`MIN_CREATION_MEMORY_KIB`] memory and [`MIN_CREATION_ITERATIONS`] iterations) and is what
///   archive creation calls. An archive is therefore never *written* with key-derivation
///   parameters that are cheaper than the OWASP baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Iteration (time) cost.
    pub iterations: u32,
    /// Number of lanes (parallelism).
    pub parallelism: u32,
}

impl Default for KdfParams {
    /// Returns the OWASP Argon2id baseline: 19 456 KiB, 2 iterations, 1 lane.
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    /// Validates that every parameter lies within the bounds accepted when **opening** an
    /// archive.
    ///
    /// The floor here is deliberately wide ([`MIN_MEMORY_KIB`], [`MIN_ITERATIONS`]) so an archive
    /// written with other parameters still opens and so a hostile header can never ask for
    /// unbounded work. It is *not* a safe floor for writing a new archive: use
    /// [`KdfParams::validate_for_creation`] for that.
    ///
    /// Returns [`crate::error::BackupError::KdfParams`] describing the first violation.
    pub fn validate(&self) -> BackupResult<()> {
        if self.memory_kib < MIN_MEMORY_KIB || self.memory_kib > MAX_MEMORY_KIB {
            return Err(BackupError::KdfParams(format!(
                "memory cost {} KiB is outside the accepted range {MIN_MEMORY_KIB}..={MAX_MEMORY_KIB} KiB",
                self.memory_kib
            )));
        }
        if self.iterations < MIN_ITERATIONS || self.iterations > MAX_ITERATIONS {
            return Err(BackupError::KdfParams(format!(
                "iteration count {} is outside the accepted range {MIN_ITERATIONS}..={MAX_ITERATIONS}",
                self.iterations
            )));
        }
        if self.parallelism < MIN_PARALLELISM || self.parallelism > MAX_PARALLELISM {
            return Err(BackupError::KdfParams(format!(
                "parallelism {} is outside the accepted range {MIN_PARALLELISM}..={MAX_PARALLELISM}",
                self.parallelism
            )));
        }
        // Argon2 additionally requires at least eight 1 KiB blocks per lane. The bounds above
        // already imply it; the check keeps the invariant explicit if the constants ever move.
        let memory_floor_for_lanes = self.parallelism.saturating_mul(8);
        if self.memory_kib < memory_floor_for_lanes {
            return Err(BackupError::KdfParams(format!(
                "memory cost {} KiB is below the {memory_floor_for_lanes} KiB required for {} lanes",
                self.memory_kib, self.parallelism
            )));
        }
        Ok(())
    }

    /// Validates that every parameter is acceptable for **creating** an archive.
    ///
    /// On top of everything [`KdfParams::validate`] checks, this enforces the production floor:
    /// at least [`MIN_CREATION_MEMORY_KIB`] KiB of memory and at least
    /// [`MIN_CREATION_ITERATIONS`] iterations, with the same parallelism bounds. Archive creation
    /// calls this instead of [`KdfParams::validate`], so a configuration that would make the
    /// passphrase cheap to attack offline fails closed with
    /// [`crate::error::BackupError::KdfParams`] instead of producing a weak archive.
    ///
    /// An archive that was already written with cheaper parameters still opens, because
    /// [`KdfParams::validate`] remains the bound used when opening.
    pub fn validate_for_creation(&self) -> BackupResult<()> {
        self.validate()?;
        if self.memory_kib < MIN_CREATION_MEMORY_KIB {
            return Err(BackupError::KdfParams(format!(
                "memory cost {} KiB is below the {MIN_CREATION_MEMORY_KIB} KiB required to create an archive",
                self.memory_kib
            )));
        }
        if self.iterations < MIN_CREATION_ITERATIONS {
            return Err(BackupError::KdfParams(format!(
                "iteration count {} is below the {MIN_CREATION_ITERATIONS} required to create an archive",
                self.iterations
            )));
        }
        Ok(())
    }

    /// Returns the cheapest accepted parameter set (1024 KiB, 1 iteration, 1 lane).
    ///
    /// **Test profile only, and only for key derivation and decryption tests.** It exists so unit
    /// tests can derive a key or open a hand-built archive quickly. It must never be used to
    /// create an archive: [`KdfParams::validate_for_creation`] rejects it, and
    /// [`crate::archive::create_archive`] calls that check, so passing these parameters to archive
    /// creation fails closed with [`crate::error::BackupError::KdfParams`].
    pub fn fast_for_tests() -> Self {
        Self {
            memory_kib: MIN_MEMORY_KIB,
            iterations: MIN_ITERATIONS,
            parallelism: MIN_PARALLELISM,
        }
    }
}

/// Validates a passphrase against the passphrase policy.
///
/// Rejects passphrases shorter than [`MIN_PASSPHRASE_LEN`] or longer than
/// [`MAX_PASSPHRASE_LEN`] bytes, empty passphrases and passphrases consisting only of
/// whitespace, with [`crate::error::BackupError::WeakPassphrase`]. The passphrase is never echoed
/// in the error.
pub fn validate_passphrase(passphrase: &[u8]) -> BackupResult<()> {
    if passphrase.is_empty() {
        return Err(BackupError::WeakPassphrase(format!(
            "passphrase must not be empty; at least {MIN_PASSPHRASE_LEN} bytes are required"
        )));
    }
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(BackupError::WeakPassphrase(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} bytes"
        )));
    }
    if passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(BackupError::WeakPassphrase(format!(
            "passphrase must be at most {MAX_PASSPHRASE_LEN} bytes"
        )));
    }
    if is_whitespace_only(passphrase) {
        return Err(BackupError::WeakPassphrase(
            "passphrase must not consist only of whitespace".to_string(),
        ));
    }
    Ok(())
}

/// Returns `true` when every byte of `passphrase` is whitespace.
///
/// Unicode whitespace is honoured when the bytes are valid UTF-8; otherwise the ASCII
/// definition is used, which is the only one that can apply to arbitrary bytes.
fn is_whitespace_only(passphrase: &[u8]) -> bool {
    match std::str::from_utf8(passphrase) {
        Ok(text) => text.trim().is_empty(),
        Err(_) => passphrase.iter().all(|byte| byte.is_ascii_whitespace()),
    }
}

/// Derives a 32-byte archive key from `passphrase` and `salt` with Argon2id.
///
/// Validates the passphrase and the parameters first, requires `salt` to be exactly
/// [`SALT_LEN`] bytes, and returns the key in a [`Zeroizing`] wrapper.
pub fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> BackupResult<Zeroizing<[u8; KEY_LEN]>> {
    validate_passphrase(passphrase)?;
    params.validate()?;
    // Any salt that is not exactly SALT_LEN bytes is refused: shorter salts (including anything
    // under the 16-byte practical floor) would weaken the derivation, and longer ones would
    // silently change the derived key.
    if salt.len() != SALT_LEN {
        return Err(BackupError::KdfParams(format!(
            "salt must be exactly {SALT_LEN} bytes, got {}",
            salt.len()
        )));
    }

    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| {
        BackupError::KdfParams(format!("argon2id rejected the parameters: {err}"))
    })?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|err| {
            BackupError::KdfParams(format!("argon2id key derivation failed: {err}"))
        })?;
    Ok(key)
}

/// Returns a fresh random [`SALT_LEN`]-byte salt from the operating system CSPRNG.
///
/// Fails closed with [`crate::error::BackupError::Rejected`] when the operating system CSPRNG
/// keeps failing, so a caller never derives an archive key from predictable bytes and never
/// receives all-zero material. The error carries no key material.
pub fn random_salt() -> BackupResult<[u8; SALT_LEN]> {
    os_random::<SALT_LEN>()
}

/// Returns a fresh random [`NONCE_LEN`]-byte nonce from the operating system CSPRNG.
///
/// Fails closed with [`crate::error::BackupError::Rejected`] when the operating system CSPRNG
/// keeps failing, so a caller never seals an archive under a predictable nonce and never receives
/// all-zero material. The error carries no key material.
pub fn random_nonce() -> BackupResult<[u8; NONCE_LEN]> {
    os_random::<NONCE_LEN>()
}

/// Fills a `N`-byte buffer from the operating system CSPRNG, or reports a typed failure.
///
/// [`OsRng::fill_bytes`] panics when the operating system refuses to produce randomness, which
/// this crate must not do. Instead the call is retried [`CSPRNG_ATTEMPTS`] times and, if it still
/// fails — or hands back nothing but zero bytes, which no working CSPRNG does — the caller is told
/// so with [`crate::error::BackupError::Rejected`]. Continuing would mean deriving archive keys
/// from predictable bytes, so no buffer is ever returned in that case. The host process is left
/// running: an adapter must never take down the other adapters it shares a daemon with.
fn os_random<const N: usize>() -> BackupResult<[u8; N]> {
    let mut buf = [0u8; N];
    let mut rng = OsRng;
    let mut attempt: u32 = 0;
    loop {
        let filled = rng.try_fill_bytes(&mut buf);
        // A zero-filled buffer is treated exactly like a failure: it would be predictable material.
        let usable = filled.is_ok() && (N == 0 || buf.iter().any(|byte| *byte != 0));
        if usable {
            return Ok(buf);
        }
        attempt = attempt.saturating_add(1);
        if attempt >= CSPRNG_ATTEMPTS {
            match filled {
                Err(err) => tracing::error!(
                    error = %err,
                    "operating system CSPRNG failed; refusing to generate weak key material"
                ),
                Ok(()) => tracing::error!(
                    "operating system CSPRNG returned only zero bytes; refusing to generate weak key material"
                ),
            }
            return Err(BackupError::Rejected(format!(
                "the operating system CSPRNG failed after {CSPRNG_ATTEMPTS} attempts; refusing to generate weak key material"
            )));
        }
    }
}

/// Seals `plaintext` with ChaCha20-Poly1305 under `key` and `nonce`, binding `aad`.
///
/// `aad` is the exact container header prefix, so any header tampering fails authentication.
/// Returns the ciphertext with the 16-byte Poly1305 tag appended.
///
/// A sealing failure is reported as [`crate::error::BackupError::Rejected`]: it is a refusal to
/// encrypt, not a size verdict, and the message names neither the plaintext nor the key.
pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> BackupResult<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| BackupError::Rejected(format!("archive key must be {KEY_LEN} bytes")))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        // A single-shot seal only fails when the cipher refuses the input outright (for example a
        // message longer than it can process); the size guards in `guard` keep real archives far
        // below that. The message is deliberately generic: it must not describe the plaintext.
        .map_err(|_| {
            BackupError::Rejected(
                "ChaCha20-Poly1305 refused to seal the archive payload".to_string(),
            )
        })
}

/// Opens ChaCha20-Poly1305 `ciphertext` under `key` and `nonce`, verifying `aad`.
///
/// Any AEAD failure — wrong key, wrong nonce, tampered ciphertext, tampered associated data or a
/// truncated input — maps to [`crate::error::BackupError::AuthFailed`] with no further detail, so
/// nothing leaks about which check failed. Plaintext is returned in a [`Zeroizing`] wrapper.
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> BackupResult<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < TAG_LEN {
        // Shorter than the tag alone: structurally impossible to authenticate, and reported
        // exactly like every other authentication failure.
        return Err(BackupError::AuthFailed);
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| BackupError::AuthFailed)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| BackupError::AuthFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Returns the lowercase hex SHA-256 digest of `bytes` (64 characters).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len().saturating_mul(2));
    for byte in digest.iter() {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0f));
    }
    out
}

/// Returns the lowercase hex character for a nibble in `0..=15`.
fn hex_digit(nibble: u8) -> char {
    char::from_digit(u32::from(nibble & 0x0f), 16).unwrap_or('0')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A passphrase that satisfies the policy and is obviously not a real secret.
    const TEST_PASSPHRASE: &[u8] = b"correct horse battery staple";

    fn assert_kdf_params_error(result: BackupResult<()>) {
        assert!(matches!(result, Err(BackupError::KdfParams(_))));
    }

    #[test]
    fn default_params_are_the_owasp_baseline() {
        let params = KdfParams::default();
        assert_eq!(params.memory_kib, 19_456);
        assert_eq!(params.iterations, 2);
        assert_eq!(params.parallelism, 1);
        assert!(params.validate().is_ok());
    }

    #[test]
    fn default_params_are_not_the_test_profile() {
        assert_ne!(KdfParams::default(), KdfParams::fast_for_tests());
    }

    #[test]
    fn fast_for_tests_is_the_cheapest_accepted_profile() {
        let params = KdfParams::fast_for_tests();
        assert_eq!(params.memory_kib, MIN_MEMORY_KIB);
        assert_eq!(params.iterations, MIN_ITERATIONS);
        assert_eq!(params.parallelism, MIN_PARALLELISM);
        assert!(params.validate().is_ok());
    }

    #[test]
    fn validate_for_creation_accepts_the_default_profile() {
        let params = KdfParams::default();
        assert!(params.validate_for_creation().is_ok());
    }

    #[test]
    fn validate_for_creation_rejects_the_test_profile() {
        let params = KdfParams::fast_for_tests();
        // The test profile stays openable, but may never be written.
        assert!(params.validate().is_ok());
        assert_kdf_params_error(params.validate_for_creation());
    }

    #[test]
    fn validate_for_creation_rejects_one_iteration() {
        let params = KdfParams {
            iterations: 1,
            ..KdfParams::default()
        };
        assert_kdf_params_error(params.validate_for_creation());
        // The same parameters are still accepted when opening an existing archive.
        assert!(params.validate().is_ok());
    }

    #[test]
    fn validate_for_creation_rejects_low_memory() {
        let params = KdfParams {
            memory_kib: MIN_CREATION_MEMORY_KIB - 1,
            ..KdfParams::default()
        };
        assert_kdf_params_error(params.validate_for_creation());
        assert!(params.validate().is_ok());
    }

    #[test]
    fn validate_for_creation_accepts_every_boundary() {
        for memory_kib in [MIN_CREATION_MEMORY_KIB, MAX_MEMORY_KIB] {
            for iterations in [MIN_CREATION_ITERATIONS, MAX_ITERATIONS] {
                for parallelism in [MIN_PARALLELISM, MAX_PARALLELISM] {
                    let params = KdfParams {
                        memory_kib,
                        iterations,
                        parallelism,
                    };
                    assert!(
                        params.validate_for_creation().is_ok(),
                        "rejected {params:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn validate_for_creation_rejects_out_of_range_parameters() {
        let cases = [
            KdfParams {
                memory_kib: MIN_MEMORY_KIB - 1,
                ..KdfParams::default()
            },
            KdfParams {
                memory_kib: MAX_MEMORY_KIB + 1,
                ..KdfParams::default()
            },
            KdfParams {
                parallelism: MAX_PARALLELISM + 1,
                ..KdfParams::default()
            },
            KdfParams {
                parallelism: MIN_PARALLELISM - 1,
                ..KdfParams::default()
            },
            KdfParams {
                iterations: MAX_ITERATIONS + 1,
                ..KdfParams::default()
            },
        ];
        for params in cases {
            assert_kdf_params_error(params.validate_for_creation());
        }
    }

    #[test]
    fn validate_accepts_every_boundary() {
        for memory_kib in [MIN_MEMORY_KIB, MAX_MEMORY_KIB] {
            for iterations in [MIN_ITERATIONS, MAX_ITERATIONS] {
                for parallelism in [MIN_PARALLELISM, MAX_PARALLELISM] {
                    let params = KdfParams {
                        memory_kib,
                        iterations,
                        parallelism,
                    };
                    assert!(params.validate().is_ok(), "rejected {params:?}");
                }
            }
        }
    }

    #[test]
    fn validate_rejects_out_of_range_parameters() {
        let cases = [
            KdfParams {
                memory_kib: MIN_MEMORY_KIB - 1,
                ..KdfParams::default()
            },
            KdfParams {
                memory_kib: MAX_MEMORY_KIB + 1,
                ..KdfParams::default()
            },
            KdfParams {
                memory_kib: u32::MAX,
                ..KdfParams::default()
            },
            KdfParams {
                iterations: MIN_ITERATIONS - 1,
                ..KdfParams::default()
            },
            KdfParams {
                iterations: MAX_ITERATIONS + 1,
                ..KdfParams::default()
            },
            KdfParams {
                parallelism: MIN_PARALLELISM - 1,
                ..KdfParams::default()
            },
            KdfParams {
                parallelism: MAX_PARALLELISM + 1,
                ..KdfParams::default()
            },
            KdfParams {
                memory_kib: 0,
                iterations: 0,
                parallelism: 0,
            },
        ];
        for params in cases {
            assert_kdf_params_error(params.validate());
        }
    }

    #[test]
    fn passphrase_policy_accepts_a_reasonable_passphrase() {
        assert!(validate_passphrase(TEST_PASSPHRASE).is_ok());
        assert!(validate_passphrase(&[b'x'; MIN_PASSPHRASE_LEN]).is_ok());
        assert!(validate_passphrase(&[b'x'; MAX_PASSPHRASE_LEN]).is_ok());
    }

    #[test]
    fn passphrase_policy_rejects_weak_input() {
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![b'x'; MIN_PASSPHRASE_LEN - 1],
            vec![b'x'; MAX_PASSPHRASE_LEN + 1],
            vec![b' '; MIN_PASSPHRASE_LEN],
            "\u{2003}\u{2003}\u{2003}\u{2003}".as_bytes().to_vec(),
        ];
        for case in cases {
            match validate_passphrase(&case) {
                Err(BackupError::WeakPassphrase(message)) => {
                    assert!(
                        !message.contains('x'),
                        "error message must not echo the passphrase"
                    );
                }
                other => panic!("expected a weak-passphrase error, got {other:?}"),
            }
        }
    }

    #[test]
    fn derive_key_is_deterministic() {
        let params = KdfParams::fast_for_tests();
        let salt = [7u8; SALT_LEN];
        let first = derive_key(TEST_PASSPHRASE, &salt, params).expect("derive");
        let second = derive_key(TEST_PASSPHRASE, &salt, params).expect("derive");
        assert_eq!(first.as_slice(), second.as_slice());
        assert_eq!(first.len(), KEY_LEN);
        assert!(first.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn derive_key_depends_on_salt_and_passphrase() {
        let params = KdfParams::fast_for_tests();
        let salt = [9u8; SALT_LEN];
        let base = derive_key(TEST_PASSPHRASE, &salt, params).expect("derive");

        let other_salt = [10u8; SALT_LEN];
        let by_salt = derive_key(TEST_PASSPHRASE, &other_salt, params).expect("derive");
        assert_ne!(base.as_slice(), by_salt.as_slice());

        let by_passphrase =
            derive_key(b"another sufficiently long passphrase", &salt, params).expect("derive");
        assert_ne!(base.as_slice(), by_passphrase.as_slice());
    }

    #[test]
    fn derive_key_depends_on_parameters() {
        let salt = [3u8; SALT_LEN];
        let cheap = derive_key(TEST_PASSPHRASE, &salt, KdfParams::fast_for_tests()).expect("derive");
        let dearer = derive_key(
            TEST_PASSPHRASE,
            &salt,
            KdfParams {
                iterations: 2,
                ..KdfParams::fast_for_tests()
            },
        )
        .expect("derive");
        assert_ne!(cheap.as_slice(), dearer.as_slice());
    }

    #[test]
    fn derive_key_rejects_bad_salts() {
        let params = KdfParams::fast_for_tests();
        for len in [0usize, 1, 15, 16, SALT_LEN - 1, SALT_LEN + 1, 64] {
            let salt = vec![1u8; len];
            match derive_key(TEST_PASSPHRASE, &salt, params) {
                Err(BackupError::KdfParams(_)) => {}
                other => panic!("expected a kdf-params error for a {len}-byte salt, got {other:?}"),
            }
        }
    }

    #[test]
    fn derive_key_rejects_weak_passphrase_and_bad_params() {
        let salt = [1u8; SALT_LEN];
        assert!(matches!(
            derive_key(b"short", &salt, KdfParams::fast_for_tests()),
            Err(BackupError::WeakPassphrase(_))
        ));
        assert!(matches!(
            derive_key(
                TEST_PASSPHRASE,
                &salt,
                KdfParams {
                    memory_kib: 1,
                    ..KdfParams::fast_for_tests()
                }
            ),
            Err(BackupError::KdfParams(_))
        ));
    }

    #[test]
    fn derived_key_matches_the_recorded_kat() {
        // Regression pin recorded from this implementation (Argon2id, version 0x13, 1024 KiB,
        // 1 iteration, 1 lane, 32-byte output). It is not an external test vector; it exists so a
        // change to the algorithm, version, output length or parameter handling is caught.
        let salt = [0u8; SALT_LEN];
        let key = derive_key(TEST_PASSPHRASE, &salt, KdfParams::fast_for_tests()).expect("derive");
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "62f39f93b117197f929ef746c926d3b5ff0e5c05e0dc01a292f2b124e2e42cea"
        );
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; NONCE_LEN];
        let aad = b"TOTEMBAK header prefix";
        let plaintext = b"manifest and file bytes";

        let sealed = seal(&key, &nonce, aad, plaintext).expect("seal");
        assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);
        assert_ne!(&sealed[..plaintext.len()], &plaintext[..]);

        let opened = open(&key, &nonce, aad, &sealed).expect("open");
        assert_eq!(opened.as_slice(), plaintext);
    }

    #[test]
    fn seal_open_roundtrip_with_empty_inputs() {
        let key = [1u8; KEY_LEN];
        let nonce = [2u8; NONCE_LEN];
        let sealed = seal(&key, &nonce, b"", b"").expect("seal");
        assert_eq!(sealed.len(), TAG_LEN);
        let opened = open(&key, &nonce, b"", &sealed).expect("open");
        assert!(opened.is_empty());
    }

    #[test]
    fn seal_is_randomised_by_the_nonce() {
        let key = [5u8; KEY_LEN];
        let first = seal(&key, &[1u8; NONCE_LEN], b"aad", b"payload").expect("seal");
        let second = seal(&key, &[2u8; NONCE_LEN], b"aad", b"payload").expect("seal");
        assert_ne!(first, second);
    }

    #[test]
    fn open_fails_on_tampered_ciphertext() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; NONCE_LEN];
        let aad = b"header";
        let sealed = seal(&key, &nonce, aad, b"payload bytes").expect("seal");

        let mut tampered = sealed.clone();
        if let Some(byte) = tampered.first_mut() {
            *byte ^= 0x01;
        }
        assert!(matches!(
            open(&key, &nonce, aad, &tampered),
            Err(BackupError::AuthFailed)
        ));

        let mut tampered_tag = sealed.clone();
        if let Some(byte) = tampered_tag.last_mut() {
            *byte ^= 0x80;
        }
        assert!(matches!(
            open(&key, &nonce, aad, &tampered_tag),
            Err(BackupError::AuthFailed)
        ));
    }

    #[test]
    fn open_fails_on_tampered_aad() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; NONCE_LEN];
        let sealed = seal(&key, &nonce, b"header-one", b"payload").expect("seal");
        assert!(matches!(
            open(&key, &nonce, b"header-two", &sealed),
            Err(BackupError::AuthFailed)
        ));
        assert!(matches!(
            open(&key, &nonce, b"", &sealed),
            Err(BackupError::AuthFailed)
        ));
    }

    #[test]
    fn open_fails_on_wrong_key_or_nonce() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; NONCE_LEN];
        let aad = b"header";
        let sealed = seal(&key, &nonce, aad, b"payload").expect("seal");
        assert!(matches!(
            open(&[43u8; KEY_LEN], &nonce, aad, &sealed),
            Err(BackupError::AuthFailed)
        ));
        assert!(matches!(
            open(&key, &[8u8; NONCE_LEN], aad, &sealed),
            Err(BackupError::AuthFailed)
        ));
    }

    #[test]
    fn open_fails_on_truncated_or_empty_ciphertext() {
        let key = [42u8; KEY_LEN];
        let nonce = [7u8; NONCE_LEN];
        let aad = b"header";
        let sealed = seal(&key, &nonce, aad, b"payload bytes").expect("seal");

        assert!(matches!(
            open(&key, &nonce, aad, &[]),
            Err(BackupError::AuthFailed)
        ));
        assert!(matches!(
            open(&key, &nonce, aad, &sealed[..TAG_LEN - 1]),
            Err(BackupError::AuthFailed)
        ));
        assert!(matches!(
            open(&key, &nonce, aad, &sealed[..sealed.len() - 1]),
            Err(BackupError::AuthFailed)
        ));
    }

    #[test]
    fn seal_matches_the_rfc8439_test_vector() {
        // RFC 8439 section 2.8.2: ChaCha20-Poly1305 AEAD test vector (114-byte plaintext plus the
        // 16-byte Poly1305 tag).
        let mut key = [0u8; KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = 0x80u8 + index as u8;
        }
        let nonce: [u8; NONCE_LEN] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let sealed = seal(&key, &nonce, &aad, plaintext).expect("seal");
        let hex: String = sealed.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692\
ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4\
def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        );

        let opened = open(&key, &nonce, &aad, &sealed).expect("open");
        assert_eq!(opened.as_slice(), &plaintext[..]);
    }

    #[test]
    fn random_salt_and_nonce_are_fresh_and_sized() {
        // Both helpers are fallible now: a persistent CSPRNG failure is a typed error, never an
        // abort of the host process.
        let salt_a = random_salt().expect("salt from the operating system CSPRNG");
        let salt_b = random_salt().expect("salt from the operating system CSPRNG");
        assert_eq!(salt_a.len(), SALT_LEN);
        assert_ne!(salt_a, salt_b);
        assert!(salt_a.iter().any(|byte| *byte != 0));

        let nonce_a = random_nonce().expect("nonce from the operating system CSPRNG");
        let nonce_b = random_nonce().expect("nonce from the operating system CSPRNG");
        assert_eq!(nonce_a.len(), NONCE_LEN);
        assert_ne!(nonce_a, nonce_b);
        assert!(nonce_a.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn sha256_hex_matches_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_hex_is_lowercase_and_64_characters() {
        let hex = sha256_hex(&[0xffu8; 1000]);
        assert_eq!(hex.len(), 64);
        assert!(hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn hex_digit_covers_the_whole_nibble_range() {
        let expected = "0123456789abcdef";
        for nibble in 0u8..16 {
            assert_eq!(hex_digit(nibble), expected.chars().nth(usize::from(nibble)).unwrap_or('?'));
        }
        // Values above 15 are masked rather than panicking.
        assert_eq!(hex_digit(0x1f), 'f');
    }
}
