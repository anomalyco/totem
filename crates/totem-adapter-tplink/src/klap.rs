//! Pure KLAP v2 codec for Tapo and newer Kasa devices.
//!
//! KLAP ("Kasa Local Authentication Protocol") is the authenticated local session newer TP-Link
//! firmware speaks over plain HTTP on port 80. It has three parts, all of which are pure
//! functions here:
//!
//! 1. **Authentication hash.** `auth_hash = SHA-256(SHA-1(username) ‖ SHA-1(password))`. The
//!    credentials are the operator's own TP-Link account; they are used only to prove
//!    possession during the handshake and never travel on the wire.
//! 2. **Handshake.** The client sends 16 seed bytes to `/app/handshake1`; the device answers with
//!    its own 16 seed bytes plus `SHA-256(local_seed ‖ remote_seed ‖ auth_hash)` and a
//!    `TP_SESSIONID` cookie. The client checks that proof, then sends
//!    `SHA-256(remote_seed ‖ local_seed ‖ auth_hash)` to `/app/handshake2`.
//! 3. **Session.** Key, IV and signing key are derived from both seeds and the auth hash, and
//!    every request is AES-128-CBC encrypted under an IV whose last four bytes are a sequence
//!    number, prefixed by a 32-byte SHA-256 signature over the signing key, that sequence
//!    number and the ciphertext.
//!
//! ```text
//!   key      = SHA-256("lsk" ‖ local_seed ‖ remote_seed ‖ auth_hash)[0..16]
//!   iv_full  = SHA-256("iv"  ‖ local_seed ‖ remote_seed ‖ auth_hash)
//!   iv_base  = iv_full[0..12]          seq₀ = iv_full[28..32] as big-endian i32
//!   sign_key = SHA-256("ldk" ‖ local_seed ‖ remote_seed ‖ auth_hash)[0..28]
//!   request  = SHA-256(sign_key ‖ seq ‖ cipher) ‖ AES-128-CBC(key, iv_base ‖ seq, plaintext)
//! ```
//!
//! # What is verified and what is inferred
//!
//! Verified against independent public implementations of the protocol (all listed under
//! "Sources"): the auth-hash construction, both handshake derivations, the `lsk`/`iv`/`ldk`
//! domain separators, the sequence number taken from the last four bytes of the IV digest, the
//! 28-byte signing key, the `signature ‖ ciphertext` request layout, and the
//! `/app/request?seq=N` target.
//!
//! Inferred, or chosen by this adapter rather than dictated by the device:
//!
//! - KLAP **v1** (MD5-based auth hash, used by some older Kasa firmware) is deliberately not
//!   implemented: it needs MD5, which this workspace does not ship, and adding a dependency for
//!   a legacy digest would break the crate's "no new dependencies" rule.
//! - The handshake must run on one TCP connection, and this adapter performs a complete
//!   handshake for every exchange rather than caching a session. That costs two extra round
//!   trips per poll and removes session-expiry handling entirely; see `crate::adapter`.
//! - The sequence number is advanced with wrapping 32-bit arithmetic, matching the signed
//!   32-bit query parameter the devices expect.
//!
//! # Sources
//!
//! - TypeScript KLAP v2 transport (auth hash, handshake hashes, key/IV/signature derivation and
//!   the signed request layout):
//!   <https://cdn.jsdelivr.net/npm/tp-link-tapo-connect@2.0.7/src/klap-transport.ts>
//! - Independent Rust implementation documenting the same derivations and the single-connection
//!   handshake requirement: <https://docs.rs/denki/latest/src/denki/klap.rs.html>
//! - Go implementation documenting the v1/v2 login-version split and the fixed framing sizes:
//!   <https://github.com/rebelcore/kasa_exporter/blob/develop/kasa/klap.go>

use std::fmt;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::aes::{self, AesError, BLOCK_LEN, KEY_LEN};
use crate::sha1;

/// Length of each handshake seed, in bytes.
pub const SEED_LEN: usize = 16;

/// Length of every SHA-256 digest used by KLAP, in bytes.
pub const HASH_LEN: usize = 32;

/// Length of the signature prefixing every session request and response, in bytes.
pub const SIGNATURE_LEN: usize = 32;

/// Minimum length of a `/app/handshake1` response body: remote seed plus server hash.
pub const HANDSHAKE1_RESPONSE_LEN: usize = SEED_LEN + HASH_LEN;

/// Length of the derived AES-128 session key, in bytes.
pub const SESSION_KEY_LEN: usize = KEY_LEN;

/// Length of the IV prefix that is constant for a session, in bytes.
pub const IV_BASE_LEN: usize = 12;

/// Length of the derived signing key, in bytes.
pub const SIGN_KEY_LEN: usize = 28;

/// Name of the session cookie a device sets on `/app/handshake1`.
pub const SESSION_COOKIE_NAME: &str = "TP_SESSIONID";

/// Request target of the first handshake post.
pub const HANDSHAKE1_PATH: &str = "/app/handshake1";

/// Request target of the second handshake post.
pub const HANDSHAKE2_PATH: &str = "/app/handshake2";

/// Request target prefix of a session request (`/app/request?seq=<n>`).
pub const REQUEST_PATH: &str = "/app/request";

/// SMART method reading a device's state.
pub const METHOD_GET_DEVICE_INFO: &str = "get_device_info";

/// SMART method writing a device's state.
pub const METHOD_SET_DEVICE_INFO: &str = "set_device_info";

/// SMART method reading a plug's energy usage.
pub const METHOD_GET_ENERGY_USAGE: &str = "get_energy_usage";

/// Everything that can go wrong in the KLAP codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KlapError {
    /// The handshake-1 response was shorter than [`HANDSHAKE1_RESPONSE_LEN`].
    ShortHandshake1Response {
        /// The number of bytes received.
        len: usize,
    },
    /// The device's handshake-1 proof did not match the locally computed one.
    ServerHashMismatch,
    /// A session response was too short to carry a signature and at least one block.
    ShortResponse {
        /// The number of bytes received.
        len: usize,
    },
    /// The response signature did not match the expected one.
    SignatureMismatch,
    /// The AES layer refused the ciphertext.
    Cipher(AesError),
    /// A method name was not a safe SMART method identifier.
    UnsafeMethod,
    /// A response body was not a JSON object with an integer `error_code`.
    MalformedResponse {
        /// Human-readable cause.
        message: String,
    },
}

impl fmt::Display for KlapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortHandshake1Response { len } => {
                write!(f, "handshake1 response of {len} bytes is too short")
            }
            Self::ServerHashMismatch => {
                f.write_str("device handshake proof did not match the local credentials")
            }
            Self::ShortResponse { len } => {
                write!(f, "session response of {len} bytes is too short")
            }
            Self::SignatureMismatch => f.write_str("session response signature mismatch"),
            Self::Cipher(err) => write!(f, "session cipher failure: {err}"),
            Self::UnsafeMethod => f.write_str("method name is not a safe SMART method"),
            Self::MalformedResponse { message } => write!(f, "malformed KLAP response: {message}"),
        }
    }
}

impl std::error::Error for KlapError {}

impl From<AesError> for KlapError {
    fn from(err: AesError) -> Self {
        Self::Cipher(err)
    }
}

/// SHA-256 over an ordered list of byte strings.
#[must_use]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The KLAP v2 authentication hash: `SHA-256(SHA-1(username) ‖ SHA-1(password))`.
///
/// The digest is what both sides prove knowledge of; the credentials themselves never appear in
/// a request, a key or a log line.
#[must_use]
pub fn auth_hash_v2(username: &str, password: &str) -> [u8; HASH_LEN] {
    let user = sha1::digest(username.as_bytes());
    let pass = sha1::digest(password.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(user);
    hasher.update(pass);
    hasher.finalize().into()
}

/// Body of the `/app/handshake1` post: the local seed, verbatim.
#[must_use]
pub fn handshake1_body(local_seed: &[u8; SEED_LEN]) -> Vec<u8> {
    local_seed.to_vec()
}

/// Verifies a `/app/handshake1` response and extracts the device's seed.
///
/// The comparison is constant-time, so a wrong-credential probe cannot be turned into a timing
/// oracle for the auth hash.
///
/// # Errors
///
/// [`KlapError::ShortHandshake1Response`] when fewer than [`HANDSHAKE1_RESPONSE_LEN`] bytes
/// arrived, and [`KlapError::ServerHashMismatch`] when the device's proof does not match.
pub fn parse_handshake1_response(
    local_seed: &[u8; SEED_LEN],
    auth_hash: &[u8; HASH_LEN],
    body: &[u8],
) -> Result<[u8; SEED_LEN], KlapError> {
    if body.len() < HANDSHAKE1_RESPONSE_LEN {
        return Err(KlapError::ShortHandshake1Response { len: body.len() });
    }
    let (remote_seed, server_hash) = body.split_at(SEED_LEN);
    let server_hash = &server_hash[..HASH_LEN];
    let expected = sha256_parts(&[local_seed, remote_seed, auth_hash]);
    if !bool::from(expected.as_slice().ct_eq(server_hash)) {
        return Err(KlapError::ServerHashMismatch);
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(remote_seed);
    Ok(seed)
}

/// Body of the `/app/handshake2` post: `SHA-256(remote_seed ‖ local_seed ‖ auth_hash)`.
#[must_use]
pub fn handshake2_body(
    local_seed: &[u8; SEED_LEN],
    remote_seed: &[u8; SEED_LEN],
    auth_hash: &[u8; HASH_LEN],
) -> [u8; HASH_LEN] {
    sha256_parts(&[remote_seed, local_seed, auth_hash])
}

/// A derived KLAP session: key material plus the sequence counter.
///
/// The session is a value. Advancing it is explicit ([`KlapSession::seal_request`]), so a
/// recorded exchange replays byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KlapSession {
    key: [u8; SESSION_KEY_LEN],
    iv_base: [u8; IV_BASE_LEN],
    sign_key: [u8; SIGN_KEY_LEN],
    seq: i32,
}

impl KlapSession {
    /// Derives the session from both seeds and the auth hash.
    #[must_use]
    pub fn derive(
        local_seed: &[u8; SEED_LEN],
        remote_seed: &[u8; SEED_LEN],
        auth_hash: &[u8; HASH_LEN],
    ) -> Self {
        let key_material = sha256_parts(&[b"lsk", local_seed, remote_seed, auth_hash]);
        let iv_full = sha256_parts(&[b"iv", local_seed, remote_seed, auth_hash]);
        let sign_material = sha256_parts(&[b"ldk", local_seed, remote_seed, auth_hash]);

        let mut key = [0u8; SESSION_KEY_LEN];
        key.copy_from_slice(&key_material[..SESSION_KEY_LEN]);
        let mut iv_base = [0u8; IV_BASE_LEN];
        iv_base.copy_from_slice(&iv_full[..IV_BASE_LEN]);
        let mut sign_key = [0u8; SIGN_KEY_LEN];
        sign_key.copy_from_slice(&sign_material[..SIGN_KEY_LEN]);
        let seq = i32::from_be_bytes([iv_full[28], iv_full[29], iv_full[30], iv_full[31]]);

        Self {
            key,
            iv_base,
            sign_key,
            seq,
        }
    }

    /// The current sequence number.
    #[must_use]
    pub fn sequence(&self) -> i32 {
        self.seq
    }

    /// Advances and returns the sequence number, wrapping like the device's signed 32-bit
    /// query parameter.
    pub fn next_sequence(&mut self) -> i32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Request target for one sequence number: `/app/request?seq=<n>`.
    ///
    /// The target is built from a fixed literal plus a number, so no device-supplied text can
    /// ever reach a URL.
    #[must_use]
    pub fn request_target(seq: i32) -> String {
        format!("{REQUEST_PATH}?seq={seq}")
    }

    fn iv_for(&self, seq: i32) -> [u8; BLOCK_LEN] {
        let mut iv = [0u8; BLOCK_LEN];
        iv[..IV_BASE_LEN].copy_from_slice(&self.iv_base);
        iv[IV_BASE_LEN..].copy_from_slice(&seq.to_be_bytes());
        iv
    }

    fn signature(&self, seq: i32, ciphertext: &[u8]) -> [u8; HASH_LEN] {
        sha256_parts(&[&self.sign_key, &seq.to_be_bytes(), ciphertext])
    }

    /// Seals one request: advances the sequence number and returns it with the signed body.
    #[must_use]
    pub fn seal_request(&mut self, plaintext: &[u8]) -> (i32, Vec<u8>) {
        let seq = self.next_sequence();
        let ciphertext = aes::cbc_encrypt(&self.key, &self.iv_for(seq), plaintext);
        let signature = self.signature(seq, &ciphertext);
        let mut body = Vec::with_capacity(SIGNATURE_LEN + ciphertext.len());
        body.extend_from_slice(&signature);
        body.extend_from_slice(&ciphertext);
        (seq, body)
    }

    /// Verifies and opens one response for `seq`.
    ///
    /// The signature is checked before any decryption is attempted, in constant time.
    ///
    /// # Errors
    ///
    /// [`KlapError::ShortResponse`], [`KlapError::SignatureMismatch`] or [`KlapError::Cipher`].
    pub fn open_response(&self, seq: i32, body: &[u8]) -> Result<Vec<u8>, KlapError> {
        if body.len() < SIGNATURE_LEN + BLOCK_LEN {
            return Err(KlapError::ShortResponse { len: body.len() });
        }
        let (signature, ciphertext) = body.split_at(SIGNATURE_LEN);
        let expected = self.signature(seq, ciphertext);
        if !bool::from(expected.as_slice().ct_eq(signature)) {
            return Err(KlapError::SignatureMismatch);
        }
        Ok(aes::cbc_decrypt(&self.key, &self.iv_for(seq), ciphertext)?)
    }
}

/// Returns `true` for a method name built from lowercase ASCII letters, digits and `_`.
#[must_use]
pub fn is_safe_method(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= 48
        && method
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Builds the JSON body of a SMART request.
///
/// `params` is omitted entirely when it is `None`, which is what the Tapo app does and what
/// avoids `JSON_ENCODE_FAIL_ERROR` on firmware that rejects a null `params`.
///
/// # Errors
///
/// [`KlapError::UnsafeMethod`] when the method name is not a safe SMART identifier.
pub fn request_envelope(
    method: &str,
    params: Option<&Value>,
    request_time_mils: Option<i64>,
) -> Result<String, KlapError> {
    if !is_safe_method(method) {
        return Err(KlapError::UnsafeMethod);
    }
    let mut body = json!({ "method": method });
    if let Some(params) = params {
        body["params"] = params.clone();
    }
    if let Some(millis) = request_time_mils {
        body["requestTimeMils"] = json!(millis);
    }
    Ok(body.to_string())
}

/// One decoded SMART response envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct KlapResponse {
    /// Device error code; `0` means success.
    pub error_code: i64,
    /// The `result` object, when the device sent one.
    pub result: Option<Value>,
}

/// Parses a decrypted SMART response body.
///
/// # Errors
///
/// [`KlapError::MalformedResponse`] when the body is not a JSON object carrying an integer
/// `error_code`.
pub fn parse_response_envelope(body: &[u8]) -> Result<KlapResponse, KlapError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|err| KlapError::MalformedResponse {
            message: err.to_string(),
        })?;
    let object = value
        .as_object()
        .ok_or_else(|| KlapError::MalformedResponse {
            message: "response is not a JSON object".to_string(),
        })?;
    let error_code = object
        .get("error_code")
        .and_then(Value::as_i64)
        .ok_or_else(|| KlapError::MalformedResponse {
            message: "response carries no integer error_code".to_string(),
        })?;
    Ok(KlapResponse {
        error_code,
        result: object.get("result").cloned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: [u8; SEED_LEN] = [1u8; SEED_LEN];
    const REMOTE: [u8; SEED_LEN] = [2u8; SEED_LEN];

    fn auth() -> [u8; HASH_LEN] {
        auth_hash_v2("owner@example.test", "correct horse")
    }

    #[test]
    fn auth_hash_is_sha256_of_concatenated_sha1_digests() {
        let mut expected = Sha256::new();
        expected.update(sha1::digest(b"owner@example.test"));
        expected.update(sha1::digest(b"correct horse"));
        let expected: [u8; HASH_LEN] = expected.finalize().into();
        assert_eq!(auth(), expected);
        assert_ne!(auth_hash_v2("owner@example.test", "wrong"), expected);
    }

    #[test]
    fn handshake1_response_is_verified_and_seed_extracted() {
        let hash = auth();
        let proof = sha256_parts(&[&LOCAL, &REMOTE, &hash]);
        let mut body = Vec::from(REMOTE);
        body.extend_from_slice(&proof);

        assert_eq!(
            parse_handshake1_response(&LOCAL, &hash, &body).unwrap(),
            REMOTE
        );

        // A single flipped proof byte is refused.
        let mut tampered = body.clone();
        tampered[SEED_LEN] ^= 0x01;
        assert_eq!(
            parse_handshake1_response(&LOCAL, &hash, &tampered),
            Err(KlapError::ServerHashMismatch)
        );

        // So is a response for a different local seed.
        let other_seed = [9u8; SEED_LEN];
        assert_eq!(
            parse_handshake1_response(&other_seed, &hash, &body),
            Err(KlapError::ServerHashMismatch)
        );

        assert_eq!(
            parse_handshake1_response(&LOCAL, &hash, &[0u8; 47]),
            Err(KlapError::ShortHandshake1Response { len: 47 })
        );
    }

    #[test]
    fn handshake2_body_reverses_the_seed_order() {
        let hash = auth();
        let client = handshake2_body(&LOCAL, &REMOTE, &hash);
        let server_proof = sha256_parts(&[&LOCAL, &REMOTE, &hash]);
        assert_ne!(client, server_proof);
        assert_eq!(client, sha256_parts(&[&REMOTE, &LOCAL, &hash]));
    }

    #[test]
    fn session_derivation_matches_the_documented_layout() {
        let hash = auth();
        let session = KlapSession::derive(&LOCAL, &REMOTE, &hash);

        let key_material = sha256_parts(&[b"lsk", &LOCAL, &REMOTE, &hash]);
        let iv_full = sha256_parts(&[b"iv", &LOCAL, &REMOTE, &hash]);
        assert_eq!(session.key, key_material[..SESSION_KEY_LEN]);
        assert_eq!(session.iv_base, iv_full[..IV_BASE_LEN]);
        assert_eq!(
            session.sequence(),
            i32::from_be_bytes([iv_full[28], iv_full[29], iv_full[30], iv_full[31]])
        );
        assert_eq!(
            session.sign_key,
            sha256_parts(&[b"ldk", &LOCAL, &REMOTE, &hash])[..SIGN_KEY_LEN]
        );
    }

    #[test]
    fn sealed_requests_open_with_the_same_sequence() {
        let hash = auth();
        let mut client = KlapSession::derive(&LOCAL, &REMOTE, &hash);
        let server = KlapSession::derive(&LOCAL, &REMOTE, &hash);

        let (seq, body) = client.seal_request(br#"{"method":"get_device_info"}"#);
        assert_eq!(seq, server.sequence() + 1);
        assert!(body.len() > SIGNATURE_LEN);
        assert_eq!(
            server.open_response(seq, &body).unwrap(),
            br#"{"method":"get_device_info"}"#
        );
    }

    #[test]
    fn a_tampered_or_missequenced_response_is_refused() {
        let hash = auth();
        let mut client = KlapSession::derive(&LOCAL, &REMOTE, &hash);
        let server = KlapSession::derive(&LOCAL, &REMOTE, &hash);
        let (seq, mut body) = client.seal_request(b"payload");

        let last = body.len() - 1;
        body[last] ^= 0xff;
        assert_eq!(
            server.open_response(seq, &body),
            Err(KlapError::SignatureMismatch)
        );

        let (_, body) = client.seal_request(b"payload");
        assert_eq!(
            server.open_response(seq + 5, &body),
            Err(KlapError::SignatureMismatch)
        );
        assert_eq!(
            server.open_response(seq, &[0u8; 40]),
            Err(KlapError::ShortResponse { len: 40 })
        );
    }

    #[test]
    fn sequence_wraps_like_a_signed_32_bit_counter() {
        let hash = auth();
        let mut session = KlapSession::derive(&LOCAL, &REMOTE, &hash);
        session.seq = i32::MAX;
        assert_eq!(session.next_sequence(), i32::MIN);
        assert_eq!(KlapSession::request_target(-3), "/app/request?seq=-3");
    }

    #[test]
    fn request_envelope_omits_absent_params() {
        let bare = request_envelope(METHOD_GET_DEVICE_INFO, None, None).unwrap();
        assert_eq!(bare, r#"{"method":"get_device_info"}"#);

        let with_params = request_envelope(
            METHOD_SET_DEVICE_INFO,
            Some(&json!({ "device_on": true })),
            None,
        )
        .unwrap();
        assert_eq!(
            with_params,
            r#"{"method":"set_device_info","params":{"device_on":true}}"#
        );

        let with_time =
            request_envelope(METHOD_GET_ENERGY_USAGE, None, Some(1_700_000_000_000)).unwrap();
        assert_eq!(
            with_time,
            r#"{"method":"get_energy_usage","requestTimeMils":1700000000000}"#
        );

        assert_eq!(
            request_envelope("get_device_info\r\nX", None, None),
            Err(KlapError::UnsafeMethod)
        );
        assert!(!is_safe_method("Get_Device_Info"));
    }

    #[test]
    fn response_envelope_requires_an_integer_error_code() {
        let ok =
            parse_response_envelope(br#"{"error_code":0,"result":{"device_on":true}}"#).unwrap();
        assert_eq!(ok.error_code, 0);
        assert_eq!(ok.result, Some(json!({ "device_on": true })));

        let failed = parse_response_envelope(br#"{"error_code":-1003}"#).unwrap();
        assert_eq!(failed.error_code, -1003);
        assert_eq!(failed.result, None);

        assert!(matches!(
            parse_response_envelope(b"not json"),
            Err(KlapError::MalformedResponse { .. })
        ));
        assert!(matches!(
            parse_response_envelope(br#"{"result":{}}"#),
            Err(KlapError::MalformedResponse { .. })
        ));
        assert!(matches!(
            parse_response_envelope(b"[]"),
            Err(KlapError::MalformedResponse { .. })
        ));
    }
}
