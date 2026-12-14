//! Clean-room simulated Apple Home controller client for HAP-IP.
//!
//! Speaks the real HAP-IP wire protocol over TCP:
//! - Pair-Setup (M1–M6, RFC 5054 3072-bit SRP-6a + Ed25519 + ChaCha20-Poly1305)
//! - Pair-Verify (M1–M4, X25519 + Ed25519 + HKDF-SHA512 session upgrade)
//! - Encrypted ChaCha20-Poly1305 HTTP/1.1 requests (`/accessories`, `/characteristics`, `/pairings`, `/identify`)
//! - Receiving asynchronous encrypted `EVENT/1.0` push notifications

use std::collections::VecDeque;
use std::net::SocketAddr;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

use crate::crypto::{
    chacha20_decrypt, chacha20_encrypt, hap_label_nonce, hkdf_sha512_32, CryptoError, SrpClient,
    SymmetricKey,
};
use crate::http::{
    encode_hap_request, try_parse_client_message, HapClientMessage, HttpError,
    CONTENT_TYPE_HAP_JSON, CONTENT_TYPE_TLV8,
};
use crate::session::{HapFrameReader, HapFrameWriter, SessionError};
use crate::tlv8::{PairingMethod, PairingPermissions, TlvError, TlvErrorCode, TlvList, TlvTag};

/// Errors produced by `HapControllerClient`.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] HttpError),

    #[error("TLV8 error: {0}")]
    Tlv(#[from] TlvError),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("HAP session framing error: {0}")]
    Session(#[from] SessionError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("HAP pairing failed with error code {0:?}")]
    PairingError(TlvErrorCode),

    #[error("unexpected HAP protocol state: {0}")]
    Protocol(String),

    #[error("connection closed by peer")]
    Closed,
}

/// Persistent long-term Ed25519 identity of a simulated Apple Home controller.
#[derive(Clone)]
pub struct ControllerIdentity {
    pub id: Vec<u8>,
    pub signing_key: SigningKey,
    pub accessory_id: Option<Vec<u8>>,
    pub accessory_ltpk: Option<[u8; 32]>,
    /// Set only by [`ControllerIdentity::accept_unverified_accessory_for_testing`].
    ///
    /// Private on purpose: the opt-out must be a deliberate, explicitly named call and
    /// can never be flipped by assigning a struct field.
    accept_unverified_accessory_for_testing: bool,
}

impl ControllerIdentity {
    pub fn generate(id: impl Into<Vec<u8>>) -> Self {
        Self {
            id: id.into(),
            signing_key: SigningKey::generate(&mut rand_core::OsRng),
            accessory_id: None,
            accessory_ltpk: None,
            accept_unverified_accessory_for_testing: false,
        }
    }

    /// **Testing only.** Disables accessory authentication during
    /// [`HapControllerClient::pair_verify`], so a Pair-Verify completes with whoever
    /// answers on the socket.
    ///
    /// This exists solely so a test can drive the plaintext/encrypted transport against
    /// a stub accessory. Never call it in production code: with this flag set, a
    /// man-in-the-middle on the LAN is accepted silently. The default is `false` and
    /// the flag can only be set through this method.
    #[must_use]
    pub fn accept_unverified_accessory_for_testing(mut self) -> Self {
        self.accept_unverified_accessory_for_testing = true;
        self
    }

    /// Returns `true` when accessory authentication was explicitly disabled through
    /// [`ControllerIdentity::accept_unverified_accessory_for_testing`].
    pub fn accepts_unverified_accessory(&self) -> bool {
        self.accept_unverified_accessory_for_testing
    }

    pub fn ltpk(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}

enum ClientTransport {
    Plaintext,
    Encrypted {
        reader: HapFrameReader,
        writer: HapFrameWriter,
    },
}

/// Full clean-room HAP-IP controller client operating over real TCP + ChaCha20-Poly1305.
pub struct HapControllerClient {
    stream: TcpStream,
    transport: ClientTransport,
    read_buf: Vec<u8>,
    queued_events: VecDeque<HapClientMessage>,
    identity: ControllerIdentity,
}

impl HapControllerClient {
    /// Connects to a HAP-IP bridge at `addr` using `identity`.
    pub async fn connect(
        addr: SocketAddr,
        identity: ControllerIdentity,
    ) -> Result<Self, ClientError> {
        let stream = TcpStream::connect(addr).await?;
        Ok(Self {
            stream,
            transport: ClientTransport::Plaintext,
            read_buf: Vec::with_capacity(4096),
            queued_events: VecDeque::new(),
            identity,
        })
    }

    pub fn identity(&self) -> &ControllerIdentity {
        &self.identity
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self.transport, ClientTransport::Encrypted { .. })
    }

    /// Executes full HAP Pair-Setup (M1 -> M6) using `setup_code` (`XXX-XX-XXX`).
    pub async fn pair_setup(&mut self, setup_code: &str) -> Result<(), ClientError> {
        // M1 -> M2
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let resp_m2 = self
            .send_request("POST", "/pair-setup", Some(CONTENT_TYPE_TLV8), &m1.encode())
            .await?;
        let tlv_m2 = decode_tlv_checking_error(&resp_m2.body)?;
        expect_state(&tlv_m2, 0x02)?;
        let server_pk = tlv_m2.require(TlvTag::PUBLIC_KEY)?;
        let salt = tlv_m2.require(TlvTag::SALT)?;

        // M3 -> M4 (SRP-6a proof exchange)
        let srp = SrpClient::respond(setup_code, salt, server_pk)?;
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::PROOF, srp.client_proof().to_vec());
        let resp_m4 = self
            .send_request("POST", "/pair-setup", Some(CONTENT_TYPE_TLV8), &m3.encode())
            .await?;
        let tlv_m4 = decode_tlv_checking_error(&resp_m4.body)?;
        expect_state(&tlv_m4, 0x04)?;
        let server_proof = tlv_m4.require(TlvTag::PROOF)?;
        let srp_session_key = srp.verify_server_proof(server_proof)?;

        // M5 -> M6 (Encrypted Ed25519 LTPK exchange)
        let enc_key = hkdf_sha512_32(
            &srp_session_key,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )?;
        let ctrl_x = hkdf_sha512_32(
            &srp_session_key,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        )?;
        let ctrl_ltpk = self.identity.ltpk();
        let mut ctrl_info = Vec::with_capacity(32 + self.identity.id.len() + 32);
        ctrl_info.extend_from_slice(ctrl_x.as_bytes());
        ctrl_info.extend_from_slice(&self.identity.id);
        ctrl_info.extend_from_slice(&ctrl_ltpk);
        let ctrl_sig = self.identity.signing_key.sign(&ctrl_info);

        let mut sub_m5 = TlvList::new();
        sub_m5
            .push(TlvTag::IDENTIFIER, self.identity.id.clone())
            .push(TlvTag::PUBLIC_KEY, ctrl_ltpk.to_vec())
            .push(TlvTag::SIGNATURE, ctrl_sig.to_bytes().to_vec());

        let nonce_m5 = hap_label_nonce(b"PS-Msg05");
        let encrypted_m5 = chacha20_encrypt(enc_key.as_bytes(), &nonce_m5, &[], &sub_m5.encode())?;

        let mut m5 = TlvList::new();
        m5.push_u8(TlvTag::STATE, 0x05)
            .push(TlvTag::ENCRYPTED_DATA, encrypted_m5);
        let resp_m6 = self
            .send_request("POST", "/pair-setup", Some(CONTENT_TYPE_TLV8), &m5.encode())
            .await?;
        let tlv_m6 = decode_tlv_checking_error(&resp_m6.body)?;
        expect_state(&tlv_m6, 0x06)?;

        let encrypted_m6 = tlv_m6.require(TlvTag::ENCRYPTED_DATA)?;
        let nonce_m6 = hap_label_nonce(b"PS-Msg06");
        let plaintext_m6 = chacha20_decrypt(enc_key.as_bytes(), &nonce_m6, &[], encrypted_m6)?;
        let sub_m6 = TlvList::decode(&plaintext_m6)?;

        let acc_id = sub_m6.require(TlvTag::IDENTIFIER)?.to_vec();
        let acc_ltpk_slice = sub_m6.require(TlvTag::PUBLIC_KEY)?;
        let acc_sig_slice = sub_m6.require(TlvTag::SIGNATURE)?;
        let acc_ltpk: [u8; 32] =
            acc_ltpk_slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: acc_ltpk_slice.len(),
                })?;
        let acc_vk =
            VerifyingKey::from_bytes(&acc_ltpk).map_err(|_| CryptoError::SignatureInvalid)?;
        let acc_sig =
            Signature::from_slice(acc_sig_slice).map_err(|_| CryptoError::SignatureInvalid)?;

        let acc_x = hkdf_sha512_32(
            &srp_session_key,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )?;
        let mut acc_info = Vec::with_capacity(32 + acc_id.len() + 32);
        acc_info.extend_from_slice(acc_x.as_bytes());
        acc_info.extend_from_slice(&acc_id);
        acc_info.extend_from_slice(&acc_ltpk);
        acc_vk
            .verify(&acc_info, &acc_sig)
            .map_err(|_| CryptoError::SignatureInvalid)?;

        self.identity.accessory_id = Some(acc_id);
        self.identity.accessory_ltpk = Some(acc_ltpk);
        Ok(())
    }

    /// Executes full HAP Pair-Verify (M1 -> M4) and upgrades this connection to ChaCha20-Poly1305.
    ///
    /// Fails closed unless this identity carries the pairing pinned by
    /// [`HapControllerClient::pair_setup`]: both `accessory_ltpk` and `accessory_id`
    /// must be present, the accessory identifier must match the pinned one, and the
    /// accessory's M2 signature must verify under the pinned key. Without them the
    /// peer cannot be authenticated, so any LAN man-in-the-middle would be accepted.
    /// The only way to skip that is the explicit
    /// [`ControllerIdentity::accept_unverified_accessory_for_testing`] opt-out.
    pub async fn pair_verify(&mut self) -> Result<(), ClientError> {
        let client_sk = EphemeralSecret::random_from_rng(rand_core::OsRng);
        let client_pk = X25519PublicKey::from(&client_sk);

        // M1 -> M2
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, client_pk.as_bytes().to_vec());
        let resp_m2 = self
            .send_request(
                "POST",
                "/pair-verify",
                Some(CONTENT_TYPE_TLV8),
                &m1.encode(),
            )
            .await?;
        let tlv_m2 = decode_tlv_checking_error(&resp_m2.body)?;
        expect_state(&tlv_m2, 0x02)?;

        let acc_pk_slice = tlv_m2.require(TlvTag::PUBLIC_KEY)?;
        let acc_pk_bytes: [u8; 32] =
            acc_pk_slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: acc_pk_slice.len(),
                })?;
        let acc_pk = X25519PublicKey::from(acc_pk_bytes);
        let encrypted_m2 = tlv_m2.require(TlvTag::ENCRYPTED_DATA)?;

        let shared = client_sk.diffie_hellman(&acc_pk);
        if !shared.was_contributory() {
            return Err(CryptoError::WeakSharedSecret.into());
        }
        let shared_secret = SymmetricKey(*shared.as_bytes());

        let session_key = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )?;
        let nonce_m2 = hap_label_nonce(b"PV-Msg02");
        let plaintext_m2 = chacha20_decrypt(session_key.as_bytes(), &nonce_m2, &[], encrypted_m2)?;
        let sub_m2 = TlvList::decode(&plaintext_m2)?;

        let acc_id = sub_m2.require(TlvTag::IDENTIFIER)?;
        let acc_sig_slice = sub_m2.require(TlvTag::SIGNATURE)?;
        // Fail closed: an identity with nothing pinned cannot authenticate the peer.
        verify_pair_verify_m2(
            &self.identity,
            &acc_pk_bytes,
            client_pk.as_bytes(),
            acc_id,
            acc_sig_slice,
        )?;

        // M3 -> M4
        let mut ctrl_info = Vec::with_capacity(32 + self.identity.id.len() + 32);
        ctrl_info.extend_from_slice(client_pk.as_bytes());
        ctrl_info.extend_from_slice(&self.identity.id);
        ctrl_info.extend_from_slice(&acc_pk_bytes);
        let ctrl_sig = self.identity.signing_key.sign(&ctrl_info);

        let mut sub_m3 = TlvList::new();
        sub_m3
            .push(TlvTag::IDENTIFIER, self.identity.id.clone())
            .push(TlvTag::SIGNATURE, ctrl_sig.to_bytes().to_vec());

        let nonce_m3 = hap_label_nonce(b"PV-Msg03");
        let encrypted_m3 =
            chacha20_encrypt(session_key.as_bytes(), &nonce_m3, &[], &sub_m3.encode())?;

        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::ENCRYPTED_DATA, encrypted_m3);

        let resp_m4 = self
            .send_request(
                "POST",
                "/pair-verify",
                Some(CONTENT_TYPE_TLV8),
                &m3.encode(),
            )
            .await?;
        let tlv_m4 = decode_tlv_checking_error(&resp_m4.body)?;
        expect_state(&tlv_m4, 0x04)?;

        // Derive transport keys (HAP R2 Table 6-15):
        // Controller reads with Control-Read-Encryption-Key, writes with Control-Write-Encryption-Key.
        let read_key = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Control-Salt",
            b"Control-Read-Encryption-Key",
        )?;
        let write_key = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Control-Salt",
            b"Control-Write-Encryption-Key",
        )?;

        self.transport = ClientTransport::Encrypted {
            reader: HapFrameReader::new(read_key),
            writer: HapFrameWriter::new(write_key),
        };
        self.read_buf.clear();
        Ok(())
    }

    /// Sends `GET /accessories` and returns the parsed JSON body.
    pub async fn get_accessories(&mut self) -> Result<(u16, Value), ClientError> {
        let resp = self.send_request("GET", "/accessories", None, &[]).await?;
        let json: Value = serde_json::from_slice(&resp.body)?;
        Ok((resp.status, json))
    }

    /// Sends `GET /characteristics?id=...` and returns `(status, json)`.
    pub async fn get_characteristics(&mut self, ids: &str) -> Result<(u16, Value), ClientError> {
        let target = format!("/characteristics?id={ids}");
        let resp = self.send_request("GET", &target, None, &[]).await?;
        let json: Value = serde_json::from_slice(&resp.body)?;
        Ok((resp.status, json))
    }

    /// Sends `PUT /characteristics` with JSON body and returns `(status, optional_json)`.
    pub async fn put_characteristics(
        &mut self,
        payload: &Value,
    ) -> Result<(u16, Option<Value>), ClientError> {
        let body = serde_json::to_vec(payload)?;
        let resp = self
            .send_request(
                "PUT",
                "/characteristics",
                Some(CONTENT_TYPE_HAP_JSON),
                &body,
            )
            .await?;
        let parsed = if resp.body.is_empty() {
            None
        } else {
            Some(serde_json::from_slice(&resp.body)?)
        };
        Ok((resp.status, parsed))
    }

    /// Sends `POST /identify` and returns HTTP status code.
    pub async fn post_identify(&mut self) -> Result<u16, ClientError> {
        let resp = self.send_request("POST", "/identify", None, &[]).await?;
        Ok(resp.status)
    }

    /// Sends `PUT /prepare` (HAP Timed Write) and returns `(status, optional_json)`.
    pub async fn prepare_timed_write(
        &mut self,
        ttl_ms: u64,
        pid: u64,
    ) -> Result<(u16, Option<Value>), ClientError> {
        let body = serde_json::to_vec(&json!({ "ttl": ttl_ms, "pid": pid }))?;
        let resp = self
            .send_request("PUT", "/prepare", Some(CONTENT_TYPE_HAP_JSON), &body)
            .await?;
        let parsed = if resp.body.is_empty() {
            None
        } else {
            Some(serde_json::from_slice(&resp.body)?)
        };
        Ok((resp.status, parsed))
    }

    /// Sends `POST /resource` for a camera snapshot and returns `(status, raw_body)`.
    ///
    /// The body is deliberately **not** parsed as JSON: a snapshot is `image/jpeg`.
    pub async fn post_resource(
        &mut self,
        aid: u64,
        image_width: u32,
        image_height: u32,
    ) -> Result<(u16, Vec<u8>), ClientError> {
        let target = format!("/resource?aid={aid}&image_width={image_width}&image_height={image_height}");
        let resp = self.send_request("POST", &target, None, &[]).await?;
        Ok((resp.status, resp.body))
    }

    /// Sends `POST /pairings` (`ListPairings`) and returns `(id, ltpk, permissions)` tuples.
    pub async fn list_pairings(
        &mut self,
    ) -> Result<Vec<(Vec<u8>, [u8; 32], PairingPermissions)>, ClientError> {
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::ListPairings as u8);
        let resp = self
            .send_request("POST", "/pairings", Some(CONTENT_TYPE_TLV8), &req.encode())
            .await?;
        let tlv = decode_tlv_checking_error(&resp.body)?;
        expect_state(&tlv, 0x02)?;

        let mut out = Vec::new();
        for group in tlv.split_by_separator() {
            let Ok(id) = group.require(TlvTag::IDENTIFIER) else {
                continue;
            };
            let ltpk_slice = group.require(TlvTag::PUBLIC_KEY)?;
            let ltpk: [u8; 32] =
                ltpk_slice
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength {
                        expected: 32,
                        actual: ltpk_slice.len(),
                    })?;
            let perms = PairingPermissions::try_from(group.require_u8(TlvTag::PERMISSIONS)?)?;
            out.push((id.to_vec(), ltpk, perms));
        }
        Ok(out)
    }

    /// Sends `POST /pairings` (`AddPairing`).
    pub async fn add_pairing(
        &mut self,
        id: &[u8],
        ltpk: &[u8; 32],
        permissions: PairingPermissions,
    ) -> Result<(), ClientError> {
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::AddPairing as u8)
            .push(TlvTag::IDENTIFIER, id.to_vec())
            .push(TlvTag::PUBLIC_KEY, ltpk.to_vec())
            .push_u8(TlvTag::PERMISSIONS, permissions.as_u8());
        let resp = self
            .send_request("POST", "/pairings", Some(CONTENT_TYPE_TLV8), &req.encode())
            .await?;
        let tlv = decode_tlv_checking_error(&resp.body)?;
        expect_state(&tlv, 0x02)
    }

    /// Sends `POST /pairings` (`RemovePairing`).
    pub async fn remove_pairing(&mut self, id: &[u8]) -> Result<(), ClientError> {
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::RemovePairing as u8)
            .push(TlvTag::IDENTIFIER, id.to_vec());
        let resp = self
            .send_request("POST", "/pairings", Some(CONTENT_TYPE_TLV8), &req.encode())
            .await?;
        let tlv = decode_tlv_checking_error(&resp.body)?;
        expect_state(&tlv, 0x02)
    }

    /// Awaits the next unsolicited `EVENT/1.0 200 OK` push notification from the bridge.
    pub async fn recv_event(&mut self) -> Result<Value, ClientError> {
        if let Some(ev) = self.queued_events.pop_front() {
            return Ok(serde_json::from_slice(&ev.body)?);
        }
        let msg = self.read_next_message().await?;
        if msg.is_event() {
            return Ok(serde_json::from_slice(&msg.body)?);
        }
        Err(ClientError::Protocol(format!(
            "expected EVENT/1.0 frame, got {} {}",
            msg.protocol, msg.status
        )))
    }

    /// Sends a raw HTTP/1.1 request over the current transport (plaintext or encrypted)
    /// and returns the matching HTTP/1.1 response, buffering any interleaved `EVENT/1.0` frames.
    pub async fn send_request(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HapClientMessage, ClientError> {
        let wire = encode_hap_request(method, target, content_type, body);
        match &mut self.transport {
            ClientTransport::Plaintext => {
                self.stream.write_all(&wire).await?;
                self.stream.flush().await?;
            }
            ClientTransport::Encrypted { writer, .. } => {
                writer.write_encrypted(&mut self.stream, &wire).await?;
            }
        }

        loop {
            let msg = self.read_next_message().await?;
            if msg.is_event() {
                self.queued_events.push_back(msg);
                continue;
            }
            return Ok(msg);
        }
    }

    async fn read_next_message(&mut self) -> Result<HapClientMessage, ClientError> {
        loop {
            if let Some(msg) = try_parse_client_message(&mut self.read_buf)? {
                return Ok(msg);
            }
            match &mut self.transport {
                ClientTransport::Plaintext => {
                    let mut tmp = [0u8; 2048];
                    let n = self.stream.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(ClientError::Closed);
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                ClientTransport::Encrypted { reader, .. } => {
                    let Some(plain) = reader.read_frame(&mut self.stream).await? else {
                        return Err(ClientError::Closed);
                    };
                    self.read_buf.extend_from_slice(&plain);
                }
            }
        }
    }
}

fn decode_tlv_checking_error(body: &[u8]) -> Result<TlvList, ClientError> {
    let tlv = TlvList::decode(body)?;
    if let Some(err_byte) = tlv.get_u8(TlvTag::ERROR)? {
        let code = TlvErrorCode::try_from(err_byte)?;
        return Err(ClientError::PairingError(code));
    }
    Ok(tlv)
}

/// Authenticates the accessory's Pair-Verify M2 proof against the pinned pairing.
///
/// HAP R2 Section 6.7 signs `accessory_public || accessory_id || controller_public`
/// with the accessory's long-term Ed25519 key, so verifying that signature with the
/// `AccessoryLTPK` pinned by Pair-Setup is what binds the peer to the paired
/// accessory. This function therefore **fails closed**:
///
/// - no pinned `accessory_ltpk` — nothing can authenticate the peer, so Pair-Verify
///   must not continue (otherwise any LAN man-in-the-middle is accepted silently);
/// - no pinned `accessory_id`, or an identifier that differs from the pinned one —
///   the answering accessory is not the one this controller paired with;
/// - a weak (small-order) pinned key, a malformed signature, or a signature that
///   does not verify under [`VerifyingKey::verify_strict`].
///
/// The only way to skip all of this is the explicit
/// [`ControllerIdentity::accept_unverified_accessory_for_testing`] opt-out.
fn verify_pair_verify_m2(
    identity: &ControllerIdentity,
    accessory_public: &[u8; 32],
    controller_public: &[u8; 32],
    accessory_id: &[u8],
    signature: &[u8],
) -> Result<(), ClientError> {
    if identity.accepts_unverified_accessory() {
        tracing::warn!(
            "Pair-Verify is running with accessory authentication disabled \
             (accept_unverified_accessory_for_testing); the peer is NOT authenticated"
        );
        return Ok(());
    }

    let Some(expected_ltpk) = identity.accessory_ltpk else {
        return Err(ClientError::Protocol(
            "pair-verify requires a pinned accessory LTPK; run pair_setup first (an \
             unpinned controller would accept any LAN man-in-the-middle)"
                .to_string(),
        ));
    };
    let Some(expected_id) = identity.accessory_id.as_deref() else {
        return Err(ClientError::Protocol(
            "pair-verify requires a pinned accessory identifier; run pair_setup first".to_string(),
        ));
    };
    // Constant-time comparison of the identifiers (HAP R2 Section 6.7).
    if accessory_id.len() != expected_id.len() || accessory_id.ct_eq(expected_id).unwrap_u8() != 1 {
        return Err(ClientError::Protocol(
            "pair-verify accessory identifier does not match the pinned pairing".to_string(),
        ));
    }

    let verifying_key =
        VerifyingKey::from_bytes(&expected_ltpk).map_err(|_| CryptoError::SignatureInvalid)?;
    if verifying_key.is_weak() {
        return Err(CryptoError::SignatureInvalid.into());
    }
    let accessory_signature =
        Signature::from_slice(signature).map_err(|_| CryptoError::SignatureInvalid)?;
    let mut accessory_info = Vec::with_capacity(32 + accessory_id.len() + 32);
    accessory_info.extend_from_slice(accessory_public);
    accessory_info.extend_from_slice(accessory_id);
    accessory_info.extend_from_slice(controller_public);
    verifying_key
        .verify_strict(&accessory_info, &accessory_signature)
        .map_err(|_| CryptoError::SignatureInvalid.into())
}

fn expect_state(tlv: &TlvList, expected: u8) -> Result<(), ClientError> {
    let actual = tlv.require_u8(TlvTag::STATE)?;
    if actual != expected {
        return Err(ClientError::Protocol(format!(
            "expected TLV state {expected}, got {actual}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESSORY_PUBLIC: [u8; 32] = [9u8; 32];
    const CONTROLLER_PUBLIC: [u8; 32] = [4u8; 32];
    const ACCESSORY_ID: &[u8] = b"02:AA:BB:CC:DD:EE";

    /// Signs the HAP R2 Section 6.7 Pair-Verify M2 proof with a fresh accessory key.
    fn accessory_proof(accessory_id: &[u8]) -> (SigningKey, Vec<u8>) {
        let signing_key = SigningKey::generate(&mut rand_core::OsRng);
        let mut info = Vec::new();
        info.extend_from_slice(&ACCESSORY_PUBLIC);
        info.extend_from_slice(accessory_id);
        info.extend_from_slice(&CONTROLLER_PUBLIC);
        let signature = signing_key.sign(&info).to_bytes().to_vec();
        (signing_key, signature)
    }

    fn pinned_identity(signing_key: &SigningKey, accessory_id: &[u8]) -> ControllerIdentity {
        let mut identity = ControllerIdentity::generate(b"controller");
        identity.accessory_ltpk = Some(signing_key.verifying_key().to_bytes());
        identity.accessory_id = Some(accessory_id.to_vec());
        identity
    }

    #[test]
    fn pair_verify_fails_closed_without_a_pinned_ltpk() {
        // A freshly generated identity (or one restored without an LTPK) must never
        // complete Pair-Verify: whoever answers would be accepted silently.
        let identity = ControllerIdentity::generate(b"unpinned-controller");
        assert!(identity.accessory_ltpk.is_none());
        let (_key, signature) = accessory_proof(ACCESSORY_ID);
        let error = verify_pair_verify_m2(
            &identity,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            ACCESSORY_ID,
            &signature,
        )
        .expect_err("an unpinned controller must not authenticate an accessory");
        assert!(
            matches!(&error, ClientError::Protocol(message) if message.contains("LTPK")),
            "expected a pinned-LTPK protocol error, got {error}"
        );
    }

    #[test]
    fn pair_verify_fails_closed_without_a_pinned_accessory_identifier() {
        let (accessory_key, signature) = accessory_proof(ACCESSORY_ID);
        let mut identity = ControllerIdentity::generate(b"half-pinned-controller");
        identity.accessory_ltpk = Some(accessory_key.verifying_key().to_bytes());
        let error = verify_pair_verify_m2(
            &identity,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            ACCESSORY_ID,
            &signature,
        )
        .expect_err("a controller without a pinned identifier must fail closed");
        assert!(
            matches!(&error, ClientError::Protocol(message) if message.contains("identifier")),
            "expected a pinned-identifier protocol error, got {error}"
        );
    }

    #[test]
    fn pair_verify_rejects_an_accessory_identifier_that_is_not_the_pinned_one() {
        let (accessory_key, signature) = accessory_proof(b"02:11:22:33:44:55");
        let identity = pinned_identity(&accessory_key, ACCESSORY_ID);
        let error = verify_pair_verify_m2(
            &identity,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            b"02:11:22:33:44:55",
            &signature,
        )
        .expect_err("a different accessory identifier must be rejected");
        assert!(
            matches!(&error, ClientError::Protocol(message) if message.contains("does not match")),
            "expected an identifier-mismatch protocol error, got {error}"
        );
    }

    #[test]
    fn pair_verify_accepts_a_proof_signed_by_the_pinned_accessory_key() {
        let (accessory_key, signature) = accessory_proof(ACCESSORY_ID);
        let identity = pinned_identity(&accessory_key, ACCESSORY_ID);
        verify_pair_verify_m2(
            &identity,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            ACCESSORY_ID,
            &signature,
        )
        .expect("the pinned accessory's own proof must verify");
    }

    #[test]
    fn pair_verify_rejects_a_proof_from_an_unpinned_key() {
        // A man-in-the-middle signs a perfectly well-formed proof with its own key:
        // only the pinned LTPK may accept it.
        let (pinned_key, _pinned_signature) = accessory_proof(ACCESSORY_ID);
        let (_attacker_key, attacker_signature) = accessory_proof(ACCESSORY_ID);
        let identity = pinned_identity(&pinned_key, ACCESSORY_ID);
        let error = verify_pair_verify_m2(
            &identity,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            ACCESSORY_ID,
            &attacker_signature,
        )
        .expect_err("a proof signed by another key must be rejected");
        assert!(
            matches!(error, ClientError::Crypto(CryptoError::SignatureInvalid)),
            "expected SignatureInvalid, got {error}"
        );
    }

    #[test]
    fn pair_verify_rejects_a_malformed_signature_and_a_weak_pinned_key() {
        let (accessory_key, signature) = accessory_proof(ACCESSORY_ID);
        let identity = pinned_identity(&accessory_key, ACCESSORY_ID);
        let error = verify_pair_verify_m2(
            &identity,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            ACCESSORY_ID,
            &signature[..32],
        )
        .expect_err("a truncated signature must be rejected");
        assert!(matches!(
            error,
            ClientError::Crypto(CryptoError::SignatureInvalid)
        ));

        // The Ed25519 identity point (y = 1, x = 0) is a small-order key.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let mut weak_identity = ControllerIdentity::generate(b"weak-pin");
        weak_identity.accessory_ltpk = Some(weak);
        weak_identity.accessory_id = Some(ACCESSORY_ID.to_vec());
        let error = verify_pair_verify_m2(
            &weak_identity,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            ACCESSORY_ID,
            &signature,
        )
        .expect_err("a weak pinned LTPK must be rejected before any signature is trusted");
        assert!(matches!(
            error,
            ClientError::Crypto(CryptoError::SignatureInvalid)
        ));
    }

    #[test]
    fn the_testing_opt_out_is_off_by_default_and_explicitly_named() {
        let identity = ControllerIdentity::generate(b"controller");
        assert!(!identity.accepts_unverified_accessory());
        let opted_out = identity.accept_unverified_accessory_for_testing();
        assert!(opted_out.accepts_unverified_accessory());

        // Only with the explicit opt-out may an unauthenticated peer be accepted.
        let (_key, signature) = accessory_proof(ACCESSORY_ID);
        verify_pair_verify_m2(
            &opted_out,
            &ACCESSORY_PUBLIC,
            &CONTROLLER_PUBLIC,
            ACCESSORY_ID,
            &signature,
        )
        .expect("the explicit testing opt-out skips accessory authentication");
    }
}
