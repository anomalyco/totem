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
use serde_json::Value;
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
}

impl ControllerIdentity {
    pub fn generate(id: impl Into<Vec<u8>>) -> Self {
        Self {
            id: id.into(),
            signing_key: SigningKey::generate(&mut rand::rngs::OsRng),
            accessory_id: None,
            accessory_ltpk: None,
        }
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
        let encrypted_m5 =
            chacha20_encrypt(enc_key.as_bytes(), &nonce_m5, &[], &sub_m5.encode())?;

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
        let acc_ltpk: [u8; 32] = acc_ltpk_slice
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
    pub async fn pair_verify(&mut self) -> Result<(), ClientError> {
        let client_sk = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let client_pk = X25519PublicKey::from(&client_sk);

        // M1 -> M2
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, client_pk.as_bytes().to_vec());
        let resp_m2 = self
            .send_request("POST", "/pair-verify", Some(CONTENT_TYPE_TLV8), &m1.encode())
            .await?;
        let tlv_m2 = decode_tlv_checking_error(&resp_m2.body)?;
        expect_state(&tlv_m2, 0x02)?;

        let acc_pk_slice = tlv_m2.require(TlvTag::PUBLIC_KEY)?;
        let acc_pk_bytes: [u8; 32] = acc_pk_slice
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
        let plaintext_m2 =
            chacha20_decrypt(session_key.as_bytes(), &nonce_m2, &[], encrypted_m2)?;
        let sub_m2 = TlvList::decode(&plaintext_m2)?;

        let acc_id = sub_m2.require(TlvTag::IDENTIFIER)?;
        let acc_sig_slice = sub_m2.require(TlvTag::SIGNATURE)?;
        if let Some(expected_ltpk) = self.identity.accessory_ltpk {
            let acc_vk = VerifyingKey::from_bytes(&expected_ltpk)
                .map_err(|_| CryptoError::SignatureInvalid)?;
            let acc_sig =
                Signature::from_slice(acc_sig_slice).map_err(|_| CryptoError::SignatureInvalid)?;
            let mut acc_info = Vec::with_capacity(32 + acc_id.len() + 32);
            acc_info.extend_from_slice(&acc_pk_bytes);
            acc_info.extend_from_slice(acc_id);
            acc_info.extend_from_slice(client_pk.as_bytes());
            acc_vk
                .verify(&acc_info, &acc_sig)
                .map_err(|_| CryptoError::SignatureInvalid)?;
        }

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
            .send_request("POST", "/pair-verify", Some(CONTENT_TYPE_TLV8), &m3.encode())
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

fn expect_state(tlv: &TlvList, expected: u8) -> Result<(), ClientError> {
    let actual = tlv.require_u8(TlvTag::STATE)?;
    if actual != expected {
        return Err(ClientError::Protocol(format!(
            "expected TLV state {expected}, got {actual}"
        )));
    }
    Ok(())
}
