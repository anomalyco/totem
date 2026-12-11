//! Hardened async HAP-IP Controller (client) transport.
//!
//! Reuses the audited clean-room primitives from `totem-adapter-homekit`
//! ([`totem_adapter_homekit::crypto`], [`totem_adapter_homekit::http`],
//! [`totem_adapter_homekit::session`], [`totem_adapter_homekit::tlv8`]) and adds
//! the Controller-side hardening this direction needs:
//!
//! - Egress is validated against a [`EgressPolicy`] **before** `TcpStream::connect`,
//!   so a misconfigured or hostile target (cloud metadata, public internet) never
//!   opens a socket.
//! - Pair-Verify *always* requires a known `AccessoryLTPK`, *always* verifies the
//!   accessory Ed25519 signature with `verify_strict`, rejects weak (small-order)
//!   accessory keys and compares the accessory identifier in constant time — there
//!   is no code path that skips verification.
//! - The encrypted session is owned by a dedicated reader task, so
//!   [`HapFrameReader::read_frame`] is never cancelled mid-frame; responses are
//!   correlated through a single in-flight `oneshot` and `EVENT/1.0` pushes go to
//!   a bounded channel.
//! - All request paths are serialized by a `tokio::sync::Mutex` acquired under the
//!   same hard per-request timeout as the exchange; a timeout poisons the session,
//!   shuts the write half down before releasing the lock and makes queued callers
//!   fail fast. Dropping a request future mid-flight poisons the session too.
//! - Every plaintext (pre-Pair-Verify) exchange has one overall deadline
//!   ([`PLAINTEXT_EXCHANGE_TIMEOUT`]) covering the write *and* the whole read loop,
//!   so a device that dribbles bytes can never keep pairing in flight forever.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ed25519_dalek::{Signature, VerifyingKey};
use parking_lot::Mutex as SyncMutex;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use totem_adapter_homekit::crypto::{
    chacha20_decrypt, chacha20_encrypt, hap_label_nonce, hkdf_sha512_32, CryptoError, SrpClient,
    SymmetricKey,
};
use totem_adapter_homekit::http::{
    encode_hap_request, try_parse_client_message, HapClientMessage, HttpError,
    CONTENT_TYPE_HAP_JSON, CONTENT_TYPE_TLV8, MAX_BODY_BYTES, MAX_HEADER_BYTES,
};
use totem_adapter_homekit::session::{HapFrameReader, HapFrameWriter, SessionError};
use totem_adapter_homekit::store::validate_setup_code;
use totem_adapter_homekit::tlv8::{
    PairingMethod, PairingPermissions, TlvError, TlvErrorCode, TlvList, TlvTag,
};
use totem_adapter_sdk::http::{canonical_ip, is_cloud_metadata_ip, EgressPolicy};
use totem_adapter_sdk::SdkError;

use crate::store::{
    ControllerIdentity, ControllerPairingStore, ControllerStoreError, PairedAccessory,
    MAX_ACCESSORY_ID_LEN,
};

/// Maximum bytes buffered while reassembling one HAP HTTP message.
pub const MAX_READ_BUF_BYTES: usize = MAX_HEADER_BYTES + MAX_BODY_BYTES + 4096;

/// Capacity of the bounded `EVENT/1.0` push channel.
pub const EVENT_CHANNEL_CAPACITY: usize = 256;

/// Hard per-request timeout for writes, reads and pairing round-trips.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Overall deadline for one plaintext (pre-Pair-Verify) request/response exchange.
///
/// Unlike [`REQUEST_TIMEOUT`], which is applied per read, this bounds the *whole*
/// exchange — the write plus every read needed to reassemble one response — so a
/// hostile device that dribbles one byte at a time can never keep Pair-Setup or
/// Pair-Verify (and the `plain` mutex they hold) in flight indefinitely.
pub const PLAINTEXT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// TCP connect timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum `(aid, iid)` pairs sent in a single `PUT /characteristics` subscription.
pub const MAX_SUBSCRIPTIONS_PER_REQUEST: usize = 64;

/// Maximum `(aid, iid)` pairs asked for in a single `GET /characteristics`.
pub const MAX_IDS_PER_REQUEST: usize = 64;

/// Maximum pairing records accepted from one `POST /pairings` List Pairings response.
pub const MAX_PAIRING_RECORDS: usize = 64;

/// Maximum length of a `ControllerPairingID` this Controller will encode or accept in
/// a `POST /pairings` exchange.
pub const MAX_PAIRING_IDENTIFIER_LEN: usize = MAX_ACCESSORY_ID_LEN;

/// Exact length of a HAP `PublicKey` (Ed25519 `ControllerLTPK`).
pub const PAIRING_PUBLIC_KEY_LEN: usize = 32;

/// One pairing record as advertised by an accessory's `List Pairings` response.
///
/// HAP R2 Section 6.9.4 returns one `{Identifier, PublicKey, Permissions}` record per
/// paired controller, with consecutive records delimited by the TLV8 `0xFF`
/// separator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRecord {
    /// `ControllerPairingID` of the paired controller.
    pub identifier: Vec<u8>,
    /// Ed25519 `ControllerLTPK` of the paired controller.
    pub public_key: Vec<u8>,
    /// Permission level granted to that controller.
    pub permissions: PairingPermissions,
}

/// Default strictly-local CIDR allowlist (RFC 1918, loopback, link-local, ULA).
pub const LOCAL_ONLY_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// Builds the default [`EgressPolicy`] used by the Controller adapter.
///
/// Cloud metadata addresses stay blocked even though they fall inside link-local
/// space, because `allow_cloud_metadata` defaults to `false`.
pub fn local_only_policy() -> EgressPolicy {
    EgressPolicy::local_only(LOCAL_ONLY_CIDRS.iter().copied())
}

/// Errors returned by the hardened HAP-IP Controller transport.
#[derive(Debug, Error)]
pub enum ControllerError {
    #[error("outbound egress denied: {0}")]
    EgressDenied(String),

    #[error("i/o error on HAP connection: {0}")]
    Io(#[from] std::io::Error),

    #[error("HAP HTTP framing error: {0}")]
    Http(#[from] HttpError),

    #[error("TLV8 error: {0}")]
    Tlv(#[from] TlvError),

    #[error("HAP crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("HAP session framing error: {0}")]
    Session(#[from] SessionError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("HAP pairing failed with error code {0:?}")]
    Pairing(TlvErrorCode),

    #[error("controller store error: {0}")]
    Store(#[from] ControllerStoreError),

    #[error("HAP protocol error: {0}")]
    Protocol(String),

    #[error("unexpected HAP HTTP status {status}")]
    HttpStatus { status: u16 },

    #[error("HAP characteristic {aid}.{iid} failed with status {status}")]
    CharacteristicStatus { aid: u64, iid: u64, status: i64 },

    #[error("connection closed by accessory")]
    Closed,

    #[error("timed out: {0}")]
    Timeout(String),

    #[error("accessory is not paired: {0}")]
    NotPaired(String),

    #[error(
        "refusing to mount {attempted} Things: this controller instance may mount at most \
         {limit} distinct Thing paths in total"
    )]
    MountLimitExceeded { limit: usize, attempted: usize },
}

impl ControllerError {
    /// Stable machine-readable error code for Totem error payloads.
    pub fn code(&self) -> &'static str {
        match self {
            Self::EgressDenied(_) => "egress_denied",
            Self::Io(_) => "io_error",
            Self::Http(_) | Self::Session(_) => "framing_error",
            Self::Tlv(_) | Self::Pairing(_) => "pairing_error",
            Self::Crypto(_) => "crypto_error",
            Self::Json(_) => "invalid_payload",
            Self::Store(_) => "store_error",
            Self::Protocol(_) => "protocol_error",
            Self::HttpStatus { .. } | Self::CharacteristicStatus { .. } => "http_status",
            Self::Closed => "disconnected",
            Self::Timeout(_) => "timeout",
            Self::NotPaired(_) => "not_paired",
            Self::MountLimitExceeded { .. } => "mount_limit_exceeded",
        }
    }
}

/// Plaintext (pre-upgrade) HAP transport state.
struct PlainTransport {
    stream: TcpStream,
    read_buf: Vec<u8>,
}

/// One established encrypted HAP session (writer + reader task coordination).
struct HapSession {
    /// `None` once the session is poisoned: every later request fails before
    /// touching the socket. Dropping the half shuts down the write side of TCP.
    write_half: tokio::sync::Mutex<Option<OwnedWriteHalf>>,
    writer: tokio::sync::Mutex<HapFrameWriter>,
    request_lock: tokio::sync::Mutex<()>,
    /// The in-flight request's response, with the place the reader read it at.
    pending: SyncMutex<Option<oneshot::Sender<(u64, HapClientMessage)>>>,
    poisoned: AtomicBool,
    close_tx: watch::Sender<bool>,
    cancel: CancellationToken,
    reader: SyncMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl HapSession {
    /// Returns `true` once this session must not be used again.
    fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst) || *self.close_tx.borrow()
    }

    /// Sends one encrypted HAP request and awaits its correlated HTTP/1.1 response.
    ///
    /// The request lock is acquired under the same hard timeout as the exchange, so
    /// a queue behind a wedged session can never block unboundedly. A timed-out or
    /// failed exchange poisons the session *and* shuts the write half down before
    /// releasing the lock, so queued callers fail fast without writing a frame.
    async fn request(
        &self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<(u64, HapClientMessage), ControllerError> {
        if self.is_poisoned() {
            return Err(ControllerError::Closed);
        }
        let wire = encode_hap_request(method, target, content_type, body);

        let _request_guard =
            match tokio::time::timeout(REQUEST_TIMEOUT, self.request_lock.lock()).await {
                Ok(guard) => guard,
                Err(_) => {
                    return Err(ControllerError::Timeout(
                        "timed out waiting for the in-flight HAP request".to_string(),
                    ))
                }
            };

        // Re-check after acquiring the lock: the session may have been poisoned
        // while this caller was queued, and nothing may be written in that case.
        if self.is_poisoned() {
            return Err(ControllerError::Closed);
        }

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock();
            if pending.is_some() {
                return Err(ControllerError::Protocol(
                    "another HAP request is already in flight".to_string(),
                ));
            }
            *pending = Some(tx);
        }
        // If the caller drops this future mid-exchange, the guard clears `pending`
        // and poisons the session instead of leaving a stale correlation slot and a
        // response that could be delivered to the wrong request.
        let in_flight = InFlightRequest::new(self);

        let exchange = async {
            let mut writer = self.writer.lock().await;
            // Another holder may have poisoned the session between the
            // `request_lock` re-check and this writer acquisition.
            if self.is_poisoned() {
                return Err(ControllerError::Closed);
            }
            {
                let mut half_guard = self.write_half.lock().await;
                let Some(half) = half_guard.as_mut() else {
                    return Err(ControllerError::Closed);
                };
                writer.write_encrypted(half, &wire).await?;
            }
            rx.await.map_err(|_| ControllerError::Closed)
        };

        match tokio::time::timeout(REQUEST_TIMEOUT, exchange).await {
            Ok(Ok(message)) => {
                in_flight.disarm();
                Ok(message)
            }
            Ok(Err(error)) => {
                self.poison();
                Err(error)
            }
            Err(_) => {
                // Still holding `_request_guard`: poisoning here (which takes and
                // drops the write half) guarantees a queued request cannot reuse a
                // socket whose request/response pairing is now unknown.
                self.poison();
                Err(ControllerError::Timeout(
                    "HAP request exceeded the per-request timeout".to_string(),
                ))
            }
        }
    }

    /// Marks the session unusable, stops its reader and shuts down the write half.
    fn poison(&self) {
        self.poisoned.store(true, Ordering::SeqCst);
        self.cancel.cancel();
        let _ = self.close_tx.send(true);
        let _ = self.pending.lock().take();
        if let Some(task) = self.reader.lock().take() {
            task.abort();
        }
        // Dropping an `OwnedWriteHalf` shuts down the write side of the socket, so
        // the peer sees EOF and no later request can append a frame.
        if let Ok(mut half) = self.write_half.try_lock() {
            *half = None;
        }
    }

    /// Subscribes to session termination.
    fn closed(&self) -> watch::Receiver<bool> {
        self.close_tx.subscribe()
    }
}

/// RAII guard for one in-flight request.
///
/// Dropping it without [`InFlightRequest::disarm`] means the request future was
/// cancelled (caller drop / task abort) while awaiting the accessory's response:
/// the correlation slot is cleared and the session is poisoned, because a late
/// response can no longer be matched to a live caller.
struct InFlightRequest<'a> {
    session: &'a HapSession,
    armed: bool,
}

impl<'a> InFlightRequest<'a> {
    fn new(session: &'a HapSession) -> Self {
        Self {
            session,
            armed: true,
        }
    }

    /// Disarms the guard after a cleanly completed exchange.
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightRequest<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.session.pending.lock().take();
            self.session.poison();
        }
    }
}

impl Drop for HapSession {
    fn drop(&mut self) {
        self.cancel.cancel();
        let _ = self.close_tx.send(true);
        if let Some(task) = self.reader.lock().take() {
            task.abort();
        }
    }
}

struct ClientInner {
    addr: SocketAddr,
    policy: EgressPolicy,
    identity: Arc<ControllerIdentity>,
    plain: tokio::sync::Mutex<Option<PlainTransport>>,
    /// Overall deadline for one plaintext pairing exchange.
    plain_deadline: Duration,
    session: SyncMutex<Option<Arc<HapSession>>>,
    event_tx: mpsc::Sender<(u64, Value)>,
    event_rx: tokio::sync::Mutex<Option<mpsc::Receiver<(u64, Value)>>>,
}

/// Hardened HAP-IP Controller client bound to a single accessory address.
pub struct HapClient {
    inner: Arc<ClientInner>,
}

impl HapClient {
    /// Validates `addr` against `policy` and opens a plaintext HAP connection.
    pub async fn connect(
        addr: SocketAddr,
        policy: EgressPolicy,
        identity: Arc<ControllerIdentity>,
    ) -> Result<Self, ControllerError> {
        check_target(&policy, addr)?;

        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| ControllerError::Timeout("TCP connect timed out".to_string()))??;
        stream.set_nodelay(true)?;

        let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        Ok(Self {
            inner: Arc::new(ClientInner {
                addr,
                policy,
                identity,
                plain: tokio::sync::Mutex::new(Some(PlainTransport {
                    stream,
                    read_buf: Vec::with_capacity(4096),
                })),
                plain_deadline: PLAINTEXT_EXCHANGE_TIMEOUT,
                session: SyncMutex::new(None),
                event_tx,
                event_rx: tokio::sync::Mutex::new(Some(event_rx)),
            }),
        })
    }

    /// Target address this client was created for.
    pub fn addr(&self) -> SocketAddr {
        self.inner.addr
    }

    /// Active [`EgressPolicy`].
    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.inner.policy
    }

    /// Returns `true` once the connection has completed Pair-Verify M4.
    pub fn is_encrypted(&self) -> bool {
        self.inner.session.lock().is_some()
    }

    /// Takes the bounded `EVENT/1.0` receiver (callable exactly once).
    ///
    /// Each push comes with the place the reader read it at, counted over every message on
    /// the connection, so it can be ordered against a write's response
    /// ([`HapClient::put_characteristics_positioned`]).
    pub async fn take_event_rx(&self) -> Option<mpsc::Receiver<(u64, Value)>> {
        self.inner.event_rx.lock().await.take()
    }

    /// Resolves when the encrypted session ends (peer close, error or poison).
    pub async fn wait_closed(&self) {
        let session = self.inner.session.lock().clone();
        let Some(session) = session else {
            return;
        };
        let mut closed = session.closed();
        while !*closed.borrow_and_update() {
            if closed.changed().await.is_err() {
                return;
            }
        }
    }

    /// Runs HAP Pair-Setup (M1–M6), verifies the accessory signature and persists
    /// the learned `(accessory_id, ltpk)` pair.
    pub async fn pair_setup(
        &self,
        setup_code: &str,
        label: &str,
        store: &dyn ControllerPairingStore,
    ) -> Result<PairedAccessory, ControllerError> {
        validate_setup_code(setup_code).map_err(|_| {
            ControllerError::Protocol("setup code must match the XXX-XX-XXX format".to_string())
        })?;

        // M1 -> M2
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let m2 = self.post_pairing_tlv("/pair-setup", &m1).await?;
        expect_state(&m2, 0x02)?;
        let salt = m2.require(TlvTag::SALT)?.to_vec();
        let server_public = m2.require(TlvTag::PUBLIC_KEY)?.to_vec();

        // M3 -> M4: 3072-bit SRP modular exponentiation runs on a blocking thread.
        let code = Zeroizing::new(setup_code.to_string());
        let srp = tokio::task::spawn_blocking(move || {
            SrpClient::respond(code.as_str(), &salt, &server_public)
        })
        .await
        .map_err(|_| ControllerError::Protocol("SRP worker task failed".to_string()))??;

        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::PROOF, srp.client_proof().to_vec());
        let m4 = self.post_pairing_tlv("/pair-setup", &m3).await?;
        expect_state(&m4, 0x04)?;
        let session_key = srp.verify_server_proof(m4.require(TlvTag::PROOF)?)?;

        // M5 -> M6
        let encrypt_key = hkdf_sha512_32(
            &session_key,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )?;
        let sign_key = hkdf_sha512_32(
            &session_key,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        )?;
        let identity = Arc::clone(&self.inner.identity);
        let ltpk = identity.ltpk();
        let mut controller_info = Vec::with_capacity(32 + identity.id().len() + 32);
        controller_info.extend_from_slice(sign_key.as_bytes());
        controller_info.extend_from_slice(identity.id());
        controller_info.extend_from_slice(&ltpk);
        let signature = identity.sign(&controller_info);

        let mut sub_m5 = TlvList::new();
        sub_m5
            .push(TlvTag::IDENTIFIER, identity.id().to_vec())
            .push(TlvTag::PUBLIC_KEY, ltpk.to_vec())
            .push(TlvTag::SIGNATURE, signature.to_bytes().to_vec());
        let encrypted_m5 = chacha20_encrypt(
            encrypt_key.as_bytes(),
            &hap_label_nonce(b"PS-Msg05"),
            &[],
            &sub_m5.encode(),
        )?;

        let mut m5 = TlvList::new();
        m5.push_u8(TlvTag::STATE, 0x05)
            .push(TlvTag::ENCRYPTED_DATA, encrypted_m5);
        let m6 = self.post_pairing_tlv("/pair-setup", &m5).await?;
        expect_state(&m6, 0x06)?;

        let plaintext = chacha20_decrypt(
            encrypt_key.as_bytes(),
            &hap_label_nonce(b"PS-Msg06"),
            &[],
            m6.require(TlvTag::ENCRYPTED_DATA)?,
        )?;
        let sub_m6 = TlvList::decode(&plaintext)?;
        let accessory_id = sub_m6.require(TlvTag::IDENTIFIER)?.to_vec();
        let accessory_ltpk_slice = sub_m6.require(TlvTag::PUBLIC_KEY)?;
        let accessory_ltpk: [u8; 32] =
            accessory_ltpk_slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: accessory_ltpk_slice.len(),
                })?;

        // Verify the accessory's self-signature over AccessoryLTPK before pinning it.
        let accessory_sign_key = hkdf_sha512_32(
            &session_key,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )?;
        let accessory_signature = Signature::from_slice(sub_m6.require(TlvTag::SIGNATURE)?)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let mut accessory_info = Vec::with_capacity(32 + accessory_id.len() + 32);
        accessory_info.extend_from_slice(accessory_sign_key.as_bytes());
        accessory_info.extend_from_slice(&accessory_id);
        accessory_info.extend_from_slice(&accessory_ltpk);
        verify_accessory_signature(&accessory_ltpk, &accessory_info, &accessory_signature)?;

        if accessory_id.is_empty() || accessory_id.len() > MAX_ACCESSORY_ID_LEN {
            return Err(ControllerError::Protocol(
                "accessory pairing identifier has an invalid length".to_string(),
            ));
        }

        let paired = PairedAccessory::new(accessory_id, accessory_ltpk, label)?;
        store.put_accessory(paired.clone())?;
        Ok(paired)
    }

    /// Runs HAP Pair-Verify (M1–M4) and upgrades this connection to ChaCha20-Poly1305.
    ///
    /// `expected_ltpk` and `expected_accessory_id` come from the adapter-owned
    /// store and are mandatory: verification is never skipped, and the accessory
    /// identifier is compared in constant time.
    pub async fn pair_verify(
        &self,
        expected_accessory_id: &[u8],
        expected_ltpk: &[u8; 32],
    ) -> Result<(), ControllerError> {
        if expected_accessory_id.is_empty() {
            return Err(ControllerError::Protocol(
                "expected accessory identifier must not be empty".to_string(),
            ));
        }

        let client_secret = EphemeralSecret::random_from_rng(rand_core::OsRng);
        let client_public = X25519PublicKey::from(&client_secret);

        // M1 -> M2
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, client_public.as_bytes().to_vec());
        let m2 = self.post_pairing_tlv("/pair-verify", &m1).await?;
        expect_state(&m2, 0x02)?;

        let accessory_public_slice = m2.require(TlvTag::PUBLIC_KEY)?;
        let accessory_public: [u8; 32] =
            accessory_public_slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: accessory_public_slice.len(),
                })?;
        let encrypted_m2 = m2.require(TlvTag::ENCRYPTED_DATA)?;

        let accessory_public_key = X25519PublicKey::from(accessory_public);
        let shared = client_secret.diffie_hellman(&accessory_public_key);
        if !shared.was_contributory() {
            return Err(ControllerError::Crypto(CryptoError::WeakSharedSecret));
        }
        let shared_secret = SymmetricKey(*shared.as_bytes());

        let session_key = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )?;
        let plaintext_m2 = chacha20_decrypt(
            session_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg02"),
            &[],
            encrypted_m2,
        )?;
        let sub_m2 = TlvList::decode(&plaintext_m2)?;
        let accessory_id = sub_m2.require(TlvTag::IDENTIFIER)?;

        // Constant-time accessory identifier check (never skipped).
        if accessory_id.len() != expected_accessory_id.len()
            || accessory_id.ct_eq(expected_accessory_id).unwrap_u8() != 1
        {
            return Err(ControllerError::Protocol(
                "pair-verify accessory identifier does not match the pinned pairing".to_string(),
            ));
        }

        // Always verify the accessory Ed25519 signature with the pinned LTPK.
        let accessory_signature = Signature::from_slice(sub_m2.require(TlvTag::SIGNATURE)?)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let mut accessory_info = Vec::with_capacity(32 + accessory_id.len() + 32);
        accessory_info.extend_from_slice(&accessory_public);
        accessory_info.extend_from_slice(accessory_id);
        accessory_info.extend_from_slice(client_public.as_bytes());
        verify_accessory_signature(expected_ltpk, &accessory_info, &accessory_signature)?;

        // M3 -> M4
        let identity = Arc::clone(&self.inner.identity);
        let mut controller_info = Vec::with_capacity(32 + identity.id().len() + 32);
        controller_info.extend_from_slice(client_public.as_bytes());
        controller_info.extend_from_slice(identity.id());
        controller_info.extend_from_slice(&accessory_public);
        let controller_signature = identity.sign(&controller_info);

        let mut sub_m3 = TlvList::new();
        sub_m3
            .push(TlvTag::IDENTIFIER, identity.id().to_vec())
            .push(TlvTag::SIGNATURE, controller_signature.to_bytes().to_vec());
        let encrypted_m3 = chacha20_encrypt(
            session_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg03"),
            &[],
            &sub_m3.encode(),
        )?;
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::ENCRYPTED_DATA, encrypted_m3);
        let m4 = self.post_pairing_tlv("/pair-verify", &m3).await?;
        expect_state(&m4, 0x04)?;

        // HAP R2 Table 6-15 transport keys.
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

        self.upgrade(read_key, write_key).await
    }

    /// `GET /accessories` — the HAP accessory database.
    pub async fn get_accessories(&self) -> Result<Value, ControllerError> {
        let message = self.request("GET", "/accessories", None, &[]).await?;
        if message.status != 200 {
            return Err(ControllerError::HttpStatus {
                status: message.status,
            });
        }
        Ok(serde_json::from_slice(&message.body)?)
    }

    /// `GET /characteristics?id=aid.iid,...`.
    pub async fn get_characteristics(&self, ids: &[(u64, u64)]) -> Result<Value, ControllerError> {
        if ids.is_empty() || ids.len() > MAX_IDS_PER_REQUEST {
            return Err(ControllerError::Protocol(format!(
                "characteristic read requires 1..={MAX_IDS_PER_REQUEST} ids"
            )));
        }
        let target = format!("/characteristics?id={}", join_ids(ids));
        let message = self.request("GET", &target, None, &[]).await?;
        if message.status != 200 && message.status != 207 {
            return Err(ControllerError::HttpStatus {
                status: message.status,
            });
        }
        Ok(serde_json::from_slice(&message.body)?)
    }

    /// [`HapClient::get_characteristics`], returning the place the reader read the answer at,
    /// in the same order as the positions [`HapClient::take_event_rx`] delivers.
    pub async fn get_characteristics_positioned(
        &self,
        ids: &[(u64, u64)],
    ) -> Result<(u64, Value), ControllerError> {
        if ids.is_empty() || ids.len() > MAX_IDS_PER_REQUEST {
            return Err(ControllerError::Protocol(format!(
                "characteristic read requires 1..={MAX_IDS_PER_REQUEST} ids"
            )));
        }
        let target = format!("/characteristics?id={}", join_ids(ids));
        let (position, message) = self.request_positioned("GET", &target, None, &[]).await?;
        if message.status != 200 && message.status != 207 {
            return Err(ControllerError::HttpStatus {
                status: message.status,
            });
        }
        Ok((position, serde_json::from_slice(&message.body)?))
    }

    /// Subscribes to `EVENT/1.0` pushes for every `(aid, iid)` in bounded batches.
    pub async fn subscribe_characteristics(
        &self,
        ids: &[(u64, u64)],
    ) -> Result<(), ControllerError> {
        for batch in ids.chunks(MAX_SUBSCRIPTIONS_PER_REQUEST) {
            let characteristics: Vec<Value> = batch
                .iter()
                .map(|(aid, iid)| json!({ "aid": aid, "iid": iid, "ev": true }))
                .collect();
            let body = serde_json::to_vec(&json!({ "characteristics": characteristics }))?;
            let message = self
                .request(
                    "PUT",
                    "/characteristics",
                    Some(CONTENT_TYPE_HAP_JSON),
                    &body,
                )
                .await?;
            Self::ensure_characteristics_ok(&message)?;
        }
        Ok(())
    }

    /// `PUT /characteristics` with a caller-supplied body, verifying per-item status.
    pub async fn put_characteristics(&self, payload: &Value) -> Result<(), ControllerError> {
        self.put_characteristics_positioned(payload)
            .await
            .map(|_| ())
    }

    /// [`HapClient::put_characteristics`], returning the place the reader read the response
    /// at, in the same order as the positions [`HapClient::take_event_rx`] delivers.
    pub async fn put_characteristics_positioned(
        &self,
        payload: &Value,
    ) -> Result<u64, ControllerError> {
        let body = serde_json::to_vec(payload)?;
        let (position, message) = self
            .request_positioned(
                "PUT",
                "/characteristics",
                Some(CONTENT_TYPE_HAP_JSON),
                &body,
            )
            .await?;
        Self::ensure_characteristics_ok(&message)?;
        Ok(position)
    }

    /// `POST /pairings` with the `Remove Pairing` method (HAP R2 Section 6.9.3).
    ///
    /// Revokes `controller_id` on the accessory. The accessory only honours this from
    /// an **Admin** pairing, and answers with an `Authentication` TLV error otherwise
    /// (surfaced as [`ControllerError::Pairing`]).
    ///
    /// The identifier is validated before anything is encoded: an empty or over-long
    /// `ControllerPairingID` is refused rather than sent, so a malformed request can
    /// never accidentally revoke a different pairing.
    pub async fn remove_pairing(&self, controller_id: &[u8]) -> Result<(), ControllerError> {
        let body = encode_remove_pairing(controller_id)?;
        let message = self
            .request("POST", "/pairings", Some(CONTENT_TYPE_TLV8), &body)
            .await?;
        Self::ensure_pairings_ok(&message)?;
        Ok(())
    }

    /// `POST /pairings` with the `List Pairings` method (HAP R2 Section 6.9.4).
    ///
    /// Returns every pairing the accessory currently knows, in the order the accessory
    /// sent them. The response is bounded by [`MAX_PAIRING_RECORDS`] and every record
    /// is validated (non-empty identifier of bounded length, 32-byte Ed25519 public
    /// key, known permission level) before it is returned, so a hostile accessory
    /// cannot grow the Controller's memory or smuggle a malformed record downstream.
    pub async fn list_pairings(&self) -> Result<Vec<PairingRecord>, ControllerError> {
        let body = encode_list_pairings();
        let message = self
            .request("POST", "/pairings", Some(CONTENT_TYPE_TLV8), &body)
            .await?;
        Self::ensure_pairings_ok(&message)?;
        decode_pairing_list(&message.body)
    }

    /// Validates a `POST /pairings` response status and TLV8 error tag.
    fn ensure_pairings_ok(message: &HapClientMessage) -> Result<(), ControllerError> {
        if message.status != 200 {
            return Err(ControllerError::HttpStatus {
                status: message.status,
            });
        }
        // An empty body is a valid success for `Remove Pairing` (HAP R2 Section 6.9.3).
        if message.body.is_empty() {
            return Ok(());
        }
        let decoded = TlvList::decode(&message.body)?;
        if let Some(error) = decoded.get_u8(TlvTag::ERROR)? {
            let code = TlvErrorCode::try_from(error).map_err(|_| {
                ControllerError::Protocol("unknown HAP pairing error code".to_string())
            })?;
            return Err(ControllerError::Pairing(code));
        }
        Ok(())
    }

    fn ensure_characteristics_ok(message: &HapClientMessage) -> Result<(), ControllerError> {
        match message.status {
            204 => Ok(()),
            200 | 207 => {
                let body: Value = serde_json::from_slice(&message.body)?;
                let Some(items) = body.get("characteristics").and_then(Value::as_array) else {
                    return Err(ControllerError::HttpStatus {
                        status: message.status,
                    });
                };
                for item in items {
                    let status = item.get("status").and_then(Value::as_i64).unwrap_or(0);
                    if status != 0 {
                        return Err(ControllerError::CharacteristicStatus {
                            aid: item.get("aid").and_then(Value::as_u64).unwrap_or(0),
                            iid: item.get("iid").and_then(Value::as_u64).unwrap_or(0),
                            status,
                        });
                    }
                }
                Ok(())
            }
            status => Err(ControllerError::HttpStatus { status }),
        }
    }

    async fn request(
        &self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HapClientMessage, ControllerError> {
        Ok(self
            .request_positioned(method, target, content_type, body)
            .await?
            .1)
    }

    /// [`HapClient::request`], also saying where the reader read the response, in the order
    /// it reads every message on the connection (responses and `EVENT/1.0` pushes alike).
    async fn request_positioned(
        &self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<(u64, HapClientMessage), ControllerError> {
        let session = self.inner.session.lock().clone();
        let Some(session) = session else {
            return Err(ControllerError::Protocol(
                "HAP session is not encrypted yet (Pair-Verify must run first)".to_string(),
            ));
        };
        session.request(method, target, content_type, body).await
    }

    /// Sends a plaintext TLV8 pairing request and decodes the TLV8 response.
    async fn post_pairing_tlv(
        &self,
        target: &str,
        tlv: &TlvList,
    ) -> Result<TlvList, ControllerError> {
        let message = self
            .plaintext_request("POST", target, Some(CONTENT_TYPE_TLV8), &tlv.encode())
            .await?;
        if message.status != 200 {
            return Err(ControllerError::HttpStatus {
                status: message.status,
            });
        }
        let decoded = TlvList::decode(&message.body)?;
        if let Some(error) = decoded.get_u8(TlvTag::ERROR)? {
            let code = TlvErrorCode::try_from(error).map_err(|_| {
                ControllerError::Protocol("unknown HAP pairing error code".to_string())
            })?;
            return Err(ControllerError::Pairing(code));
        }
        Ok(decoded)
    }

    /// Sends one request over the plaintext (pre-Pair-Verify) transport.
    ///
    /// The whole exchange — the write *and* every read needed to reassemble one
    /// response — runs under a single [`PLAINTEXT_EXCHANGE_TIMEOUT`] deadline, so a
    /// device that trickles bytes can never hold the `plain` mutex (and therefore
    /// Pair-Setup / Pair-Verify) open indefinitely. A timeout closes the plaintext
    /// transport instead of leaving a socket whose request/response pairing is now
    /// unknown.
    async fn plaintext_request(
        &self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HapClientMessage, ControllerError> {
        let wire = encode_hap_request(method, target, content_type, body);
        let mut guard = self.inner.plain.lock().await;
        let deadline = self.inner.plain_deadline;
        let Some(plain) = guard.as_mut() else {
            return Err(ControllerError::Protocol(
                "plaintext pairing phase already completed".to_string(),
            ));
        };

        let exchange = tokio::time::timeout(deadline, async {
            plain.stream.write_all(&wire).await?;
            plain.stream.flush().await?;

            loop {
                if let Some(message) = try_parse_client_message(&mut plain.read_buf)? {
                    if message.is_event() {
                        continue;
                    }
                    return Ok(message);
                }
                if plain.read_buf.len() > MAX_READ_BUF_BYTES {
                    return Err(ControllerError::Protocol(
                        "HAP response exceeded the bounded read buffer".to_string(),
                    ));
                }

                let mut chunk = [0u8; 4096];
                let read = plain.stream.read(&mut chunk).await?;
                if read == 0 {
                    return Err(ControllerError::Closed);
                }
                plain.read_buf.extend_from_slice(&chunk[..read]);
            }
        })
        .await;

        match exchange {
            Ok(result) => result,
            Err(_) => {
                // The socket may hold a partial response for a request that will never
                // be completed: drop it so no later exchange can read a stale frame.
                *guard = None;
                Err(ControllerError::Timeout(format!(
                    "HAP pairing exchange exceeded the overall {deadline:?} deadline"
                )))
            }
        }
    }

    /// Splits the stream and hands the read half to a dedicated, never-cancelled reader task.
    async fn upgrade(
        &self,
        read_key: SymmetricKey,
        write_key: SymmetricKey,
    ) -> Result<(), ControllerError> {
        let mut guard = self.inner.plain.lock().await;
        let Some(plain) = guard.take() else {
            return Err(ControllerError::Protocol(
                "connection was already upgraded to an encrypted session".to_string(),
            ));
        };
        drop(guard);

        let PlainTransport { stream, read_buf } = plain;
        drop(read_buf);

        let (read_half, write_half) = stream.into_split();
        let (close_tx, _close_rx) = watch::channel(false);
        let session = Arc::new(HapSession {
            write_half: tokio::sync::Mutex::new(Some(write_half)),
            writer: tokio::sync::Mutex::new(HapFrameWriter::new(write_key)),
            request_lock: tokio::sync::Mutex::new(()),
            pending: SyncMutex::new(None),
            poisoned: AtomicBool::new(false),
            close_tx,
            cancel: CancellationToken::new(),
            reader: SyncMutex::new(None),
        });

        let weak: Weak<HapSession> = Arc::downgrade(&session);
        let event_tx = self.inner.event_tx.clone();
        let task = tokio::spawn(reader_loop(
            weak,
            read_half,
            HapFrameReader::new(read_key),
            event_tx,
        ));
        *session.reader.lock() = Some(task);
        *self.inner.session.lock() = Some(session);
        Ok(())
    }
}

/// Dedicated reader task: decrypts frames, routes `EVENT/1.0` pushes and responses.
async fn reader_loop(
    session: Weak<HapSession>,
    mut read_half: OwnedReadHalf,
    mut frame_reader: HapFrameReader,
    event_tx: mpsc::Sender<(u64, Value)>,
) {
    let mut read_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut read: u64 = 0;

    'outer: while let Ok(Some(plaintext)) = frame_reader.read_frame(&mut read_half).await {
        if read_buf.len() + plaintext.len() > MAX_READ_BUF_BYTES {
            break;
        }
        read_buf.extend_from_slice(&plaintext);

        loop {
            match try_parse_client_message(&mut read_buf) {
                Ok(Some(message)) if message.is_event() => {
                    read += 1;
                    if let Ok(value) = serde_json::from_slice::<Value>(&message.body) {
                        // Bounded, non-blocking: a slow Totem consumer drops the
                        // newest push instead of stalling the encrypted stream.
                        let _ = event_tx.try_send((read, value));
                    }
                }
                Ok(Some(message)) => {
                    read += 1;
                    let sender = session
                        .upgrade()
                        .and_then(|session| session.pending.lock().take());
                    if let Some(sender) = sender {
                        let _ = sender.send((read, message));
                    }
                }
                Ok(None) => break,
                Err(_) => break 'outer,
            }
        }
    }

    if let Some(session) = session.upgrade() {
        let _ = session.pending.lock().take();
        let _ = session.close_tx.send(true);
    }
}

/// Validates a concrete target address before any socket is opened.
pub fn check_target(policy: &EgressPolicy, addr: SocketAddr) -> Result<(), ControllerError> {
    let ip = canonical_ip(addr.ip());
    if is_cloud_metadata_ip(ip) {
        return Err(ControllerError::EgressDenied(format!(
            "SSRF blocked: cloud metadata IP {ip} is forbidden"
        )));
    }
    policy
        .check_host_and_ips(&ip.to_string(), &[ip])
        .map_err(|error| {
            ControllerError::EgressDenied(match error {
                SdkError::EgressDenied(detail) => detail,
                other => other.to_string(),
            })
        })
}

fn expect_state(tlv: &TlvList, expected: u8) -> Result<(), ControllerError> {
    let actual = tlv.require_u8(TlvTag::STATE)?;
    if actual != expected {
        return Err(ControllerError::Protocol(format!(
            "expected pairing TLV state {expected}, got {actual}"
        )));
    }
    Ok(())
}

/// Verifies an accessory Ed25519 signature with [`VerifyingKey::verify_strict`].
///
/// Rejects non-canonical encodings and small-order ("weak") public keys before
/// verifying: a weak AccessoryLTPK makes signatures trivially forgeable and never
/// comes from a real HAP accessory (HAP R2 Section 6.7 pins a strong LTPK).
fn verify_accessory_signature(
    accessory_ltpk: &[u8; 32],
    message: &[u8],
    signature: &Signature,
) -> Result<(), ControllerError> {
    let verifying_key =
        VerifyingKey::from_bytes(accessory_ltpk).map_err(|_| CryptoError::SignatureInvalid)?;
    if verifying_key.is_weak() {
        return Err(ControllerError::Crypto(CryptoError::SignatureInvalid));
    }
    verifying_key
        .verify_strict(message, signature)
        .map_err(|_| ControllerError::Crypto(CryptoError::SignatureInvalid))
}

fn join_ids(ids: &[(u64, u64)]) -> String {
    let mut out = String::new();
    for (index, (aid, iid)) in ids.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!("{aid}.{iid}"));
    }
    out
}

/// Validates a `ControllerPairingID` before it is encoded into a pairing request.
fn validate_pairing_identifier(controller_id: &[u8]) -> Result<(), ControllerError> {
    if controller_id.is_empty() || controller_id.len() > MAX_PAIRING_IDENTIFIER_LEN {
        return Err(ControllerError::Protocol(format!(
            "controller pairing identifier must be 1..={MAX_PAIRING_IDENTIFIER_LEN} bytes, got {}",
            controller_id.len()
        )));
    }
    Ok(())
}

/// Encodes a HAP `Remove Pairing` request body (HAP R2 Section 6.9.3).
///
/// `Method = RemovePairing (0x04)` plus the `Identifier` of the pairing to revoke.
/// Pure and total: it never touches a socket, so it is directly unit-testable.
pub fn encode_remove_pairing(controller_id: &[u8]) -> Result<Vec<u8>, ControllerError> {
    validate_pairing_identifier(controller_id)?;
    let mut tlv = TlvList::new();
    tlv.push_u8(TlvTag::METHOD, PairingMethod::RemovePairing as u8)
        .push(TlvTag::IDENTIFIER, controller_id.to_vec());
    Ok(tlv.encode())
}

/// Encodes a HAP `List Pairings` request body (HAP R2 Section 6.9.4).
///
/// `List Pairings` carries only `Method = ListPairings (0x05)`.
pub fn encode_list_pairings() -> Vec<u8> {
    let mut tlv = TlvList::new();
    tlv.push_u8(TlvTag::METHOD, PairingMethod::ListPairings as u8);
    tlv.encode()
}

/// Decodes a HAP `List Pairings` response body (HAP R2 Section 6.9.4).
///
/// Records are delimited by the TLV8 `0xFF` separator. Every record must carry a
/// bounded `Identifier`, a 32-byte Ed25519 `PublicKey` and a known `Permissions`
/// byte; a malformed record fails the whole decode rather than being silently
/// dropped, because a partially applied pairing list would let a caller believe a
/// revoked controller is still paired.
pub fn decode_pairing_list(body: &[u8]) -> Result<Vec<PairingRecord>, ControllerError> {
    let decoded = TlvList::decode(body)?;
    let groups = decoded.split_by_separator();
    if groups.len() > MAX_PAIRING_RECORDS {
        return Err(ControllerError::Protocol(format!(
            "pairing list exceeded {MAX_PAIRING_RECORDS} records"
        )));
    }

    let mut records = Vec::with_capacity(groups.len());
    for group in groups {
        let identifier = group.require(TlvTag::IDENTIFIER)?.to_vec();
        validate_pairing_identifier(&identifier)?;

        let public_key = group.require(TlvTag::PUBLIC_KEY)?.to_vec();
        if public_key.len() != PAIRING_PUBLIC_KEY_LEN {
            return Err(ControllerError::Protocol(format!(
                "pairing public key must be {PAIRING_PUBLIC_KEY_LEN} bytes, got {}",
                public_key.len()
            )));
        }

        let raw_permissions = group.require_u8(TlvTag::PERMISSIONS)?;
        let permissions = PairingPermissions::try_from(raw_permissions).map_err(|error| {
            ControllerError::Protocol(format!("invalid pairing permissions: {error}"))
        })?;

        records.push(PairingRecord {
            identifier,
            public_key,
            permissions,
        });
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_homekit::http::HapHttpResponse;

    #[test]
    fn read_buffer_cap_covers_header_and_body_limits() {
        assert_eq!(MAX_READ_BUF_BYTES, MAX_HEADER_BYTES + MAX_BODY_BYTES + 4096);
        const _: () = assert!(MAX_READ_BUF_BYTES > MAX_HEADER_BYTES + MAX_BODY_BYTES);
    }

    #[test]
    fn egress_guard_allows_loopback_and_private_lans_only() {
        let policy = local_only_policy();
        for allowed in [
            "127.0.0.1:51827",
            "192.168.1.20:80",
            "10.0.0.5:8080",
            "[::1]:443",
        ] {
            let addr: SocketAddr = allowed.parse().expect("static address");
            check_target(&policy, addr)
                .unwrap_or_else(|error| panic!("expected {allowed} to be allowed, got {error}"));
        }
        for blocked in [
            "169.254.169.254:80",
            "203.0.113.10:443",
            "100.100.100.200:80",
        ] {
            let addr: SocketAddr = blocked.parse().expect("static address");
            let error = check_target(&policy, addr)
                .err()
                .unwrap_or_else(|| panic!("expected {blocked} to be blocked"));
            assert!(matches!(error, ControllerError::EgressDenied(_)));
        }
    }

    #[test]
    fn egress_guard_denies_everything_under_deny_all() {
        let addr: SocketAddr = "127.0.0.1:51827".parse().expect("static address");
        assert!(check_target(&EgressPolicy::deny_all(), addr).is_err());
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(ControllerError::Closed.code(), "disconnected");
        assert_eq!(
            ControllerError::EgressDenied("x".to_string()).code(),
            "egress_denied"
        );
        assert_eq!(
            ControllerError::NotPaired("x".to_string()).code(),
            "not_paired"
        );
        assert_eq!(
            ControllerError::MountLimitExceeded {
                limit: 4,
                attempted: 5
            }
            .code(),
            "mount_limit_exceeded"
        );
    }

    #[test]
    fn accessory_signature_verification_rejects_weak_and_invalid_keys() {
        // The Ed25519 identity point (y = 1, x = 0) is a small-order key: a weak
        // AccessoryLTPK must be rejected before any signature is considered.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let signature = Signature::from_bytes(&[0u8; 64]);
        for ltpk in [weak, [0u8; 32]] {
            let error = verify_accessory_signature(&ltpk, b"accessory-info", &signature)
                .expect_err("weak or invalid accessory keys must be rejected");
            assert!(
                matches!(
                    error,
                    ControllerError::Crypto(CryptoError::SignatureInvalid)
                ),
                "expected SignatureInvalid, got {error}"
            );
        }
    }

    /// Builds a session over a real loopback TCP pair and returns the peer end.
    async fn session_with_peer() -> (HapSession, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("bound address");
        let client = TcpStream::connect(addr).await.expect("connect");
        let (peer, _) = listener.accept().await.expect("accept peer");
        let (_, write_half) = client.into_split();
        let (close_tx, _close_rx) = watch::channel(false);
        let session = HapSession {
            write_half: tokio::sync::Mutex::new(Some(write_half)),
            writer: tokio::sync::Mutex::new(HapFrameWriter::new(SymmetricKey([7u8; 32]))),
            request_lock: tokio::sync::Mutex::new(()),
            pending: SyncMutex::new(None),
            poisoned: AtomicBool::new(false),
            close_tx,
            cancel: CancellationToken::new(),
            reader: SyncMutex::new(None),
        };
        (session, peer)
    }

    #[tokio::test]
    async fn poisoned_session_fails_queued_requests_without_writing_to_the_stream() {
        let (session, mut peer) = session_with_peer().await;
        session.poison();
        assert!(session.is_poisoned());

        // Queued and subsequent callers must fail fast instead of hanging behind a
        // wedged session, and must never write a frame.
        for _ in 0..2 {
            let outcome = tokio::time::timeout(
                Duration::from_millis(250),
                session.request("GET", "/accessories", None, &[]),
            )
            .await
            .expect("a poisoned session must not make a request hang");
            let error = outcome.expect_err("a poisoned session must refuse the request");
            assert!(matches!(error, ControllerError::Closed), "got {error}");
        }

        // The write half was shut down, so the peer sees EOF with zero bytes.
        let mut buffer = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_millis(500), peer.read(&mut buffer))
            .await
            .expect("peer read timed out")
            .expect("peer read");
        assert_eq!(
            read, 0,
            "a poisoned session must never write to the TCP stream"
        );
    }

    #[tokio::test]
    async fn dropping_in_flight_request_poisons_session_and_clears_pending() {
        let (session, _peer) = session_with_peer().await;
        let session = Arc::new(session);

        let requester = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.request("GET", "/accessories", None, &[]).await })
        };

        let mut registered = false;
        for _ in 0..200 {
            if session.pending.lock().is_some() {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(
            registered,
            "request never registered a pending response slot"
        );

        // Cancelling the caller mid-request must clear `pending` and poison the
        // session: a late response can no longer be matched to a live caller (L5).
        requester.abort();
        let _ = requester.await;

        let mut cleaned_up = false;
        for _ in 0..200 {
            if session.is_poisoned() && session.pending.lock().is_none() {
                cleaned_up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(
            cleaned_up,
            "a cancelled request must poison the session and clear pending"
        );
    }

    /// Builds a `HapClient` over a real loopback TCP pair with a short plaintext
    /// deadline, returning the accepted peer end.
    async fn plaintext_client_with_peer(deadline: Duration) -> (HapClient, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("bound address");
        let stream = TcpStream::connect(addr).await.expect("connect");
        let (peer, _) = listener.accept().await.expect("accept peer");
        let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let identity =
            Arc::new(ControllerIdentity::generate("plaintext-deadline").expect("identity"));
        let client = HapClient {
            inner: Arc::new(ClientInner {
                addr,
                policy: local_only_policy(),
                identity,
                plain: tokio::sync::Mutex::new(Some(PlainTransport {
                    stream,
                    read_buf: Vec::with_capacity(4096),
                })),
                plain_deadline: deadline,
                session: SyncMutex::new(None),
                event_tx,
                event_rx: tokio::sync::Mutex::new(Some(event_rx)),
            }),
        };
        (client, peer)
    }

    #[tokio::test]
    async fn a_dribbling_peer_cannot_hold_a_plaintext_exchange_open_forever() {
        // A hostile device that answers one byte at a time used to get a fresh
        // per-read timeout forever; the whole exchange must now hit one deadline.
        let (client, mut peer) = plaintext_client_with_peer(Duration::from_millis(300)).await;
        let dribble = tokio::spawn(async move {
            // Never a complete HTTP response: one byte per tick, forever.
            loop {
                if peer.write_all(b"H").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let error = tokio::time::timeout(
            Duration::from_secs(5),
            client.plaintext_request(
                "POST",
                "/pair-verify",
                Some(CONTENT_TYPE_TLV8),
                b"\x06\x01\x01",
            ),
        )
        .await
        .expect("a dribbling peer must not hang the plaintext exchange")
        .expect_err("the exchange must time out");
        assert!(
            matches!(error, ControllerError::Timeout(_)),
            "expected a timeout, got {error}"
        );
        assert_eq!(error.code(), "timeout");

        // The half-read socket is closed, so no later exchange can pick up a stale
        // or partial response: every further plaintext request fails immediately.
        let second = tokio::time::timeout(
            Duration::from_secs(5),
            client.plaintext_request("POST", "/pair-verify", Some(CONTENT_TYPE_TLV8), b""),
        )
        .await
        .expect("a closed plaintext transport must not hang")
        .expect_err("a closed plaintext transport must refuse the request");
        assert!(
            matches!(second, ControllerError::Protocol(_)),
            "got {second}"
        );
        dribble.abort();
    }

    #[tokio::test]
    async fn a_plaintext_response_within_the_deadline_still_completes() {
        let (client, mut peer) = plaintext_client_with_peer(Duration::from_secs(5)).await;
        let responder = tokio::spawn(async move {
            let mut request = [0u8; 1024];
            let _ = peer.read(&mut request).await;
            let response = HapHttpResponse::ok_tlv8(vec![0x06, 0x01, 0x02]).encode();
            let _ = peer.write_all(&response).await;
        });

        let message = tokio::time::timeout(
            Duration::from_secs(5),
            client.plaintext_request("POST", "/pair-setup", Some(CONTENT_TYPE_TLV8), b""),
        )
        .await
        .expect("a prompt peer must not hang")
        .expect("a complete response must be parsed");
        assert_eq!(message.status, 200);
        assert_eq!(message.body, vec![0x06, 0x01, 0x02]);
        responder.await.expect("responder task");
    }

    // ---- POST /pairings (HAP R2 Section 6.9) --------------------------------

    #[test]
    fn remove_pairing_encodes_method_and_identifier() {
        let wire = encode_remove_pairing(b"controller-a").expect("encode");
        let decoded = TlvList::decode(&wire).expect("decode");
        assert_eq!(
            decoded.require_u8(TlvTag::METHOD).expect("method"),
            PairingMethod::RemovePairing as u8
        );
        assert_eq!(
            decoded.require(TlvTag::IDENTIFIER).expect("identifier"),
            b"controller-a"
        );
        // An empty or over-long identifier must never reach the wire.
        assert!(encode_remove_pairing(b"").is_err());
        let too_long = vec![0u8; MAX_PAIRING_IDENTIFIER_LEN + 1];
        assert!(encode_remove_pairing(&too_long).is_err());
    }

    #[test]
    fn list_pairings_encodes_only_the_method() {
        let wire = encode_list_pairings();
        let decoded = TlvList::decode(&wire).expect("decode");
        assert_eq!(
            decoded.require_u8(TlvTag::METHOD).expect("method"),
            PairingMethod::ListPairings as u8
        );
        assert!(decoded.get(TlvTag::IDENTIFIER).is_none());
        assert_eq!(
            wire,
            vec![TlvTag::METHOD, 0x01, PairingMethod::ListPairings as u8]
        );
    }

    #[test]
    fn pairing_list_decodes_separator_delimited_records() {
        let mut response = TlvList::new();
        response
            .push(TlvTag::IDENTIFIER, b"controller-a".to_vec())
            .push(TlvTag::PUBLIC_KEY, vec![0x11; PAIRING_PUBLIC_KEY_LEN])
            .push_u8(TlvTag::PERMISSIONS, PairingPermissions::Admin as u8)
            .push_separator()
            .push(TlvTag::IDENTIFIER, b"controller-b".to_vec())
            .push(TlvTag::PUBLIC_KEY, vec![0x22; PAIRING_PUBLIC_KEY_LEN])
            .push_u8(TlvTag::PERMISSIONS, PairingPermissions::RegularUser as u8);

        let records = decode_pairing_list(&response.encode()).expect("decode pairing list");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].identifier, b"controller-a".to_vec());
        assert_eq!(records[0].public_key, vec![0x11; PAIRING_PUBLIC_KEY_LEN]);
        assert!(records[0].permissions.is_admin());
        assert_eq!(records[1].identifier, b"controller-b".to_vec());
        assert!(!records[1].permissions.is_admin());
    }

    #[test]
    fn pairing_list_rejects_malformed_records() {
        // Missing public key.
        let mut missing_key = TlvList::new();
        missing_key
            .push(TlvTag::IDENTIFIER, b"controller-a".to_vec())
            .push_u8(TlvTag::PERMISSIONS, PairingPermissions::Admin as u8);
        assert!(decode_pairing_list(&missing_key.encode()).is_err());

        // Wrong public key length.
        let mut short_key = TlvList::new();
        short_key
            .push(TlvTag::IDENTIFIER, b"controller-a".to_vec())
            .push(TlvTag::PUBLIC_KEY, vec![0x11; 16])
            .push_u8(TlvTag::PERMISSIONS, PairingPermissions::Admin as u8);
        assert!(decode_pairing_list(&short_key.encode()).is_err());

        // Unknown permissions byte.
        let mut bad_perms = TlvList::new();
        bad_perms
            .push(TlvTag::IDENTIFIER, b"controller-a".to_vec())
            .push(TlvTag::PUBLIC_KEY, vec![0x11; PAIRING_PUBLIC_KEY_LEN])
            .push_u8(TlvTag::PERMISSIONS, 0x7F);
        assert!(decode_pairing_list(&bad_perms.encode()).is_err());

        // An empty identifier.
        let mut empty_id = TlvList::new();
        empty_id
            .push(TlvTag::IDENTIFIER, Vec::new())
            .push(TlvTag::PUBLIC_KEY, vec![0x11; PAIRING_PUBLIC_KEY_LEN])
            .push_u8(TlvTag::PERMISSIONS, PairingPermissions::Admin as u8);
        assert!(decode_pairing_list(&empty_id.encode()).is_err());

        // A hostile accessory cannot grow the list without bound.
        let mut unbounded = TlvList::new();
        for index in 0..=MAX_PAIRING_RECORDS {
            if index > 0 {
                unbounded.push_separator();
            }
            unbounded
                .push(
                    TlvTag::IDENTIFIER,
                    format!("controller-{index}").into_bytes(),
                )
                .push(TlvTag::PUBLIC_KEY, vec![0x33; PAIRING_PUBLIC_KEY_LEN])
                .push_u8(TlvTag::PERMISSIONS, PairingPermissions::RegularUser as u8);
        }
        assert!(decode_pairing_list(&unbounded.encode()).is_err());
    }

    fn pairings_message(status: u16, body: Vec<u8>) -> HapClientMessage {
        HapClientMessage {
            protocol: "HTTP/1.1".to_string(),
            status,
            headers: std::collections::HashMap::new(),
            body,
        }
    }

    #[tokio::test]
    async fn late_confirmation_merges_with_a_newer_push_even_if_read_back_fails() {
        use crate::{fan, ActiveSession, AdapterApp, HomeKitControllerAdapter, HomeKitControllerConfig};
        use serde_json::json;
        use totem_adapter_sdk::TestHarness;

        const PATH: &str = "/homekit/ceiling-fan";
        let harness = TestHarness::new();
        let (client, _plain) = plaintext_client_with_peer(REQUEST_TIMEOUT).await;
        let (session, mut peer) = session_with_peer().await;
        let session = Arc::new(session);
        *client.inner.session.lock() = Some(session.clone());
        let store = crate::InMemoryControllerStore::new("fan-test").unwrap();
        let shared = HomeKitControllerAdapter::build(
            HomeKitControllerConfig::new(client.addr()), Arc::new(store),
        ).unwrap().shared;
        let (ops, mut inbox) = mpsc::channel(1);
        shared.active.send_replace(Some(Arc::new(ActiveSession { client, ops })));
        let (tx, mut rx) = mpsc::channel(1);
        let app = AdapterApp::builder("fan-test", "/homekit").unwrap()
            .register_schemas([crate::fan_schema()])
            .mount_thing(PATH, vec![fan()], vec![fan()]).unwrap()
            .on_request::<Value, _, _>(PATH, fan(), move |request, _| {
                let shared = shared.clone();
                async move { crate::handle_request(&shared, request).await }
            }).unwrap()
            .on_init(move |rt| {
                tx.try_send(rt).unwrap();
                async { Ok(()) }
            }).build().unwrap();
        harness.mount_app(Arc::new(app)).await.unwrap();
        let rt = rx.try_recv().unwrap();
        let mut projection = crate::projection::tests::ceiling_fan();
        let mut reader = HapFrameReader::new(SymmetricKey([7; 32]));
        let drive = async {
            inbox.recv().await.unwrap()(&mut projection);
            let put = reader.read_frame(&mut peer).await.unwrap().unwrap();
            assert!(put.starts_with(b"PUT "));
            session.pending.lock().take().unwrap().send((3, pairings_message(204, vec![]))).unwrap();
            let confirm = inbox.recv().await.unwrap();
            let push = json!({"characteristics":[{"aid":5,"iid":10,"value":80}]});
            crate::emit_updates(&rt, projection.apply_at(4, &push));
            confirm(&mut projection);
            let get = reader.read_frame(&mut peer).await.unwrap().unwrap();
            assert!(get.starts_with(b"GET "));
            session.pending.lock().take().unwrap().send((5, pairings_message(500, vec![]))).unwrap();
        };
        let (reply, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(async {
                let reply = harness.request(PATH, fan(), json!({"on":true})).await.unwrap();
                assert_eq!(reply.payload["on"], true, "{reply:?}");
                reply
            }, drive)
        }).await.unwrap();
        let id = reply.thing_id;
        let retained = harness.bus().retained_event(id, &fan()).unwrap();
        assert_eq!(retained.payload, json!({"on":true,"speed":80.0}));
    }

    #[test]
    fn pairings_response_validation_maps_tlv_errors_and_statuses() {
        // An empty body is a valid `Remove Pairing` success.
        let empty = pairings_message(200, Vec::new());
        assert!(HapClient::ensure_pairings_ok(&empty).is_ok());

        // A TLV error tag becomes a `Pairing` error.
        let mut error_body = TlvList::new();
        error_body.push_u8(TlvTag::ERROR, TlvErrorCode::Authentication as u8);
        let denied = pairings_message(200, error_body.encode());
        let error = HapClient::ensure_pairings_ok(&denied).expect_err("must refuse");
        assert!(matches!(
            error,
            ControllerError::Pairing(TlvErrorCode::Authentication)
        ));

        // A non-200 status is refused before the body is looked at.
        let forbidden = pairings_message(403, Vec::new());
        assert!(matches!(
            HapClient::ensure_pairings_ok(&forbidden),
            Err(ControllerError::HttpStatus { status: 403 })
        ));
    }

    #[tokio::test]
    async fn pairing_management_refuses_an_unencrypted_session() {
        // `POST /pairings` is an authenticated endpoint: without a completed
        // Pair-Verify it must fail before a single byte reaches the socket.
        let (client, _peer) = plaintext_client_with_peer(Duration::from_secs(5)).await;
        assert!(!client.is_encrypted());
        let error = client
            .remove_pairing(b"controller-a")
            .await
            .expect_err("pairing management must require an encrypted session");
        assert!(matches!(error, ControllerError::Protocol(_)), "got {error}");
        let error = client
            .list_pairings()
            .await
            .expect_err("pairing management must require an encrypted session");
        assert!(matches!(error, ControllerError::Protocol(_)), "got {error}");
    }
}
