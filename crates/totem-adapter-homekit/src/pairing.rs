//! Clean-room HAP-IP pairing state machines:
//! - Pair-Setup (M1–M6, HAP R2 Section 4.7; 5.6 in the 2019-07-26 Non-Commercial R2 PDF)
//! - Pair-Verify (M1–M4, HAP R2 Section 4.8; 5.7 in the 2019-07-26 Non-Commercial R2 PDF)
//! - Pairings Management (`/pairings` Add/Remove/List, HAP R2 Sections 4.10–4.12)
//!
//! # Hardening rules applied to every TLV8 message
//!
//! * Every tag consumed by these state machines must appear at most once; a repeated
//!   non-separator tag (which TLV8 only distinguishes when the two items are separated by
//!   `0xFF`) is rejected instead of silently taking the first occurrence.
//! * Every length is bounded before any cryptographic work is scheduled: oversized
//!   `kTLVType_PublicKey`, `kTLVType_Proof` and `kTLVType_EncryptedData` values are
//!   rejected without spawning a 3072-bit modular exponentiation.
//! * Only the state values a message may legally carry are accepted. Anything else, and
//!   any attempt to re-enter a finished state, resets the per-connection machine to `Idle`
//!   and returns `kTLVError_Unknown`.
//! * Secrets are never logged and never formatted into an error value: the setup code, the
//!   SRP verifier and session key, the X25519 shared secret and the Ed25519 long-term secret
//!   key are all excluded from every `Debug`, `Display` and error payload in this module and in
//!   `store.rs` / `setup_uri.rs`. What is *not* guaranteed is that every copy of a secret is
//!   wiped from memory: the SRP session key and the copy of the setup code taken for
//!   `SrpServer::start` are zeroized on drop, and the long-term key handed out as
//!   `BridgeIdentity::signing_key` is an `ed25519_dalek::SigningKey`, which zeroizes on drop
//!   because this crate enables `ed25519-dalek`'s `zeroize` feature explicitly; but
//!   `PairingStore::setup_code` returns an owned `String` by trait contract.

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    chacha20_decrypt, chacha20_encrypt, hap_label_nonce, hkdf_sha512_32, SrpServer, SymmetricKey,
    SRP_N_LEN,
};
use crate::store::{PairedController, PairingStore, PairingStoreError};
use crate::tlv8::{PairingMethod, PairingPermissions, TlvErrorCode, TlvList, TlvTag};

/// Maximum consecutive failed Pair-Setup attempts before returning `MaxTries`
/// (HAP R2 Section 4.7.2 / 5.6.2 step 2: "more than 100 unsuccessful authentication attempts").
///
/// The count is windowed by [`PAIR_SETUP_ATTEMPT_QUIET_PERIOD_SECS`]: it is a single counter shared
/// by every `POST /pair-setup` connection, so a peer looping M1 with an invalid M3 must not be
/// able to answer a legitimate controller with `MaxTries` for the life of the process.
pub const MAX_PAIR_SETUP_ATTEMPTS: u32 = 100;

/// Quiet period after which the shared Pair-Setup failure count is treated as empty.
///
/// [`MAX_PAIR_SETUP_ATTEMPTS`] is enforced inside this window: a peer that keeps failing keeps
/// the window open and still gets `MaxTries`, but a counter that has not moved for this long
/// starts again from zero. Inferred value (HAP R2 states no decay interval); it is a trade-off
/// between a lockout that can be made permanent and the cost of 100 SRP verifications per
/// window, which the per-peer M1 cooldown and the single Pair-Setup lease in `server.rs`
/// already bound.
pub const PAIR_SETUP_ATTEMPT_QUIET_PERIOD_SECS: u32 = 30;

/// Bits of the packed failure counter used for the count itself.
///
/// The remaining high bits hold the second in which the most recent failure was recorded, so
/// the one `AtomicU32` the server shares between connections carries both the count and the
/// instant it has to decay from. `2^7 - 1 = 127 >= MAX_PAIR_SETUP_ATTEMPTS`.
const ATTEMPT_COUNT_BITS: u32 = 7;
const ATTEMPT_COUNT_MASK: u32 = (1 << ATTEMPT_COUNT_BITS) - 1;

// The packed representation must be able to hold the HAP limit itself.
const _: () = assert!(ATTEMPT_COUNT_MASK >= MAX_PAIR_SETUP_ATTEMPTS);

/// Seconds elapsed on a monotonic clock anchored at first use, in whole seconds.
///
/// Only the low `32 - ATTEMPT_COUNT_BITS` bits survive packing, so this wraps after roughly
/// 388 days of process uptime; [`decode_attempt_count`] compares with `wrapping_sub`, so a wrap
/// reads as "long ago" and empties the counter instead of extending a lockout.
fn attempt_clock_secs() -> u32 {
    static ANCHOR: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let anchor = *ANCHOR.get_or_init(std::time::Instant::now);
    u32::try_from(anchor.elapsed().as_secs()).unwrap_or(u32::MAX)
}

/// Returns the failure count still in force at `now`, given a packed counter.
fn decode_attempt_count(packed: u32, now: u32) -> u32 {
    let count = packed & ATTEMPT_COUNT_MASK;
    let last_failure = packed >> ATTEMPT_COUNT_BITS;
    if now.wrapping_sub(last_failure) >= PAIR_SETUP_ATTEMPT_QUIET_PERIOD_SECS {
        0
    } else {
        count
    }
}

/// Packs a failure count together with the second it was recorded in.
fn encode_attempt_count(now: u32, count: u32) -> u32 {
    (now << ATTEMPT_COUNT_BITS) | (count.min(ATTEMPT_COUNT_MASK))
}

/// Maximum accepted length of an SRP public key (`A` or `B`) on the wire.
///
/// RFC 5054 Section 2.1 `PAD()` fixes it at 384 bytes for the 3072-bit group; an unpadded
/// encoding is shorter. Anything longer is malformed and is rejected before any
/// big-integer work happens.
pub const MAX_SRP_PUBLIC_KEY_LEN: usize = SRP_N_LEN;

/// Exact length of an SRP proof (`M1`/`M2`): one SHA-512 digest.
pub const SRP_PROOF_LEN: usize = 64;

/// Exact length of an Ed25519 long-term public key (`*LTPK`).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Exact length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Maximum accepted length of a pairing identifier (`*PairingID`).
///
/// Apple's own accessory code stores identifiers in a `uint8_t` byte count, so 255 is the
/// largest value that can appear on the wire.
pub const MAX_PAIRING_ID_LEN: usize = 255;

/// Maximum accepted length of a `kTLVType_EncryptedData` value in M5/M6 and Pair-Verify
/// M2/M3: a ChaCha20-Poly1305 ciphertext plus 16-byte tag over a sub-TLV that can hold at
/// most an identifier (2 + 255 bytes), a 32-byte public key and a 64-byte signature.
pub const MAX_ENCRYPTED_DATA_LEN: usize = 2
    + MAX_PAIRING_ID_LEN
    + 2
    + ED25519_PUBLIC_KEY_LEN
    + 2
    + ED25519_SIGNATURE_LEN
    + crate::session::HAP_AUTH_TAG_LEN;

/// Session keys established upon completing Pair-Verify M4.
#[derive(Clone)]
pub struct SessionKeys {
    /// Key used by the accessory to encrypt frames sent to the controller (`Control-Read-Encryption-Key`).
    pub accessory_to_controller: SymmetricKey,
    /// Key used by the accessory to decrypt frames received from the controller (`Control-Write-Encryption-Key`).
    pub controller_to_accessory: SymmetricKey,
}

/// Authenticated controller context attached to a verified HAP TCP connection.
#[derive(Debug, Clone)]
pub struct VerifiedController {
    pub id: Vec<u8>,
    pub permissions: PairingPermissions,
}

/// Result of handling one Pair-Setup step.
pub struct PairSetupReply {
    pub tlv_bytes: Vec<u8>,
    /// Set to `true` on M6 when a controller was newly persisted in `PairingStore`.
    pub newly_paired: bool,
}

/// Per-connection Pair-Setup state machine (M1 -> M3 -> M5).
///
/// One instance per TCP connection: nothing in here is shared, so a handshake can never be
/// continued on another connection, and every step can only be reached from the exact
/// predecessor step.
pub struct PairSetupState {
    step: PairSetupStep,
}

enum PairSetupStep {
    Idle,
    /// Boxed: the 3072-bit SRP challenge is far larger than the other variants, and this
    /// enum lives on every connection's stack frame.
    AwaitingM3 {
        srp: Box<SrpServer>,
    },
    AwaitingM5 {
        session_key: SrpKeyHolder,
    },
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SrpKeyHolder([u8; 64]);

impl Default for PairSetupState {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if any non-separator tag appears more than once in `tlv`.
///
/// TLV8 coalesces *consecutive* same-tag items into one value (HAP R2 Section 12.1.1), so a
/// repeated tag only survives decoding when the sender inserted a `0xFF` separator. Taking
/// the first occurrence of an ambiguous list would let a peer smuggle a second `STATE`,
/// `PUBLIC_KEY` or `PERMISSIONS` past validation.
fn has_duplicate_tags(tlv: &TlvList) -> bool {
    let mut seen = [false; 256];
    for item in tlv.items() {
        if item.tag == TlvTag::SEPARATOR {
            continue;
        }
        let slot = &mut seen[item.tag as usize];
        if *slot {
            return true;
        }
        *slot = true;
    }
    false
}

/// Reads a required fixed-length TLV8 field, or `None` if it is missing or the wrong size.
fn require_fixed_len(tlv: &TlvList, tag: u8, expected: usize) -> Option<&[u8]> {
    let value = tlv.get(tag)?;
    if value.len() != expected {
        return None;
    }
    Some(value)
}

/// Reads a required TLV8 field bounded by `min..=max` bytes, or `None` if it is missing or
/// outside that range.
fn require_bounded_len(tlv: &TlvList, tag: u8, min: usize, max: usize) -> Option<&[u8]> {
    let value = tlv.get(tag)?;
    if value.len() < min || value.len() > max {
        return None;
    }
    Some(value)
}

impl PairSetupState {
    pub fn new() -> Self {
        Self {
            step: PairSetupStep::Idle,
        }
    }

    /// Returns `true` if a multi-step Pair-Setup handshake is currently mid-flight.
    pub fn is_active(&self) -> bool {
        !matches!(self.step, PairSetupStep::Idle)
    }

    /// Processes an incoming `/pair-setup` TLV8 request body asynchronously,
    /// offloading 3072-bit SRP modular exponentiations to `tokio::task::spawn_blocking`.
    pub async fn handle(
        &mut self,
        request_tlv: &[u8],
        store: &dyn PairingStore,
        failed_attempts: &std::sync::atomic::AtomicU32,
    ) -> PairSetupReply {
        let Ok(tlv) = TlvList::decode(request_tlv) else {
            self.step = PairSetupStep::Idle;
            return error_reply(0x02, TlvErrorCode::Unknown);
        };
        if has_duplicate_tags(&tlv) {
            self.step = PairSetupStep::Idle;
            return error_reply(0x02, TlvErrorCode::Unknown);
        }
        let Ok(state) = tlv.require_u8(TlvTag::STATE) else {
            self.step = PairSetupStep::Idle;
            return error_reply(0x02, TlvErrorCode::Unknown);
        };

        match state {
            0x01 => self.handle_m1(&tlv, store, failed_attempts).await,
            0x03 => self.handle_m3(&tlv, failed_attempts).await,
            0x05 => self.handle_m5(&tlv, store),
            // 0x02/0x04/0x06 are accessory-side states and 0x00 is not a state at all:
            // reject, and drop any in-flight handshake so a peer cannot re-enter it later.
            _ => {
                self.step = PairSetupStep::Idle;
                error_reply(state.saturating_add(1), TlvErrorCode::Unknown)
            }
        }
    }

    async fn handle_m1(
        &mut self,
        tlv: &TlvList,
        store: &dyn PairingStore,
        failed_attempts: &std::sync::atomic::AtomicU32,
    ) -> PairSetupReply {
        if store.is_paired() {
            return error_reply(0x02, TlvErrorCode::Unavailable);
        }
        // A count that has not moved for the quiet period reads as empty, so a peer looping
        // M1 with an invalid M3 can lock the bridge out inside a window but never for the
        // life of the process.
        let failures = decode_attempt_count(
            failed_attempts.load(std::sync::atomic::Ordering::Relaxed),
            attempt_clock_secs(),
        );
        if failures >= MAX_PAIR_SETUP_ATTEMPTS {
            return error_reply(0x02, TlvErrorCode::MaxTries);
        }

        let method = match tlv
            .require_u8(TlvTag::METHOD)
            .and_then(PairingMethod::try_from)
        {
            Ok(m) => m,
            Err(_) => return error_reply(0x02, TlvErrorCode::Unknown),
        };
        if !matches!(
            method,
            PairingMethod::PairSetup | PairingMethod::PairSetupWithAuth
        ) {
            return error_reply(0x02, TlvErrorCode::Unknown);
        }

        // The copy of the setup code handed to the SRP server is zeroized when the blocking
        // task drops it; `store.setup_code()` itself returns an owned `String` by trait
        // contract, so this wrapper is what keeps the copy from outliving the handshake.
        let setup_code = Zeroizing::new(store.setup_code());
        let Ok(srp) = tokio::task::spawn_blocking(move || SrpServer::start(&setup_code)).await
        else {
            return error_reply(0x02, TlvErrorCode::Unknown);
        };
        let mut resp = TlvList::new();
        resp.push_u8(TlvTag::STATE, 0x02)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::SALT, srp.salt().to_vec());

        // A fresh M1 always replaces any in-flight handshake: the previous SRP challenge
        // (salt, `b`, verifier) is dropped and zeroized here.
        self.step = PairSetupStep::AwaitingM3 { srp: Box::new(srp) };
        PairSetupReply {
            tlv_bytes: resp.encode(),
            newly_paired: false,
        }
    }

    async fn handle_m3(
        &mut self,
        tlv: &TlvList,
        failed_attempts: &std::sync::atomic::AtomicU32,
    ) -> PairSetupReply {
        let prev = std::mem::replace(&mut self.step, PairSetupStep::Idle);
        let PairSetupStep::AwaitingM3 { srp } = prev else {
            return error_reply(0x04, TlvErrorCode::Unknown);
        };

        // Bound both fields before scheduling the 3072-bit modular exponentiations.
        let (Some(client_pk), Some(client_proof)) = (
            require_bounded_len(tlv, TlvTag::PUBLIC_KEY, 1, MAX_SRP_PUBLIC_KEY_LEN),
            require_fixed_len(tlv, TlvTag::PROOF, SRP_PROOF_LEN),
        ) else {
            return error_reply(0x04, TlvErrorCode::Unknown);
        };

        let client_pk = client_pk.to_vec();
        let client_proof = client_proof.to_vec();
        let verify_res =
            tokio::task::spawn_blocking(move || srp.verify_client(&client_pk, &client_proof)).await;
        let proof = match verify_res {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => {
                // Re-read, add one and store atomically so a stale count is dropped on the
                // way: a failure recorded before the quiet period must not extend the window.
                let now = attempt_clock_secs();
                let _ = failed_attempts.try_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |packed| {
                        let count = decode_attempt_count(packed, now);
                        Some(encode_attempt_count(now, count.saturating_add(1)))
                    },
                );
                return error_reply(0x04, TlvErrorCode::Authentication);
            }
            Err(_) => return error_reply(0x04, TlvErrorCode::Unknown),
        };

        let mut resp = TlvList::new();
        resp.push_u8(TlvTag::STATE, 0x04)
            .push(TlvTag::PROOF, proof.server_proof.to_vec());

        self.step = PairSetupStep::AwaitingM5 {
            session_key: SrpKeyHolder(proof.session_key),
        };
        PairSetupReply {
            tlv_bytes: resp.encode(),
            newly_paired: false,
        }
    }

    fn handle_m5(&mut self, tlv: &TlvList, store: &dyn PairingStore) -> PairSetupReply {
        let prev = std::mem::replace(&mut self.step, PairSetupStep::Idle);
        let PairSetupStep::AwaitingM5 { session_key } = prev else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };

        let Some(encrypted_data) =
            require_bounded_len(tlv, TlvTag::ENCRYPTED_DATA, 1, MAX_ENCRYPTED_DATA_LEN)
        else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };
        // 1. Decrypt M5 sub-TLV using Pair-Setup-Encrypt key & nonce "PS-Msg05".
        let Ok(enc_key) = hkdf_sha512_32(
            &session_key.0,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        ) else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };
        let nonce_m5 = hap_label_nonce(b"PS-Msg05");
        let Ok(plaintext) = chacha20_decrypt(enc_key.as_bytes(), &nonce_m5, &[], encrypted_data)
        else {
            return error_reply(0x06, TlvErrorCode::Authentication);
        };

        let Ok(sub_tlv) = TlvList::decode(&plaintext) else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };
        if has_duplicate_tags(&sub_tlv) {
            return error_reply(0x06, TlvErrorCode::Unknown);
        }
        let (Some(ctrl_id), Some(ctrl_ltpk_slice), Some(ctrl_sig_slice)) = (
            require_bounded_len(&sub_tlv, TlvTag::IDENTIFIER, 1, MAX_PAIRING_ID_LEN),
            require_fixed_len(&sub_tlv, TlvTag::PUBLIC_KEY, ED25519_PUBLIC_KEY_LEN),
            require_fixed_len(&sub_tlv, TlvTag::SIGNATURE, ED25519_SIGNATURE_LEN),
        ) else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };

        let Ok(ctrl_ltpk): Result<[u8; 32], _> = ctrl_ltpk_slice.try_into() else {
            return error_reply(0x06, TlvErrorCode::Authentication);
        };
        let Ok(ctrl_vk) = VerifyingKey::from_bytes(&ctrl_ltpk) else {
            return error_reply(0x06, TlvErrorCode::Authentication);
        };
        let Ok(ctrl_sig) = Signature::from_slice(ctrl_sig_slice) else {
            return error_reply(0x06, TlvErrorCode::Authentication);
        };

        // 2. Verify iOSDeviceInfo = iOSDeviceX || iOSDevicePairingID || iOSDeviceLTPK
        //    (HAP R2 Section 4.7.6.1 / 5.6.6.1 step 4).
        let Ok(ctrl_x) = hkdf_sha512_32(
            &session_key.0,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        ) else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };
        let mut ctrl_info = Vec::with_capacity(32 + ctrl_id.len() + 32);
        ctrl_info.extend_from_slice(ctrl_x.as_bytes());
        ctrl_info.extend_from_slice(ctrl_id);
        ctrl_info.extend_from_slice(&ctrl_ltpk);

        if ctrl_vk.verify(&ctrl_info, &ctrl_sig).is_err() {
            return error_reply(0x06, TlvErrorCode::Authentication);
        }

        // 3. Persist controller as Admin in adapter-owned PairingStore.
        if store
            .put_pairing(PairedController {
                id: ctrl_id.to_vec(),
                ltpk: ctrl_ltpk,
                permissions: PairingPermissions::Admin,
            })
            .is_err()
        {
            return error_reply(0x06, TlvErrorCode::Unknown);
        }

        // 4. Construct M6 AccessoryInfo = AccessoryX || AccessoryPairingID || AccessoryLTPK
        //    (HAP R2 Section 4.7.6.2 / 5.6.6.2 step 3).
        let identity = store.bridge_identity();
        let Ok(acc_x) = hkdf_sha512_32(
            &session_key.0,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        ) else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };
        let acc_ltpk = identity.verifying_key().to_bytes();
        let mut acc_info = Vec::with_capacity(32 + identity.pairing_id.len() + 32);
        acc_info.extend_from_slice(acc_x.as_bytes());
        acc_info.extend_from_slice(identity.pairing_id.as_bytes());
        acc_info.extend_from_slice(&acc_ltpk);

        let acc_sig = identity.signing_key.sign(&acc_info);

        let mut acc_sub = TlvList::new();
        acc_sub
            .push(TlvTag::IDENTIFIER, identity.pairing_id.into_bytes())
            .push(TlvTag::PUBLIC_KEY, acc_ltpk.to_vec())
            .push(TlvTag::SIGNATURE, acc_sig.to_bytes().to_vec());

        let nonce_m6 = hap_label_nonce(b"PS-Msg06");
        let Ok(encrypted_m6) =
            chacha20_encrypt(enc_key.as_bytes(), &nonce_m6, &[], &acc_sub.encode())
        else {
            return error_reply(0x06, TlvErrorCode::Unknown);
        };

        let mut resp = TlvList::new();
        resp.push_u8(TlvTag::STATE, 0x06)
            .push(TlvTag::ENCRYPTED_DATA, encrypted_m6);

        PairSetupReply {
            tlv_bytes: resp.encode(),
            newly_paired: true,
        }
    }
}

fn error_reply(state: u8, code: TlvErrorCode) -> PairSetupReply {
    let mut resp = TlvList::new();
    resp.push_u8(TlvTag::STATE, state)
        .push_u8(TlvTag::ERROR, code as u8);
    PairSetupReply {
        tlv_bytes: resp.encode(),
        newly_paired: false,
    }
}

/// Result of handling one Pair-Verify step.
pub struct PairVerifyReply {
    pub tlv_bytes: Vec<u8>,
    /// Populated on M4 when verification succeeds and the connection must upgrade to ChaCha20-Poly1305.
    pub established: Option<(VerifiedController, SessionKeys)>,
}

/// Per-connection Pair-Verify state machine (M1 -> M3).
pub struct PairVerifyState {
    step: PairVerifyStep,
}

enum PairVerifyStep {
    Idle,
    AwaitingM3 {
        client_pk: [u8; 32],
        accessory_pk: [u8; 32],
        shared_secret: SymmetricKey,
        session_key: SymmetricKey,
    },
}

impl Default for PairVerifyState {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds `AccessoryInfo` for Pair-Verify M2 in the exact order HAP R2 specifies
/// (Section 4.8.2 / 5.7.2 step 3):
///
/// 1. the accessory's Curve25519 public key,
/// 2. `AccessoryPairingID`,
/// 3. the iOS device's Curve25519 public key from the received M1.
fn pair_verify_accessory_info(
    accessory_pk: &[u8; 32],
    accessory_pairing_id: &[u8],
    controller_pk: &[u8; 32],
) -> Vec<u8> {
    let mut info = Vec::with_capacity(32 + accessory_pairing_id.len() + 32);
    info.extend_from_slice(accessory_pk);
    info.extend_from_slice(accessory_pairing_id);
    info.extend_from_slice(controller_pk);
    info
}

/// Builds `iOSDeviceInfo` for Pair-Verify M3 in the exact order HAP R2 specifies
/// (Section 4.8.3 / 5.7.3 step 7):
///
/// 1. the iOS device's Curve25519 public key,
/// 2. `iOSDevicePairingID`,
/// 3. the accessory's Curve25519 public key from the M2 it sent.
fn pair_verify_controller_info(
    controller_pk: &[u8; 32],
    controller_pairing_id: &[u8],
    accessory_pk: &[u8; 32],
) -> Vec<u8> {
    let mut info = Vec::with_capacity(32 + controller_pairing_id.len() + 32);
    info.extend_from_slice(controller_pk);
    info.extend_from_slice(controller_pairing_id);
    info.extend_from_slice(accessory_pk);
    info
}

impl PairVerifyState {
    pub fn new() -> Self {
        Self {
            step: PairVerifyStep::Idle,
        }
    }

    /// Processes an incoming `/pair-verify` TLV8 request body and returns the TLV8 response.
    pub fn handle(&mut self, request_tlv: &[u8], store: &dyn PairingStore) -> PairVerifyReply {
        let Ok(tlv) = TlvList::decode(request_tlv) else {
            self.step = PairVerifyStep::Idle;
            return verify_error(0x02, TlvErrorCode::Unknown);
        };
        if has_duplicate_tags(&tlv) {
            self.step = PairVerifyStep::Idle;
            return verify_error(0x02, TlvErrorCode::Unknown);
        }
        let Ok(state) = tlv.require_u8(TlvTag::STATE) else {
            self.step = PairVerifyStep::Idle;
            return verify_error(0x02, TlvErrorCode::Unknown);
        };

        match state {
            0x01 => self.handle_m1(&tlv, store),
            0x03 => self.handle_m3(&tlv, store),
            _ => {
                self.step = PairVerifyStep::Idle;
                verify_error(state.saturating_add(1), TlvErrorCode::Unknown)
            }
        }
    }

    fn handle_m1(&mut self, tlv: &TlvList, store: &dyn PairingStore) -> PairVerifyReply {
        let Some(client_pk_slice) =
            require_fixed_len(tlv, TlvTag::PUBLIC_KEY, ED25519_PUBLIC_KEY_LEN)
        else {
            return verify_error(0x02, TlvErrorCode::Authentication);
        };
        let Ok(client_pk_bytes): Result<[u8; 32], _> = client_pk_slice.try_into() else {
            return verify_error(0x02, TlvErrorCode::Authentication);
        };
        let client_pk = X25519PublicKey::from(client_pk_bytes);

        let accessory_sk = EphemeralSecret::random_from_rng(rand_core::OsRng);
        let accessory_pk = X25519PublicKey::from(&accessory_sk);
        let shared = accessory_sk.diffie_hellman(&client_pk);
        if !shared.was_contributory() {
            return verify_error(0x02, TlvErrorCode::Authentication);
        }
        let shared_secret = SymmetricKey(*shared.as_bytes());

        // Sign AccessoryInfo = AccessoryPK || AccessoryPairingID || ClientPK
        // (HAP R2 Section 4.8.2 / 5.7.2 steps 3-4).
        let identity = store.bridge_identity();
        let accessory_pk_bytes = *accessory_pk.as_bytes();
        let acc_info = pair_verify_accessory_info(
            &accessory_pk_bytes,
            identity.pairing_id.as_bytes(),
            &client_pk_bytes,
        );
        let acc_sig = identity.signing_key.sign(&acc_info);

        let mut sub_tlv = TlvList::new();
        sub_tlv
            .push(TlvTag::IDENTIFIER, identity.pairing_id.into_bytes())
            .push(TlvTag::SIGNATURE, acc_sig.to_bytes().to_vec());

        let Ok(session_key) = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        ) else {
            return verify_error(0x02, TlvErrorCode::Unknown);
        };

        let nonce_m2 = hap_label_nonce(b"PV-Msg02");
        let Ok(encrypted_m2) =
            chacha20_encrypt(session_key.as_bytes(), &nonce_m2, &[], &sub_tlv.encode())
        else {
            return verify_error(0x02, TlvErrorCode::Unknown);
        };

        let mut resp = TlvList::new();
        resp.push_u8(TlvTag::STATE, 0x02)
            .push(TlvTag::PUBLIC_KEY, accessory_pk.as_bytes().to_vec())
            .push(TlvTag::ENCRYPTED_DATA, encrypted_m2);

        // HAP R2 Section 4.8.4 / 5.7.4: a later Pair Verify request from the same
        // controller must tear down the in-flight exchange and accept the newest one, so
        // replacing `self.step` here drops (and zeroizes) the previous ephemeral state.
        self.step = PairVerifyStep::AwaitingM3 {
            client_pk: client_pk_bytes,
            accessory_pk: accessory_pk_bytes,
            shared_secret,
            session_key,
        };

        PairVerifyReply {
            tlv_bytes: resp.encode(),
            established: None,
        }
    }

    fn handle_m3(&mut self, tlv: &TlvList, store: &dyn PairingStore) -> PairVerifyReply {
        let prev = std::mem::replace(&mut self.step, PairVerifyStep::Idle);
        let PairVerifyStep::AwaitingM3 {
            client_pk,
            accessory_pk,
            shared_secret,
            session_key,
        } = prev
        else {
            return verify_error(0x04, TlvErrorCode::Unknown);
        };

        let Some(encrypted_data) =
            require_bounded_len(tlv, TlvTag::ENCRYPTED_DATA, 1, MAX_ENCRYPTED_DATA_LEN)
        else {
            return verify_error(0x04, TlvErrorCode::Unknown);
        };

        let nonce_m3 = hap_label_nonce(b"PV-Msg03");
        let Ok(plaintext) =
            chacha20_decrypt(session_key.as_bytes(), &nonce_m3, &[], encrypted_data)
        else {
            return verify_error(0x04, TlvErrorCode::Authentication);
        };

        let Ok(sub_tlv) = TlvList::decode(&plaintext) else {
            return verify_error(0x04, TlvErrorCode::Unknown);
        };
        if has_duplicate_tags(&sub_tlv) {
            return verify_error(0x04, TlvErrorCode::Unknown);
        }
        let (Some(ctrl_id), Some(ctrl_sig_slice)) = (
            require_bounded_len(&sub_tlv, TlvTag::IDENTIFIER, 1, MAX_PAIRING_ID_LEN),
            require_fixed_len(&sub_tlv, TlvTag::SIGNATURE, ED25519_SIGNATURE_LEN),
        ) else {
            return verify_error(0x04, TlvErrorCode::Unknown);
        };

        let Some(paired) = store.get_pairing(ctrl_id) else {
            return verify_error(0x04, TlvErrorCode::Authentication);
        };
        let Ok(ctrl_vk) = paired.verifying_key() else {
            return verify_error(0x04, TlvErrorCode::Authentication);
        };
        let Ok(ctrl_sig) = Signature::from_slice(ctrl_sig_slice) else {
            return verify_error(0x04, TlvErrorCode::Authentication);
        };

        // Verify iOSDeviceInfo = ClientPK || iOSDevicePairingID || AccessoryPK
        // (HAP R2 Section 4.8.3 / 5.7.3 step 7).
        let ctrl_info = pair_verify_controller_info(&client_pk, ctrl_id, &accessory_pk);

        if ctrl_vk.verify(&ctrl_info, &ctrl_sig).is_err() {
            return verify_error(0x04, TlvErrorCode::Authentication);
        }

        // Derive per-connection ChaCha20-Poly1305 transport keys (HAP R2 Table 6-15).
        let Ok(accessory_to_controller) = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Control-Salt",
            b"Control-Read-Encryption-Key",
        ) else {
            return verify_error(0x04, TlvErrorCode::Unknown);
        };
        let Ok(controller_to_accessory) = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Control-Salt",
            b"Control-Write-Encryption-Key",
        ) else {
            return verify_error(0x04, TlvErrorCode::Unknown);
        };

        let mut resp = TlvList::new();
        resp.push_u8(TlvTag::STATE, 0x04);

        PairVerifyReply {
            tlv_bytes: resp.encode(),
            established: Some((
                VerifiedController {
                    id: paired.id,
                    permissions: paired.permissions,
                },
                SessionKeys {
                    accessory_to_controller,
                    controller_to_accessory,
                },
            )),
        }
    }
}

fn verify_error(state: u8, code: TlvErrorCode) -> PairVerifyReply {
    let mut resp = TlvList::new();
    resp.push_u8(TlvTag::STATE, state)
        .push_u8(TlvTag::ERROR, code as u8);
    PairVerifyReply {
        tlv_bytes: resp.encode(),
        established: None,
    }
}

/// Outcome of handling `POST /pairings` on a verified encrypted session.
pub struct PairingsReply {
    pub tlv_bytes: Vec<u8>,
    /// True if all pairings were removed and the bridge is now unpaired (`sf = 1`).
    pub became_unpaired: bool,
    /// All controller IDs removed (including non-admin controllers cleared when the last
    /// admin pairing is removed, per HAP R2 Section 4.11) so every active session is closed.
    ///
    /// Also populated when a removal could **not** be committed to the store: the reply then
    /// carries an error as well, but the IDs are still reported so the sessions are closed
    /// instead of continuing to receive events.
    pub removed_controller_ids: Vec<Vec<u8>>,
}

/// Handles `POST /pairings` (Add Pairing, Remove Pairing, List Pairings).
///
/// All three methods require an admin caller (HAP R2 Sections 4.10.2, 4.11.2 and 4.12.2,
/// each "Verify that the controller sending the request has the admin bit set"). In
/// particular a non-admin can never remove an admin pairing, nor its own: `RemovePairing`
/// is admin-only, which is strictly stronger than "a non-admin may only remove itself".
pub fn handle_pairings(
    request_tlv: &[u8],
    caller: &VerifiedController,
    store: &dyn PairingStore,
) -> PairingsReply {
    let Ok(tlv) = TlvList::decode(request_tlv) else {
        return pairings_error(TlvErrorCode::Unknown);
    };
    if has_duplicate_tags(&tlv) {
        return pairings_error(TlvErrorCode::Unknown);
    }
    let Ok(state) = tlv.require_u8(TlvTag::STATE) else {
        return pairings_error(TlvErrorCode::Unknown);
    };
    if state != 0x01 {
        return pairings_error(TlvErrorCode::Unknown);
    }
    let Ok(method) = tlv
        .require_u8(TlvTag::METHOD)
        .and_then(PairingMethod::try_from)
    else {
        return pairings_error(TlvErrorCode::Unknown);
    };

    match method {
        PairingMethod::AddPairing => {
            if !caller.permissions.is_admin() {
                return pairings_error(TlvErrorCode::Authentication);
            }
            let (Some(id), Some(ltpk_slice), Ok(perms_raw)) = (
                require_bounded_len(&tlv, TlvTag::IDENTIFIER, 1, MAX_PAIRING_ID_LEN),
                require_fixed_len(&tlv, TlvTag::PUBLIC_KEY, ED25519_PUBLIC_KEY_LEN),
                tlv.require_u8(TlvTag::PERMISSIONS),
            ) else {
                return pairings_error(TlvErrorCode::Unknown);
            };
            let Ok(ltpk): Result<[u8; 32], _> = ltpk_slice.try_into() else {
                return pairings_error(TlvErrorCode::Unknown);
            };
            let Ok(permissions) = PairingPermissions::try_from(perms_raw) else {
                return pairings_error(TlvErrorCode::Unknown);
            };
            if let Some(existing) = store.get_pairing(id) {
                if existing.ltpk != ltpk {
                    return pairings_error(TlvErrorCode::Unknown);
                }
            }
            match store.put_pairing(PairedController {
                id: id.to_vec(),
                ltpk,
                permissions,
            }) {
                Ok(()) => {}
                // The store is at its pairing cap and this identifier is new: answer with the
                // dedicated HAP code instead of a generic failure, so the controller can tell
                // "this bridge is full" from "this request was malformed".
                Err(PairingStoreError::MaxPeers(_)) => {
                    return pairings_error(TlvErrorCode::MaxPeers);
                }
                Err(_) => return pairings_error(TlvErrorCode::Unknown),
            }
            let mut resp = TlvList::new();
            resp.push_u8(TlvTag::STATE, 0x02);
            PairingsReply {
                tlv_bytes: resp.encode(),
                became_unpaired: false,
                removed_controller_ids: Vec::new(),
            }
        }
        PairingMethod::RemovePairing => {
            // HAP R2 Section 4.11.2 step 2: admin only. This is what stops a non-admin from
            // removing an admin (or itself).
            if !caller.permissions.is_admin() {
                return pairings_error(TlvErrorCode::Authentication);
            }
            let Some(target_id) =
                require_bounded_len(&tlv, TlvTag::IDENTIFIER, 1, MAX_PAIRING_ID_LEN)
            else {
                return pairings_error(TlvErrorCode::Unknown);
            };

            // A removal that cannot be committed must still stop this controller's access
            // *now*: report it in `removed_controller_ids` even when the store refused, so the
            // server closes every live session for it instead of leaving them receiving
            // events. The error reply still tells the caller the removal did not take.
            let mut removed_ids = vec![target_id.to_vec()];
            if store.remove_pairing(target_id).is_err() {
                return pairings_error_with_removed(TlvErrorCode::Unknown, removed_ids);
            }

            // HAP R2 Section 4.11: if the last Admin pairing was removed, clear all
            // remaining RegularUser pairings so the bridge returns cleanly to unpaired mode
            // instead of wedging with no administrator.
            let any_admin_left = store
                .list_pairings()
                .iter()
                .any(|p| p.permissions.is_admin());
            if !any_admin_left {
                match store.clear_all_pairings() {
                    Ok(extra) => {
                        for id in extra {
                            if !removed_ids.contains(&id) {
                                removed_ids.push(id);
                            }
                        }
                    }
                    Err(_) => {
                        return pairings_error_with_removed(TlvErrorCode::Unknown, removed_ids)
                    }
                }
            }

            let mut resp = TlvList::new();
            resp.push_u8(TlvTag::STATE, 0x02);
            PairingsReply {
                tlv_bytes: resp.encode(),
                became_unpaired: !store.is_paired(),
                removed_controller_ids: removed_ids,
            }
        }
        PairingMethod::ListPairings => {
            if !caller.permissions.is_admin() {
                return pairings_error(TlvErrorCode::Authentication);
            }
            let pairings = store.list_pairings();
            let mut resp = TlvList::new();
            resp.push_u8(TlvTag::STATE, 0x02);
            for (idx, p) in pairings.iter().enumerate() {
                if idx > 0 {
                    resp.push_separator();
                }
                resp.push(TlvTag::IDENTIFIER, p.id.clone())
                    .push(TlvTag::PUBLIC_KEY, p.ltpk.to_vec())
                    .push_u8(TlvTag::PERMISSIONS, p.permissions.as_u8());
            }
            PairingsReply {
                tlv_bytes: resp.encode(),
                became_unpaired: false,
                removed_controller_ids: Vec::new(),
            }
        }
        _ => pairings_error(TlvErrorCode::Unknown),
    }
}

fn pairings_error(code: TlvErrorCode) -> PairingsReply {
    pairings_error_with_removed(code, Vec::new())
}

/// Error reply that still names the controllers whose access must stop immediately.
///
/// Used when a removal could not be committed to the store: the reply carries the HAP error
/// *and* the controller IDs, so the server disconnects their live sessions rather than leaving
/// them receiving events while the store still holds the pairing.
fn pairings_error_with_removed(
    code: TlvErrorCode,
    removed_controller_ids: Vec<Vec<u8>>,
) -> PairingsReply {
    let mut resp = TlvList::new();
    resp.push_u8(TlvTag::STATE, 0x02)
        .push_u8(TlvTag::ERROR, code as u8);
    PairingsReply {
        tlv_bytes: resp.encode(),
        became_unpaired: false,
        removed_controller_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        BridgeIdentity, InMemoryPairingStore, PairingStoreError, MAX_PAIRED_CONTROLLERS,
    };
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicU32;
    use totem_adapter_sdk::totem_core::ThingId;
    use x25519_dalek::StaticSecret;

    const SETUP_CODE: &str = "123-45-678";

    fn store() -> InMemoryPairingStore {
        InMemoryPairingStore::new("02:00:00:00:00:01", SETUP_CODE).expect("valid store")
    }

    /// Store whose every write fails, as a `FilePairingStore` does when its directory becomes
    /// unwritable. Reads still answer from memory.
    struct FailingWriteStore {
        inner: InMemoryPairingStore,
    }

    fn write_failure() -> PairingStoreError {
        PairingStoreError::Io(std::io::Error::other("injected write failure"))
    }

    impl PairingStore for FailingWriteStore {
        fn bridge_identity(&self) -> BridgeIdentity {
            self.inner.bridge_identity()
        }

        fn setup_code(&self) -> String {
            self.inner.setup_code()
        }

        fn get_pairing(&self, controller_id: &[u8]) -> Option<PairedController> {
            self.inner.get_pairing(controller_id)
        }

        fn put_pairing(&self, _controller: PairedController) -> Result<(), PairingStoreError> {
            Err(write_failure())
        }

        fn remove_pairing(&self, _controller_id: &[u8]) -> Result<bool, PairingStoreError> {
            Err(write_failure())
        }

        fn clear_all_pairings(&self) -> Result<Vec<Vec<u8>>, PairingStoreError> {
            Err(write_failure())
        }

        fn list_pairings(&self) -> Vec<PairedController> {
            self.inner.list_pairings()
        }

        fn bump_config_number(&self) -> u32 {
            self.inner.bump_config_number()
        }

        fn load_aid_assignments(&self) -> HashMap<ThingId, u64> {
            self.inner.load_aid_assignments()
        }

        fn save_aid_assignment(
            &self,
            _thing_id: ThingId,
            _aid: u64,
        ) -> Result<(), PairingStoreError> {
            Err(write_failure())
        }

        fn remove_aid_assignment(&self, _aid: u64) -> Result<(), PairingStoreError> {
            Err(write_failure())
        }
    }

    fn paired(id: &[u8], permissions: PairingPermissions) -> PairedController {
        PairedController {
            id: id.to_vec(),
            ltpk: SigningKey::generate(&mut rand_core::OsRng)
                .verifying_key()
                .to_bytes(),
            permissions,
        }
    }

    fn add_pairing_request(id: &[u8], ltpk: [u8; 32], permissions: PairingPermissions) -> Vec<u8> {
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::AddPairing as u8)
            .push(TlvTag::IDENTIFIER, id.to_vec())
            .push(TlvTag::PUBLIC_KEY, ltpk.to_vec())
            .push_u8(TlvTag::PERMISSIONS, permissions as u8);
        req.encode()
    }

    fn remove_pairing_request(id: &[u8]) -> Vec<u8> {
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::RemovePairing as u8)
            .push(TlvTag::IDENTIFIER, id.to_vec());
        req.encode()
    }

    fn admin_caller(id: &[u8]) -> VerifiedController {
        VerifiedController {
            id: id.to_vec(),
            permissions: PairingPermissions::Admin,
        }
    }

    fn decode(bytes: &[u8]) -> TlvList {
        TlvList::decode(bytes).expect("valid TLV8")
    }

    fn error_code(tlv: &TlvList) -> Option<u8> {
        tlv.get_u8(TlvTag::ERROR).ok().flatten()
    }

    /// Drives a full Pair-Setup M1..M6 exchange with a controller identity of our own.
    async fn complete_pair_setup(
        state: &mut PairSetupState,
        store: &InMemoryPairingStore,
        controller_id: &[u8],
    ) -> (SigningKey, TlvList) {
        let attempts = AtomicU32::new(0);

        // M1 -> M2
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let reply = state.handle(&m1.encode(), store, &attempts).await;
        assert!(state.is_active());
        let m2 = decode(&reply.tlv_bytes);
        assert_eq!(m2.require_u8(TlvTag::STATE).unwrap(), 0x02);
        assert_eq!(error_code(&m2), None);
        let server_pk = m2.require(TlvTag::PUBLIC_KEY).unwrap().to_vec();
        let salt = m2.require(TlvTag::SALT).unwrap().to_vec();
        assert_eq!(server_pk.len(), MAX_SRP_PUBLIC_KEY_LEN);

        // M3 -> M4
        let srp = crate::crypto::SrpClient::respond(SETUP_CODE, &salt, &server_pk)
            .expect("client SRP respond");
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::PROOF, srp.client_proof().to_vec());
        let reply = state.handle(&m3.encode(), store, &attempts).await;
        let m4 = decode(&reply.tlv_bytes);
        assert_eq!(m4.require_u8(TlvTag::STATE).unwrap(), 0x04);
        assert_eq!(error_code(&m4), None);
        let session_key = srp
            .verify_server_proof(m4.require(TlvTag::PROOF).unwrap())
            .expect("M2 proof");

        // M5 -> M6
        let enc_key = hkdf_sha512_32(
            &session_key,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )
        .unwrap();
        let ctrl_x = hkdf_sha512_32(
            &session_key,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        )
        .unwrap();
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let ltpk = signing.verifying_key().to_bytes();
        let mut ctrl_info = Vec::new();
        ctrl_info.extend_from_slice(ctrl_x.as_bytes());
        ctrl_info.extend_from_slice(controller_id);
        ctrl_info.extend_from_slice(&ltpk);
        let sig = signing.sign(&ctrl_info);

        let mut sub = TlvList::new();
        sub.push(TlvTag::IDENTIFIER, controller_id.to_vec())
            .push(TlvTag::PUBLIC_KEY, ltpk.to_vec())
            .push(TlvTag::SIGNATURE, sig.to_bytes().to_vec());
        let encrypted = chacha20_encrypt(
            enc_key.as_bytes(),
            &hap_label_nonce(b"PS-Msg05"),
            &[],
            &sub.encode(),
        )
        .unwrap();

        let mut m5 = TlvList::new();
        m5.push_u8(TlvTag::STATE, 0x05)
            .push(TlvTag::ENCRYPTED_DATA, encrypted);
        let reply = state.handle(&m5.encode(), store, &attempts).await;
        assert!(reply.newly_paired);
        assert!(!state.is_active(), "handshake must be finished after M6");
        let m6 = decode(&reply.tlv_bytes);
        assert_eq!(m6.require_u8(TlvTag::STATE).unwrap(), 0x06);
        assert_eq!(error_code(&m6), None);
        (signing, m6)
    }

    /// Drives Pair-Verify M1..M4 for an already paired controller.
    fn complete_pair_verify(
        state: &mut PairVerifyState,
        store: &InMemoryPairingStore,
        controller_id: &[u8],
        controller_signing: &SigningKey,
    ) -> (VerifiedController, SessionKeys, [u8; 32], [u8; 32]) {
        let client_sk = StaticSecret::random_from_rng(rand_core::OsRng);
        let client_pk = *X25519PublicKey::from(&client_sk).as_bytes();

        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, client_pk.to_vec());
        let reply = state.handle(&m1.encode(), store);
        assert!(reply.established.is_none());
        let m2 = decode(&reply.tlv_bytes);
        assert_eq!(m2.require_u8(TlvTag::STATE).unwrap(), 0x02);
        assert_eq!(error_code(&m2), None);

        let accessory_pk: [u8; 32] = m2.require(TlvTag::PUBLIC_KEY).unwrap().try_into().unwrap();
        let shared = client_sk.diffie_hellman(&X25519PublicKey::from(accessory_pk));
        let pv_key = hkdf_sha512_32(
            shared.as_bytes(),
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .unwrap();

        // Verify the accessory's M2 signature covers exactly
        // AccessoryPK || AccessoryPairingID || ClientPK (HAP R2 Section 4.8.2 / 5.7.2).
        let plaintext = chacha20_decrypt(
            pv_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg02"),
            &[],
            m2.require(TlvTag::ENCRYPTED_DATA).unwrap(),
        )
        .expect("decrypt M2");
        let sub = decode(&plaintext);
        let identity = store.bridge_identity();
        assert_eq!(
            sub.require(TlvTag::IDENTIFIER).unwrap(),
            identity.pairing_id.as_bytes()
        );
        let acc_sig = Signature::from_slice(sub.require(TlvTag::SIGNATURE).unwrap()).unwrap();
        let acc_info =
            pair_verify_accessory_info(&accessory_pk, identity.pairing_id.as_bytes(), &client_pk);
        identity
            .verifying_key()
            .verify(&acc_info, &acc_sig)
            .expect("accessory signature must cover AccessoryPK || AccessoryPairingID || ClientPK");
        // Any other order must NOT verify.
        let mut wrong_order = Vec::new();
        wrong_order.extend_from_slice(&client_pk);
        wrong_order.extend_from_slice(identity.pairing_id.as_bytes());
        wrong_order.extend_from_slice(&accessory_pk);
        assert!(identity
            .verifying_key()
            .verify(&wrong_order, &acc_sig)
            .is_err());

        // M3 -> M4
        let ctrl_info = pair_verify_controller_info(&client_pk, controller_id, &accessory_pk);
        let ctrl_sig = controller_signing.sign(&ctrl_info);
        let mut m3_sub = TlvList::new();
        m3_sub
            .push(TlvTag::IDENTIFIER, controller_id.to_vec())
            .push(TlvTag::SIGNATURE, ctrl_sig.to_bytes().to_vec());
        let encrypted = chacha20_encrypt(
            pv_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg03"),
            &[],
            &m3_sub.encode(),
        )
        .unwrap();
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::ENCRYPTED_DATA, encrypted);
        let reply = state.handle(&m3.encode(), store);
        let m4 = decode(&reply.tlv_bytes);
        assert_eq!(m4.require_u8(TlvTag::STATE).unwrap(), 0x04);
        assert_eq!(error_code(&m4), None);
        let (controller, keys) = reply.established.expect("M4 must establish a session");
        (controller, keys, client_pk, accessory_pk)
    }

    #[tokio::test]
    async fn pair_setup_completes_and_persists_admin() {
        let store = store();
        let mut state = PairSetupState::new();
        complete_pair_setup(&mut state, &store, b"controller-a").await;
        let paired = store.get_pairing(b"controller-a").expect("pairing stored");
        assert!(paired.permissions.is_admin());
    }

    #[tokio::test]
    async fn pair_setup_cannot_skip_steps() {
        let store = store();
        let attempts = AtomicU32::new(0);

        // M3 on a fresh connection: no SRP challenge exists.
        let mut state = PairSetupState::new();
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, vec![1u8; MAX_SRP_PUBLIC_KEY_LEN])
            .push(TlvTag::PROOF, vec![2u8; SRP_PROOF_LEN]);
        let reply = state.handle(&m3.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(tlv.require_u8(TlvTag::STATE).unwrap(), 0x04);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));

        // M5 on a fresh connection: no session key exists.
        let mut state = PairSetupState::new();
        let mut m5 = TlvList::new();
        m5.push_u8(TlvTag::STATE, 0x05)
            .push(TlvTag::ENCRYPTED_DATA, vec![0u8; 64]);
        let reply = state.handle(&m5.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(tlv.require_u8(TlvTag::STATE).unwrap(), 0x06);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));
        assert!(!state.is_active());
    }

    #[tokio::test]
    async fn pair_setup_rejects_reentry_into_finished_state() {
        let store = store();
        let mut state = PairSetupState::new();
        let (_signing, m6) = complete_pair_setup(&mut state, &store, b"controller-b").await;
        assert!(!state.is_active());

        // Replaying M5 after M6 must not be accepted.
        let attempts = AtomicU32::new(0);
        let mut m5 = TlvList::new();
        m5.push_u8(TlvTag::STATE, 0x05)
            .push(TlvTag::ENCRYPTED_DATA, vec![0u8; 64]);
        let reply = state.handle(&m5.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));

        // M2/M4/M6 are accessory-side states; a controller must never send them.
        for bogus in [0x00u8, 0x02, 0x04, 0x06, 0x07, 0xFF] {
            let mut req = TlvList::new();
            req.push_u8(TlvTag::STATE, bogus);
            let reply = state.handle(&req.encode(), &store, &attempts).await;
            let tlv = decode(&reply.tlv_bytes);
            assert_eq!(
                error_code(&tlv),
                Some(TlvErrorCode::Unknown as u8),
                "state {bogus} must be rejected"
            );
            assert!(!state.is_active());
        }
        let _ = m6;
    }

    #[tokio::test]
    async fn pair_setup_rejects_duplicate_and_oversized_fields() {
        let store = store();
        let attempts = AtomicU32::new(0);

        // Two STATE items separated by 0xFF: ambiguous, must be rejected.
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8)
            .push_separator()
            .push_u8(TlvTag::STATE, 0x05);
        let mut state = PairSetupState::new();
        let reply = state.handle(&req.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));

        // Oversized SRP public key and proof in M3 must be rejected before any modpow.
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let mut state = PairSetupState::new();
        let reply = state.handle(&m1.encode(), &store, &attempts).await;
        assert!(state.is_active());
        assert_eq!(
            decode(&reply.tlv_bytes).require_u8(TlvTag::STATE).unwrap(),
            0x02
        );

        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, vec![1u8; MAX_SRP_PUBLIC_KEY_LEN + 1])
            .push(TlvTag::PROOF, vec![2u8; SRP_PROOF_LEN]);
        let reply = state.handle(&m3.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(tlv.require_u8(TlvTag::STATE).unwrap(), 0x04);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));
        assert!(!state.is_active(), "a malformed M3 must drop the handshake");

        // Wrong-length proof.
        let mut state = PairSetupState::new();
        let reply = state.handle(&m1.encode(), &store, &attempts).await;
        let _ = reply;
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, vec![1u8; MAX_SRP_PUBLIC_KEY_LEN])
            .push(TlvTag::PROOF, vec![2u8; SRP_PROOF_LEN - 1]);
        let reply = state.handle(&m3.encode(), &store, &attempts).await;
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );
    }

    #[tokio::test]
    async fn pair_setup_rejects_wrong_setup_code() {
        let store = store();
        let attempts = AtomicU32::new(0);
        let mut state = PairSetupState::new();

        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let reply = state.handle(&m1.encode(), &store, &attempts).await;
        let m2 = decode(&reply.tlv_bytes);
        let server_pk = m2.require(TlvTag::PUBLIC_KEY).unwrap().to_vec();
        let salt = m2.require(TlvTag::SALT).unwrap().to_vec();

        let srp = crate::crypto::SrpClient::respond("999-99-999", &salt, &server_pk)
            .expect("client respond");
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::PROOF, srp.client_proof().to_vec());
        let reply = state.handle(&m3.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(tlv.require_u8(TlvTag::STATE).unwrap(), 0x04);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Authentication as u8));
        // The counter now packs the failure count with the second it was recorded in, so the
        // raw atomic is not the count; decode it the way `handle_m1` does.
        assert_eq!(
            decode_attempt_count(
                attempts.load(std::sync::atomic::Ordering::Relaxed),
                attempt_clock_secs()
            ),
            1
        );
        assert!(!state.is_active());
        assert!(!store.is_paired());
    }

    #[tokio::test]
    async fn pair_setup_refuses_when_already_paired() {
        let store = store();
        let mut state = PairSetupState::new();
        complete_pair_setup(&mut state, &store, b"controller-c").await;

        let attempts = AtomicU32::new(0);
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let reply = state.handle(&m1.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unavailable as u8));
    }

    #[tokio::test]
    async fn pair_verify_completes_and_establishes_session() {
        let store = store();
        let mut setup = PairSetupState::new();
        let (signing, _m6) = complete_pair_setup(&mut setup, &store, b"controller-d").await;

        let mut verify = PairVerifyState::new();
        let (controller, keys, _client_pk, _accessory_pk) =
            complete_pair_verify(&mut verify, &store, b"controller-d", &signing);
        assert_eq!(controller.id, b"controller-d".to_vec());
        assert!(controller.permissions.is_admin());
        // The two directions must use different keys.
        assert_ne!(
            keys.accessory_to_controller.as_bytes(),
            keys.controller_to_accessory.as_bytes()
        );
    }

    #[tokio::test]
    async fn pair_verify_cannot_skip_or_repeat_steps() {
        let store = store();
        let mut setup = PairSetupState::new();
        let (signing, _m6) = complete_pair_setup(&mut setup, &store, b"controller-e").await;

        // M3 without M1.
        let mut verify = PairVerifyState::new();
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::ENCRYPTED_DATA, vec![0u8; 64]);
        let reply = verify.handle(&m3.encode(), &store);
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(tlv.require_u8(TlvTag::STATE).unwrap(), 0x04);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));
        assert!(reply.established.is_none());

        // Complete once, then replay M3: the finished state must not be re-enterable.
        let mut verify = PairVerifyState::new();
        complete_pair_verify(&mut verify, &store, b"controller-e", &signing);
        let reply = verify.handle(&m3.encode(), &store);
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));
        assert!(reply.established.is_none());

        // Accessory-side and unknown states are rejected.
        for bogus in [0x00u8, 0x02, 0x04, 0x05, 0xFF] {
            let mut req = TlvList::new();
            req.push_u8(TlvTag::STATE, bogus);
            let reply = verify.handle(&req.encode(), &store);
            let tlv = decode(&reply.tlv_bytes);
            assert_eq!(
                error_code(&tlv),
                Some(TlvErrorCode::Unknown as u8),
                "state {bogus} must be rejected"
            );
            assert!(reply.established.is_none());
        }
    }

    #[tokio::test]
    async fn pair_verify_rejects_bad_lengths_and_duplicates() {
        let store = store();
        let mut setup = PairSetupState::new();
        let (_signing, _m6) = complete_pair_setup(&mut setup, &store, b"controller-f").await;

        // Wrong-length Curve25519 public key.
        let mut verify = PairVerifyState::new();
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, vec![7u8; 31]);
        let reply = verify.handle(&m1.encode(), &store);
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Authentication as u8));
        assert!(reply.established.is_none());

        // Duplicate STATE.
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, vec![7u8; 32])
            .push_separator()
            .push_u8(TlvTag::STATE, 0x03);
        let mut verify = PairVerifyState::new();
        let reply = verify.handle(&req.encode(), &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );
        assert!(reply.established.is_none());

        // Oversized encrypted data in M3.
        let mut verify = PairVerifyState::new();
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, vec![7u8; 32]);
        let _ = verify.handle(&m1.encode(), &store);
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03).push(
            TlvTag::ENCRYPTED_DATA,
            vec![0u8; MAX_ENCRYPTED_DATA_LEN + 1],
        );
        let reply = verify.handle(&m3.encode(), &store);
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(tlv.require_u8(TlvTag::STATE).unwrap(), 0x04);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Unknown as u8));
        assert!(reply.established.is_none());
    }

    #[tokio::test]
    async fn pair_verify_rejects_unknown_controller_and_bad_signature() {
        let store = store();
        let mut setup = PairSetupState::new();
        let (signing, _m6) = complete_pair_setup(&mut setup, &store, b"controller-g").await;

        // A controller that is not in the pairing list.
        let other = SigningKey::generate(&mut rand_core::OsRng);
        let mut verify = PairVerifyState::new();
        let client_sk = StaticSecret::random_from_rng(rand_core::OsRng);
        let client_pk = *X25519PublicKey::from(&client_sk).as_bytes();
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, client_pk.to_vec());
        let reply = verify.handle(&m1.encode(), &store);
        let m2 = decode(&reply.tlv_bytes);
        let accessory_pk: [u8; 32] = m2.require(TlvTag::PUBLIC_KEY).unwrap().try_into().unwrap();
        let shared = client_sk.diffie_hellman(&X25519PublicKey::from(accessory_pk));
        let pv_key = hkdf_sha512_32(
            shared.as_bytes(),
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .unwrap();

        let mut sub = TlvList::new();
        sub.push(TlvTag::IDENTIFIER, b"not-paired".to_vec()).push(
            TlvTag::SIGNATURE,
            other.sign(b"whatever").to_bytes().to_vec(),
        );
        let encrypted = chacha20_encrypt(
            pv_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg03"),
            &[],
            &sub.encode(),
        )
        .unwrap();
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::ENCRYPTED_DATA, encrypted);
        let reply = verify.handle(&m3.encode(), &store);
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&tlv), Some(TlvErrorCode::Authentication as u8));
        assert!(reply.established.is_none());

        // Known controller, but a signature over the wrong concatenation order.
        let mut verify = PairVerifyState::new();
        let reply = verify.handle(&m1.encode(), &store);
        let m2 = decode(&reply.tlv_bytes);
        let accessory_pk: [u8; 32] = m2.require(TlvTag::PUBLIC_KEY).unwrap().try_into().unwrap();
        let shared = client_sk.diffie_hellman(&X25519PublicKey::from(accessory_pk));
        let pv_key = hkdf_sha512_32(
            shared.as_bytes(),
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .unwrap();
        let mut wrong = Vec::new();
        wrong.extend_from_slice(&accessory_pk);
        wrong.extend_from_slice(b"controller-g");
        wrong.extend_from_slice(&client_pk);
        let mut sub = TlvList::new();
        sub.push(TlvTag::IDENTIFIER, b"controller-g".to_vec())
            .push(TlvTag::SIGNATURE, signing.sign(&wrong).to_bytes().to_vec());
        let encrypted = chacha20_encrypt(
            pv_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg03"),
            &[],
            &sub.encode(),
        )
        .unwrap();
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::ENCRYPTED_DATA, encrypted);
        let reply = verify.handle(&m3.encode(), &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Authentication as u8)
        );
        assert!(reply.established.is_none());
    }

    #[tokio::test]
    async fn pairings_enforce_admin_permissions() {
        let store = store();
        let mut setup = PairSetupState::new();
        let (_signing, _m6) = complete_pair_setup(&mut setup, &store, b"admin").await;
        let admin = VerifiedController {
            id: b"admin".to_vec(),
            permissions: PairingPermissions::Admin,
        };
        let guest = VerifiedController {
            id: b"guest".to_vec(),
            permissions: PairingPermissions::RegularUser,
        };

        let guest_key = SigningKey::generate(&mut rand_core::OsRng);
        let mut add = TlvList::new();
        add.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::AddPairing as u8)
            .push(TlvTag::IDENTIFIER, b"guest".to_vec())
            .push(
                TlvTag::PUBLIC_KEY,
                guest_key.verifying_key().to_bytes().to_vec(),
            )
            .push_u8(TlvTag::PERMISSIONS, PairingPermissions::RegularUser as u8);

        // A non-admin cannot add a pairing.
        let reply = handle_pairings(&add.encode(), &guest, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Authentication as u8)
        );
        assert!(!store.is_paired() || store.get_pairing(b"guest").is_none());

        // An admin can.
        let reply = handle_pairings(&add.encode(), &admin, &store);
        assert_eq!(error_code(&decode(&reply.tlv_bytes)), None);
        assert!(store.get_pairing(b"guest").is_some());

        // A non-admin cannot list pairings.
        let mut list = TlvList::new();
        list.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::ListPairings as u8);
        let reply = handle_pairings(&list.encode(), &guest, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Authentication as u8)
        );

        // A non-admin cannot remove an admin...
        let mut remove_admin = TlvList::new();
        remove_admin
            .push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::RemovePairing as u8)
            .push(TlvTag::IDENTIFIER, b"admin".to_vec());
        let reply = handle_pairings(&remove_admin.encode(), &guest, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Authentication as u8)
        );
        assert!(store.get_pairing(b"admin").is_some());

        // ...nor itself.
        let mut remove_self = TlvList::new();
        remove_self
            .push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::RemovePairing as u8)
            .push(TlvTag::IDENTIFIER, b"guest".to_vec());
        let reply = handle_pairings(&remove_self.encode(), &guest, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Authentication as u8)
        );
        assert!(store.get_pairing(b"guest").is_some());
    }

    #[tokio::test]
    async fn removing_last_admin_clears_every_pairing() {
        let store = store();
        let mut setup = PairSetupState::new();
        complete_pair_setup(&mut setup, &store, b"admin").await;
        let admin = VerifiedController {
            id: b"admin".to_vec(),
            permissions: PairingPermissions::Admin,
        };

        let guest_key = SigningKey::generate(&mut rand_core::OsRng);
        let mut add = TlvList::new();
        add.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::AddPairing as u8)
            .push(TlvTag::IDENTIFIER, b"guest".to_vec())
            .push(
                TlvTag::PUBLIC_KEY,
                guest_key.verifying_key().to_bytes().to_vec(),
            )
            .push_u8(TlvTag::PERMISSIONS, PairingPermissions::RegularUser as u8);
        handle_pairings(&add.encode(), &admin, &store);
        assert_eq!(store.list_pairings().len(), 2);

        let mut remove = TlvList::new();
        remove
            .push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::RemovePairing as u8)
            .push(TlvTag::IDENTIFIER, b"admin".to_vec());
        let reply = handle_pairings(&remove.encode(), &admin, &store);
        assert_eq!(error_code(&decode(&reply.tlv_bytes)), None);
        assert!(reply.became_unpaired);
        assert!(reply.removed_controller_ids.contains(&b"admin".to_vec()));
        assert!(reply.removed_controller_ids.contains(&b"guest".to_vec()));
        assert!(!store.is_paired());
    }

    #[tokio::test]
    async fn pairings_reject_malformed_requests() {
        let store = store();
        let mut setup = PairSetupState::new();
        complete_pair_setup(&mut setup, &store, b"admin").await;
        let admin = VerifiedController {
            id: b"admin".to_vec(),
            permissions: PairingPermissions::Admin,
        };

        // State must be M1.
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x03)
            .push_u8(TlvTag::METHOD, PairingMethod::ListPairings as u8);
        let reply = handle_pairings(&req.encode(), &admin, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );

        // Pair-Setup methods are not valid on /pairings.
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let reply = handle_pairings(&req.encode(), &admin, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );

        // Duplicate PERMISSIONS / oversized identifier.
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::AddPairing as u8)
            .push(TlvTag::IDENTIFIER, vec![b'x'; MAX_PAIRING_ID_LEN + 1])
            .push(TlvTag::PUBLIC_KEY, key.verifying_key().to_bytes().to_vec())
            .push_u8(TlvTag::PERMISSIONS, 0x01);
        let reply = handle_pairings(&req.encode(), &admin, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );

        let mut req = TlvList::new();
        req.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::AddPairing as u8)
            .push(TlvTag::IDENTIFIER, b"dup".to_vec())
            .push(TlvTag::PUBLIC_KEY, key.verifying_key().to_bytes().to_vec())
            .push_u8(TlvTag::PERMISSIONS, 0x01)
            .push_separator()
            .push_u8(TlvTag::PERMISSIONS, 0x00);
        let reply = handle_pairings(&req.encode(), &admin, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );
        assert!(store.get_pairing(b"dup").is_none());
    }

    /// HAP R2 Table 4-5: a full pairing list must be answered with `kTLVError_MaxPeers`, and
    /// updating an identifier that is already stored must still succeed at the cap.
    #[test]
    fn add_pairing_at_the_cap_answers_max_peers() {
        let store = store();
        for idx in 0..MAX_PAIRED_CONTROLLERS {
            let id = format!("ctl-{idx}");
            store
                .put_pairing(paired(id.as_bytes(), PairingPermissions::Admin))
                .expect("pairing under the cap");
        }
        let admin = admin_caller(b"ctl-0");

        let newcomer = paired(b"one-too-many", PairingPermissions::RegularUser);
        let reply = handle_pairings(
            &add_pairing_request(&newcomer.id, newcomer.ltpk, newcomer.permissions),
            &admin,
            &store,
        );
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::MaxPeers as u8)
        );
        assert!(
            store.get_pairing(b"one-too-many").is_none(),
            "a refused pairing must not be stored"
        );
        assert_eq!(store.list_pairings().len(), MAX_PAIRED_CONTROLLERS);

        // An update of an existing identifier is not a new peer.
        let existing = store.get_pairing(b"ctl-1").expect("stored pairing");
        let reply = handle_pairings(
            &add_pairing_request(&existing.id, existing.ltpk, PairingPermissions::RegularUser),
            &admin,
            &store,
        );
        assert_eq!(error_code(&decode(&reply.tlv_bytes)), None);
        assert_eq!(
            store
                .get_pairing(b"ctl-1")
                .expect("pairing still stored")
                .permissions,
            PairingPermissions::RegularUser
        );
    }

    /// A removal the store refuses must still name the controller, so its live sessions are
    /// disconnected instead of continuing to receive events.
    #[test]
    fn a_removal_that_cannot_be_persisted_still_reports_the_controller_as_removed() {
        let inner = store();
        inner
            .put_pairing(paired(b"admin", PairingPermissions::Admin))
            .expect("seed admin");
        let store = FailingWriteStore { inner };
        let admin = admin_caller(b"admin");

        let reply = handle_pairings(&remove_pairing_request(b"admin"), &admin, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8),
            "the caller must still be told the removal failed"
        );
        assert!(
            reply.removed_controller_ids.contains(&b"admin".to_vec()),
            "the controller must be reported as removed so its sessions are closed"
        );
        assert!(
            !reply.became_unpaired,
            "the store still holds the pairing, so the bridge is not unpaired"
        );
    }

    /// The last-admin clean-up failing must not hide the admin that was already removed.
    #[test]
    fn a_failed_clear_all_still_reports_the_removed_admin() {
        struct FailClearStore {
            inner: InMemoryPairingStore,
        }

        impl PairingStore for FailClearStore {
            fn bridge_identity(&self) -> BridgeIdentity {
                self.inner.bridge_identity()
            }
            fn setup_code(&self) -> String {
                self.inner.setup_code()
            }
            fn get_pairing(&self, controller_id: &[u8]) -> Option<PairedController> {
                self.inner.get_pairing(controller_id)
            }
            fn put_pairing(&self, controller: PairedController) -> Result<(), PairingStoreError> {
                self.inner.put_pairing(controller)
            }
            fn remove_pairing(&self, controller_id: &[u8]) -> Result<bool, PairingStoreError> {
                self.inner.remove_pairing(controller_id)
            }
            fn clear_all_pairings(&self) -> Result<Vec<Vec<u8>>, PairingStoreError> {
                Err(write_failure())
            }
            fn list_pairings(&self) -> Vec<PairedController> {
                self.inner.list_pairings()
            }
            fn bump_config_number(&self) -> u32 {
                self.inner.bump_config_number()
            }
            fn load_aid_assignments(&self) -> HashMap<ThingId, u64> {
                self.inner.load_aid_assignments()
            }
            fn save_aid_assignment(
                &self,
                thing_id: ThingId,
                aid: u64,
            ) -> Result<(), PairingStoreError> {
                self.inner.save_aid_assignment(thing_id, aid)
            }
            fn remove_aid_assignment(&self, aid: u64) -> Result<(), PairingStoreError> {
                self.inner.remove_aid_assignment(aid)
            }
        }

        let inner = store();
        inner
            .put_pairing(paired(b"admin", PairingPermissions::Admin))
            .expect("seed admin");
        inner
            .put_pairing(paired(b"guest", PairingPermissions::RegularUser))
            .expect("seed guest");
        let store = FailClearStore { inner };
        let admin = admin_caller(b"admin");

        let reply = handle_pairings(&remove_pairing_request(b"admin"), &admin, &store);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );
        assert!(reply.removed_controller_ids.contains(&b"admin".to_vec()));
    }

    /// A Pair-Setup whose M5 cannot be stored must leave the bridge unpaired, so a later
    /// Pair-Setup is not refused with `Unavailable` and `sf` does not claim a pairing exists.
    #[tokio::test]
    async fn a_pair_setup_that_cannot_be_stored_leaves_the_bridge_unpaired() {
        let inner = store();
        let store = FailingWriteStore { inner };
        let attempts = AtomicU32::new(0);
        let mut state = PairSetupState::new();

        // Drive M1..M4 against the failing store, then M5.
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
        let reply = state.handle(&m1.encode(), &store, &attempts).await;
        let m2 = decode(&reply.tlv_bytes);
        let server_pk = m2.require(TlvTag::PUBLIC_KEY).unwrap().to_vec();
        let salt = m2.require(TlvTag::SALT).unwrap().to_vec();

        let srp = crate::crypto::SrpClient::respond(SETUP_CODE, &salt, &server_pk)
            .expect("client SRP respond");
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::PROOF, srp.client_proof().to_vec());
        let reply = state.handle(&m3.encode(), &store, &attempts).await;
        let m4 = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&m4), None);
        let session_key = srp
            .verify_server_proof(m4.require(TlvTag::PROOF).unwrap())
            .expect("M2 proof");

        let enc_key = hkdf_sha512_32(
            &session_key,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )
        .unwrap();
        let ctrl_x = hkdf_sha512_32(
            &session_key,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        )
        .unwrap();
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let ltpk = signing.verifying_key().to_bytes();
        let mut ctrl_info = Vec::new();
        ctrl_info.extend_from_slice(ctrl_x.as_bytes());
        ctrl_info.extend_from_slice(b"controller-x");
        ctrl_info.extend_from_slice(&ltpk);
        let sig = signing.sign(&ctrl_info);
        let mut sub = TlvList::new();
        sub.push(TlvTag::IDENTIFIER, b"controller-x".to_vec())
            .push(TlvTag::PUBLIC_KEY, ltpk.to_vec())
            .push(TlvTag::SIGNATURE, sig.to_bytes().to_vec());
        let encrypted = chacha20_encrypt(
            enc_key.as_bytes(),
            &hap_label_nonce(b"PS-Msg05"),
            &[],
            &sub.encode(),
        )
        .unwrap();
        let mut m5 = TlvList::new();
        m5.push_u8(TlvTag::STATE, 0x05)
            .push(TlvTag::ENCRYPTED_DATA, encrypted);

        let reply = state.handle(&m5.encode(), &store, &attempts).await;
        assert!(!reply.newly_paired);
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::Unknown as u8)
        );
        assert!(
            !store.is_paired(),
            "a controller that could not be stored must not make the bridge paired"
        );
    }

    /// A peer looping M1 with an invalid M3 must not be able to answer `MaxTries` for the life
    /// of the process: once the quiet period has passed with no new failure, the same shared
    /// counter reads as empty and a legitimate controller is served again.
    #[tokio::test]
    async fn pair_setup_max_tries_lockout_is_not_permanent() {
        let store = store();
        let attempts = AtomicU32::new(0);
        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);

        // The attacker filled the counter inside the current window: still locked out.
        let now = attempt_clock_secs();
        attempts.store(
            encode_attempt_count(now, MAX_PAIR_SETUP_ATTEMPTS),
            std::sync::atomic::Ordering::Relaxed,
        );
        let mut state = PairSetupState::new();
        let reply = state.handle(&m1.encode(), &store, &attempts).await;
        assert_eq!(
            error_code(&decode(&reply.tlv_bytes)),
            Some(TlvErrorCode::MaxTries as u8)
        );
        assert!(!state.is_active());

        // Same counter, but the last failure is older than the quiet period: recovered.
        attempts.store(
            encode_attempt_count(
                now.wrapping_sub(PAIR_SETUP_ATTEMPT_QUIET_PERIOD_SECS),
                MAX_PAIR_SETUP_ATTEMPTS,
            ),
            std::sync::atomic::Ordering::Relaxed,
        );
        let mut state = PairSetupState::new();
        let reply = state.handle(&m1.encode(), &store, &attempts).await;
        let tlv = decode(&reply.tlv_bytes);
        assert_eq!(error_code(&tlv), None);
        assert_eq!(tlv.require_u8(TlvTag::STATE).unwrap(), 0x02);
        assert!(state.is_active());
    }

    /// The packed counter keeps `MaxTries` for a genuinely repeated attacker inside the window,
    /// decays after it, and still treats the server's `store(0)` on a successful pairing as
    /// "no failures".
    #[test]
    fn packed_attempt_counter_decays_after_the_quiet_period() {
        let now = 10_000u32;
        let packed = encode_attempt_count(now, MAX_PAIR_SETUP_ATTEMPTS);
        assert_eq!(decode_attempt_count(packed, now), MAX_PAIR_SETUP_ATTEMPTS);
        assert_eq!(
            decode_attempt_count(packed, now + PAIR_SETUP_ATTEMPT_QUIET_PERIOD_SECS - 1),
            MAX_PAIR_SETUP_ATTEMPTS,
            "a repeated attacker inside the window must still be refused"
        );
        assert_eq!(
            decode_attempt_count(packed, now + PAIR_SETUP_ATTEMPT_QUIET_PERIOD_SECS),
            0,
            "a counter that has been quiet for the whole period must start again from zero"
        );
        // The count saturates instead of overflowing into the timestamp bits.
        assert_eq!(
            decode_attempt_count(encode_attempt_count(now, u32::MAX), now),
            ATTEMPT_COUNT_MASK
        );
        // `server.rs` resets the counter with `store(0)` after a successful pairing.
        assert_eq!(decode_attempt_count(0, now), 0);
    }
}
