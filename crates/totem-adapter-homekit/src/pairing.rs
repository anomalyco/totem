//! Clean-room HAP-IP pairing state machines:
//! - Pair-Setup (M1–M6, HAP R2 Section 4.7)
//! - Pair-Verify (M1–M4, HAP R2 Section 4.8)
//! - Pairings Management (`/pairings` Add/Remove/List, HAP R2 Sections 4.10–4.12)

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    chacha20_decrypt, chacha20_encrypt, hap_label_nonce, hkdf_sha512_32, SrpServer, SymmetricKey,
};
use crate::store::{PairedController, PairingStore};
use crate::tlv8::{PairingMethod, PairingPermissions, TlvErrorCode, TlvList, TlvTag};

/// Maximum consecutive failed Pair-Setup attempts before returning `MaxTries`.
pub const MAX_PAIR_SETUP_ATTEMPTS: u32 = 100;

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
pub struct PairSetupState {
    step: PairSetupStep,
}

enum PairSetupStep {
    Idle,
    AwaitingM3 { srp: SrpServer },
    AwaitingM5 { session_key: SrpKeyHolder },
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SrpKeyHolder([u8; 64]);

impl Default for PairSetupState {
    fn default() -> Self {
        Self::new()
    }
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
            return error_reply(0x02, TlvErrorCode::Unknown);
        };
        let Ok(state) = tlv.require_u8(TlvTag::STATE) else {
            return error_reply(0x02, TlvErrorCode::Unknown);
        };

        match state {
            0x01 => self.handle_m1(&tlv, store, failed_attempts).await,
            0x03 => self.handle_m3(&tlv, failed_attempts).await,
            0x05 => self.handle_m5(&tlv, store),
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
        if failed_attempts.load(std::sync::atomic::Ordering::Relaxed) >= MAX_PAIR_SETUP_ATTEMPTS {
            return error_reply(0x02, TlvErrorCode::MaxTries);
        }

        let method = match tlv.require_u8(TlvTag::METHOD).and_then(PairingMethod::try_from) {
            Ok(m) => m,
            Err(_) => return error_reply(0x02, TlvErrorCode::Unknown),
        };
        if !matches!(
            method,
            PairingMethod::PairSetup | PairingMethod::PairSetupWithAuth
        ) {
            return error_reply(0x02, TlvErrorCode::Unknown);
        }

        let setup_code = store.setup_code();
        let Ok(srp) = tokio::task::spawn_blocking(move || SrpServer::start(&setup_code)).await
        else {
            return error_reply(0x02, TlvErrorCode::Unknown);
        };
        let mut resp = TlvList::new();
        resp.push_u8(TlvTag::STATE, 0x02)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::SALT, srp.salt().to_vec());

        self.step = PairSetupStep::AwaitingM3 { srp };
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

        let (Ok(client_pk), Ok(client_proof)) =
            (tlv.require(TlvTag::PUBLIC_KEY), tlv.require(TlvTag::PROOF))
        else {
            return error_reply(0x04, TlvErrorCode::Unknown);
        };

        let client_pk = client_pk.to_vec();
        let client_proof = client_proof.to_vec();
        let verify_res =
            tokio::task::spawn_blocking(move || srp.verify_client(&client_pk, &client_proof)).await;
        let proof = match verify_res {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => {
                failed_attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

        let Ok(encrypted_data) = tlv.require(TlvTag::ENCRYPTED_DATA) else {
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
        let (Ok(ctrl_id), Ok(ctrl_ltpk_slice), Ok(ctrl_sig_slice)) = (
            sub_tlv.require(TlvTag::IDENTIFIER),
            sub_tlv.require(TlvTag::PUBLIC_KEY),
            sub_tlv.require(TlvTag::SIGNATURE),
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

        // 2. Verify iOSDeviceInfo = iOSDeviceX || iOSDevicePairingID || iOSDeviceLTPK.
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

        // 4. Construct M6 AccessoryInfo = AccessoryX || AccessoryPairingID || AccessoryLTPK.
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
        let Ok(encrypted_m6) = chacha20_encrypt(enc_key.as_bytes(), &nonce_m6, &[], &acc_sub.encode())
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

impl PairVerifyState {
    pub fn new() -> Self {
        Self {
            step: PairVerifyStep::Idle,
        }
    }

    /// Processes an incoming `/pair-verify` TLV8 request body and returns the TLV8 response.
    pub fn handle(&mut self, request_tlv: &[u8], store: &dyn PairingStore) -> PairVerifyReply {
        let Ok(tlv) = TlvList::decode(request_tlv) else {
            return verify_error(0x02, TlvErrorCode::Unknown);
        };
        let Ok(state) = tlv.require_u8(TlvTag::STATE) else {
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
        let Ok(client_pk_slice) = tlv.require(TlvTag::PUBLIC_KEY) else {
            return verify_error(0x02, TlvErrorCode::Unknown);
        };
        let Ok(client_pk_bytes): Result<[u8; 32], _> = client_pk_slice.try_into() else {
            return verify_error(0x02, TlvErrorCode::Authentication);
        };
        let client_pk = X25519PublicKey::from(client_pk_bytes);

        let accessory_sk = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let accessory_pk = X25519PublicKey::from(&accessory_sk);
        let shared = accessory_sk.diffie_hellman(&client_pk);
        if !shared.was_contributory() {
            return verify_error(0x02, TlvErrorCode::Authentication);
        }
        let shared_secret = SymmetricKey(*shared.as_bytes());

        // Sign AccessoryInfo = AccessoryPK || AccessoryPairingID || ClientPK
        let identity = store.bridge_identity();
        let mut acc_info = Vec::with_capacity(32 + identity.pairing_id.len() + 32);
        acc_info.extend_from_slice(accessory_pk.as_bytes());
        acc_info.extend_from_slice(identity.pairing_id.as_bytes());
        acc_info.extend_from_slice(&client_pk_bytes);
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

        self.step = PairVerifyStep::AwaitingM3 {
            client_pk: client_pk_bytes,
            accessory_pk: *accessory_pk.as_bytes(),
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

        let Ok(encrypted_data) = tlv.require(TlvTag::ENCRYPTED_DATA) else {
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
        let (Ok(ctrl_id), Ok(ctrl_sig_slice)) = (
            sub_tlv.require(TlvTag::IDENTIFIER),
            sub_tlv.require(TlvTag::SIGNATURE),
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
        let mut ctrl_info = Vec::with_capacity(32 + ctrl_id.len() + 32);
        ctrl_info.extend_from_slice(&client_pk);
        ctrl_info.extend_from_slice(ctrl_id);
        ctrl_info.extend_from_slice(&accessory_pk);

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
    pub removed_controller_ids: Vec<Vec<u8>>,
}

/// Handles `POST /pairings` (Add Pairing, Remove Pairing, List Pairings).
pub fn handle_pairings(
    request_tlv: &[u8],
    caller: &VerifiedController,
    store: &dyn PairingStore,
) -> PairingsReply {
    let Ok(tlv) = TlvList::decode(request_tlv) else {
        return pairings_error(TlvErrorCode::Unknown);
    };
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
            let (Ok(id), Ok(ltpk_slice), Ok(perms_raw)) = (
                tlv.require(TlvTag::IDENTIFIER),
                tlv.require(TlvTag::PUBLIC_KEY),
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
            if store
                .put_pairing(PairedController {
                    id: id.to_vec(),
                    ltpk,
                    permissions,
                })
                .is_err()
            {
                return pairings_error(TlvErrorCode::Unknown);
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
            let Ok(target_id) = tlv.require(TlvTag::IDENTIFIER) else {
                return pairings_error(TlvErrorCode::Unknown);
            };
            if !caller.permissions.is_admin() && caller.id.as_slice() != target_id {
                return pairings_error(TlvErrorCode::Authentication);
            }
            if store.remove_pairing(target_id).is_err() {
                return pairings_error(TlvErrorCode::Unknown);
            }

            let mut removed_ids = vec![target_id.to_vec()];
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
                    Err(_) => return pairings_error(TlvErrorCode::Unknown),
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
    let mut resp = TlvList::new();
    resp.push_u8(TlvTag::STATE, 0x02)
        .push_u8(TlvTag::ERROR, code as u8);
    PairingsReply {
        tlv_bytes: resp.encode(),
        became_unpaired: false,
        removed_controller_ids: Vec::new(),
    }
}
