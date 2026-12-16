//! Authenticated frames on one TCP connection. The vault key and the
//! negotiated key stay with the socket owner, outside script memory.
use super::{bytes, error, text, unhex, EgressBroker, V};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyInit};
use aes::Aes128;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, Nonce,
};
use hmac::{Hmac, Mac};
use psychoscript::HostResult;
use subtle::ConstantTimeEq;
use wrath_adapter_vault::SecretKind;

fn invalid() -> V {
    error("invalid authenticated frame")
}

#[derive(Default)]
pub(super) struct Session {
    session: Option<[u8; 16]>,
}

impl Session {
    pub fn crypt(
        &mut self,
        d: &crate::Derived,
        broker: &EgressBroker,
        host: &str,
        arg: &V,
    ) -> HostResult {
        let [field] = d.secret_fields.as_slice() else {
            return Err(invalid());
        };
        let entry = broker
            .store()
            .get(&d.principal(), field)
            .ok()
            .flatten()
            .ok_or_else(invalid)?;
        if entry.metadata.kind != SecretKind::StaticToken
            || !entry.metadata.allows_host(host)
            || entry
                .metadata
                .expires_at
                .is_some_and(|t| t <= chrono::Utc::now())
        {
            return Err(invalid());
        }
        let raw = std::str::from_utf8(entry.value.as_bytes())
            .map_err(|_| invalid())?
            .trim();
        let (token, raw) = raw
            .split_once(':')
            .filter(|(a, b)| a.len() == 32 && b.len() == 32)
            .map_or((None, raw), |(a, b)| (Some(a), b));
        let key: [u8; 16] = if raw.len() == 16 && raw.is_ascii() {
            raw.as_bytes().try_into().map_err(|_| invalid())?
        } else {
            unhex(raw)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(invalid)?
        };
        let key = self.session.as_ref().unwrap_or(&key);
        let op = text(arg.get("op"))?;
        let mut data = bytes(arg.get("data"))?;
        if data.len() > crate::tcp::MAX_TCP_FRAME_BYTES {
            return Err(invalid());
        }
        let aes = Aes128::new(key.into());
        let result = match op {
            "mac" | "verify" if token.is_none() => {
                let mut mac =
                    <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).map_err(|_| invalid())?;
                mac.update(&data);
                if op == "verify" {
                    mac.verify_slice(&bytes(arg.get("tag"))?)
                        .map_err(|_| invalid())?;
                    return Ok(V::Null);
                }
                mac.finalize().into_bytes().to_vec()
            }
            "encrypt" => {
                if let Some(token) = token {
                    data.splice(..0, unhex(token).ok_or_else(invalid)?);
                }
                aes.encrypt_padded_vec_mut::<Pkcs7>(&data)
            }
            "decrypt" => {
                let mut plain = aes
                    .decrypt_padded_vec_mut::<Pkcs7>(&data)
                    .map_err(|_| invalid())?;
                if let Some(token) = token {
                    if !bool::from(
                        plain
                            .get(..16)
                            .ok_or_else(invalid)?
                            .ct_eq(&unhex(token).ok_or_else(invalid)?),
                    ) {
                        return Err(invalid());
                    }
                    plain.drain(..16);
                }
                plain
            }
            "derive" if token.is_none() && data.len() == 16 => {
                self.session = Some(
                    aes.encrypt_padded_vec_mut::<Pkcs7>(&data)[..16]
                        .try_into()
                        .map_err(|_| invalid())?,
                );
                return Ok(V::Null);
            }
            "seal" | "open" | "deriveGcm" if token.is_none() => {
                let iv: [u8; 12] = bytes(arg.get("iv"))?.try_into().map_err(|_| invalid())?;
                let aad = bytes(arg.get("aad"))?;
                if aad.len() > crate::tcp::MAX_TCP_FRAME_BYTES
                    || (op == "deriveGcm" && data.len() != 16)
                {
                    return Err(invalid());
                }
                let gcm = Aes128Gcm::new(key.into());
                let nonce = Nonce::from(iv);
                let payload = Payload {
                    msg: &data,
                    aad: &aad,
                };
                if op == "open" {
                    gcm.decrypt(&nonce, payload).map_err(|_| invalid())?
                } else {
                    let sealed = gcm.encrypt(&nonce, payload).map_err(|_| invalid())?;
                    if op == "deriveGcm" {
                        self.session = Some(sealed[..16].try_into().map_err(|_| invalid())?);
                        return Ok(V::Null);
                    }
                    sealed
                }
            }
            _ => return Err(invalid()),
        };
        Ok(V::Bytes(result))
    }
}
