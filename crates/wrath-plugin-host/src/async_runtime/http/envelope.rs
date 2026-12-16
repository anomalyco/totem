//! Authenticate JSON at the HTTP boundary. The script never receives the vault key.
use super::{error, EgressBroker, EgressRequest, ScriptPackage, Value, MAX_BODY, V};
use crate::manifest::BodyAuth;
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::{Digest, Md5};
use subtle::ConstantTimeEq;
use wrath_adapter_vault::{SecretKind, SecretValue};

pub(super) struct Envelope {
    mode: BodyAuth,
    key: SecretValue,
}

fn invalid() -> V {
    error("invalid authenticated JSON")
}

pub(super) async fn seal(
    script: &ScriptPackage,
    broker: &EgressBroker,
    req: &mut EgressRequest,
) -> Result<Option<Envelope>, V> {
    let d = &script.derived;
    let Some((mode, field)) = &d.http.body_auth else {
        return Ok(None);
    };
    let host = url::Url::parse(&req.url).map_err(|_| invalid())?;
    if *mode == BodyAuth::HmacSha256 {
        if req.headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("x-wrath-timestamp")
                || k.eq_ignore_ascii_case("x-wrath-signature")
        }) {
            return Err(invalid());
        }
        let timestamp = chrono::Utc::now().timestamp().to_string();
        let mut payload = format!("{timestamp}.").into_bytes();
        payload.extend_from_slice(req.body.as_deref().ok_or_else(invalid)?);
        let mac = broker
            .sign_hmac_sha256(
                &script.manifest,
                field,
                host.host_str().ok_or_else(invalid)?,
                &payload,
            )
            .await
            .map_err(|_| invalid())?;
        let signature = format!("sha256={}", crate::psychoscript::hex_of(&mac));
        req.headers.push(("x-wrath-timestamp".into(), timestamp));
        req.headers.push(("x-wrath-signature".into(), signature));
        return Ok(None);
    }
    let Some(entry) = broker
        .store()
        .get(&d.principal(), field)
        .map_err(|_| invalid())?
    else {
        if *mode == BodyAuth::EncryptedCbc
            && d.fields.iter().any(|f| f.key == *field && !f.required)
        {
            return Ok(None);
        }
        return Err(invalid());
    };
    if entry.metadata.kind != SecretKind::StaticToken
        || entry
            .metadata
            .expires_at
            .is_some_and(|t| t <= chrono::Utc::now())
        || !entry
            .metadata
            .allows_host(host.host_str().ok_or_else(invalid)?)
        || entry.value.is_empty()
    {
        return Err(invalid());
    }
    let auth = Envelope {
        mode: *mode,
        key: entry.value,
    };
    let body = req.body.as_mut().ok_or_else(invalid)?;
    let mut json: Value = serde_json::from_slice(body).map_err(|_| invalid())?;
    auth.protect(&mut json)?;
    *body = serde_json::to_vec(&json).map_err(|_| invalid())?;
    if body.len() > MAX_BODY {
        return Err(invalid());
    }
    Ok(Some(auth))
}

impl Envelope {
    fn signature(&self, header: &Value) -> Result<String, V> {
        let id = header["messageId"].as_str().ok_or_else(invalid)?;
        let timestamp = header["timestamp"].as_u64().ok_or_else(invalid)?;
        let key = self.key.as_bytes();
        if id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || key.len() > 64
            || !key.iter().all(u8::is_ascii_graphic)
        {
            return Err(invalid());
        }
        let digest = Md5::new()
            .chain_update(id)
            .chain_update(key)
            .chain_update(timestamp.to_string())
            .finalize();
        Ok(format!("{digest:x}"))
    }

    fn protect(&self, json: &mut Value) -> Result<(), V> {
        match self.mode {
            BodyAuth::HmacSha256 => return Err(invalid()),
            BodyAuth::SignedMd5 => json["header"]["sign"] = self.signature(&json["header"])?.into(),
            BodyAuth::EncryptedCbc => {
                if !json["data"].is_object() {
                    return Err(invalid());
                }
                let mut iv = [0; 16];
                getrandom::fill(&mut iv).map_err(|_| invalid())?;
                let key = Md5::digest(self.key.as_bytes());
                let cipher = cbc::Encryptor::<aes::Aes128>::new(&key, &iv.into());
                let data =
                    cipher.encrypt_padded_vec_mut::<Pkcs7>(json["data"].to_string().as_bytes());
                json["data"] = STANDARD.encode(data).into();
                json["iv"] = STANDARD.encode(iv).into();
                json["encrypt"] = true.into();
            }
        }
        Ok(())
    }

    pub(super) fn open(&self, body: &[u8]) -> Result<Vec<u8>, V> {
        let mut json: Value = serde_json::from_slice(body).map_err(|_| invalid())?;
        match self.mode {
            BodyAuth::HmacSha256 => return Err(invalid()),
            BodyAuth::SignedMd5 => {
                let header = &json["header"];
                let signed = header["sign"].as_str().ok_or_else(invalid)?;
                if !bool::from(self.signature(header)?.as_bytes().ct_eq(signed.as_bytes())) {
                    return Err(invalid());
                }
            }
            BodyAuth::EncryptedCbc if json["data"].is_string() => {
                let decode = |field: &str| {
                    STANDARD
                        .decode(json[field].as_str().ok_or_else(invalid)?)
                        .map_err(|_| invalid())
                };
                let iv = decode("iv")?;
                let key = Md5::digest(self.key.as_bytes());
                let cipher = cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, &iv)
                    .map_err(|_| invalid())?;
                let clear = cipher
                    .decrypt_padded_vec_mut::<Pkcs7>(&decode("data")?)
                    .map_err(|_| invalid())?;
                json["data"] = serde_json::from_slice(&clear).map_err(|_| invalid())?;
            }
            BodyAuth::EncryptedCbc => {}
        }
        serde_json::to_vec(&json).map_err(|_| invalid())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn forged_signatures_and_invalid_encrypted_frames_are_refused() {
        let auth = Envelope {
            mode: BodyAuth::SignedMd5,
            key: SecretValue::from_utf8("sample"),
        };
        let mut message =
            json!({"header":{"timestamp":123,"messageId":"0123456789abcdef0123456789abcdef"}});
        auth.protect(&mut message).unwrap();
        assert!(auth.open(message.to_string().as_bytes()).is_ok());
        message["header"]["timestamp"] = json!(456);
        assert!(auth.open(message.to_string().as_bytes()).is_err());

        let auth = Envelope {
            mode: BodyAuth::EncryptedCbc,
            key: SecretValue::from_utf8("sample"),
        };
        let clear = json!({"data":{"switch":"on"}});
        let mut first = clear.clone();
        let mut second = clear.clone();
        auth.protect(&mut first).unwrap();
        auth.protect(&mut second).unwrap();
        assert_ne!(first["iv"], second["iv"]);
        let decoded = auth.open(first.to_string().as_bytes()).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&decoded).unwrap()["data"],
            clear["data"]
        );
        first["iv"] = json!("AA==");
        assert!(auth.open(first.to_string().as_bytes()).is_err());
        second["data"] = json!("not base64");
        assert!(auth.open(second.to_string().as_bytes()).is_err());
    }
}
