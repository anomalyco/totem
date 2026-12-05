//! A vault opened with a key other than the one that sealed it must be refused before
//! anything is read from it or written to it.
//!
//! Before this check existed, a different (but well-formed) key was accepted: the vault listed
//! every secret as present, and sealing a new secret wrote a record under the wrong key, so
//! the file ended up holding records under two keys and one of them could never be opened.

use totem_adapter_vault::{
    BackupKdfParams, SecretEntry, SecretKind, SecretValue, VaultError, VaultStore,
};
use totem_core::PrincipalId;

const RIGHT_KEY: &[u8] = b"the-key-that-sealed-this-vault-0123456789";
const WRONG_KEY: &[u8] = b"a-different-but-well-formed-key-9876543210";

fn fast_params() -> BackupKdfParams {
    BackupKdfParams {
        memory_kib: 4096,
        iterations: 2,
        parallelism: 1,
    }
}

fn temp_vault(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("totem-vault-{tag}-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.bin");
    (dir, path)
}

fn entry(name: &str, value: &str) -> SecretEntry {
    SecretEntry::new(
        PrincipalId::new("/adapters/hue").unwrap(),
        name,
        vec!["192.0.2.11".to_string()],
        SecretKind::StaticToken,
        SecretValue::from_utf8(value),
        None,
    )
}

fn assert_wrong_key(result: Result<VaultStore, VaultError>) -> VaultError {
    match result {
        Ok(_) => panic!("a vault opened with the wrong key must be refused"),
        Err(err) => {
            assert!(matches!(err, VaultError::WrongKey { .. }), "{err:?}");
            let text = err.to_string();
            assert!(
                text.contains("not the key that sealed this vault"),
                "the refusal must say plainly what is wrong: {text}"
            );
            assert!(
                text.contains("Put back"),
                "the refusal must say what to do: {text}"
            );
            err
        }
    }
}

#[test]
fn a_wrong_key_is_refused_and_nothing_is_written() {
    let (dir, path) = temp_vault("wrong");
    {
        let store =
            VaultStore::encrypted_file_with_params(&path, RIGHT_KEY, fast_params()).unwrap();
        store.put(entry("hue-key", "secret-value-123")).unwrap();
    }
    let before = std::fs::read(&path).unwrap();

    assert_wrong_key(VaultStore::encrypted_file(&path, WRONG_KEY));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "opening with the wrong key must not touch the vault file"
    );

    // The right key still opens every record.
    let store = VaultStore::encrypted_file(&path, RIGHT_KEY).unwrap();
    let hue = store
        .get(&PrincipalId::new("/adapters/hue").unwrap(), "hue-key")
        .unwrap()
        .unwrap();
    assert_eq!(hue.value.as_str().unwrap(), "secret-value-123");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_empty_vault_still_remembers_its_key() {
    let (dir, path) = temp_vault("empty");
    drop(VaultStore::encrypted_file_with_params(&path, RIGHT_KEY, fast_params()).unwrap());
    let before = std::fs::read(&path).unwrap();
    assert_wrong_key(VaultStore::encrypted_file(&path, WRONG_KEY));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    VaultStore::encrypted_file(&path, RIGHT_KEY).unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// A vault written before the key check existed has records but no proof field. The key is
/// proven by opening one of its records, then the proof is added so later opens are cheap.
#[test]
fn an_older_vault_is_proven_against_its_records() {
    let (dir, path) = temp_vault("older");
    {
        let store =
            VaultStore::encrypted_file_with_params(&path, RIGHT_KEY, fast_params()).unwrap();
        store.put(entry("hue-key", "secret-value-123")).unwrap();
    }
    // Strip the proof field to stand in for a vault from an earlier version.
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("key_check");
    std::fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    let before = std::fs::read(&path).unwrap();

    assert_wrong_key(VaultStore::encrypted_file(&path, WRONG_KEY));
    assert_eq!(std::fs::read(&path).unwrap(), before);

    VaultStore::encrypted_file(&path, RIGHT_KEY).unwrap();
    let upgraded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(
        upgraded.get("key_check").is_some(),
        "once the key is proven the vault keeps the proof"
    );
    assert_wrong_key(VaultStore::encrypted_file(&path, WRONG_KEY));
    let _ = std::fs::remove_dir_all(dir);
}
