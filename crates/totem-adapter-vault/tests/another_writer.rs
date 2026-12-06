//! A vault file another process changes is read as it is now, and never written back over.
//!
//! The running hub holds its vault open while `totemd vault seal-secret` saves a secret into the
//! same file. Before, the hub kept reading the copy it loaded at start, so the new secret stayed
//! invisible until a restart, and the hub's next save wrote its old copy back over the file,
//! losing the secret for good.

use totem_adapter_vault::{BackupKdfParams, SecretEntry, SecretKind, SecretValue, VaultStore};
use totem_core::PrincipalId;

const KEY: &[u8] = b"the-key-that-sealed-this-vault-0123456789";

fn fast_params() -> BackupKdfParams {
    BackupKdfParams {
        memory_kib: 4096,
        iterations: 2,
        parallelism: 1,
    }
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

fn names(store: &VaultStore) -> Vec<String> {
    let mut names: Vec<String> = store
        .list_metadata(None)
        .unwrap()
        .into_iter()
        .map(|meta| meta.secret_name)
        .collect();
    names.sort();
    names
}

#[test]
fn a_secret_saved_by_another_process_is_seen_and_kept() {
    let dir = std::env::temp_dir().join(format!("totem-vault-other-writer-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.bin");

    // The hub opens its vault and saves one secret.
    let hub = VaultStore::encrypted_file_with_params(&path, KEY, fast_params()).unwrap();
    hub.put(entry("first", "one")).unwrap();

    // While it runs, `totemd vault seal-secret` opens the same file and saves another.
    let command = VaultStore::encrypted_file_with_params(&path, KEY, fast_params()).unwrap();
    command.put(entry("sealed-while-running", "two")).unwrap();
    drop(command);

    // The hub sees it at once, and can read it.
    assert_eq!(names(&hub), vec!["first".to_string(), "sealed-while-running".to_string()]);
    let read = hub
        .get(&PrincipalId::new("/adapters/hue").unwrap(), "sealed-while-running")
        .unwrap()
        .expect("the hub reads the new secret");
    assert_eq!(read.value.as_str().unwrap(), "two");

    // The hub's next save keeps it.
    hub.put(entry("third", "three")).unwrap();
    let reopened = VaultStore::encrypted_file_with_params(&path, KEY, fast_params()).unwrap();
    assert_eq!(
        names(&reopened),
        vec!["first".to_string(), "sealed-while-running".to_string(), "third".to_string()]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
