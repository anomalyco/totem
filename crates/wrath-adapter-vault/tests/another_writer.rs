//! A vault file another process changes is read as it is now, and never written back over.
//!
//! The running hub holds its vault open while `wrathd vault seal-secret` saves a secret into the
//! same file. Before, the hub kept reading the copy it loaded at start, so the new secret stayed
//! invisible until a restart, and the hub's next save wrote its old copy back over the file,
//! losing the secret for good.

use wrath_adapter_vault::{BackupKdfParams, SecretEntry, SecretKind, SecretValue, VaultStore};
use wrath_core::PrincipalId;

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
    let dir = std::env::temp_dir().join(format!("wrath-vault-other-writer-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.bin");

    // The hub opens its vault and saves one secret.
    let hub = VaultStore::encrypted_file_with_params(&path, KEY, fast_params()).unwrap();
    hub.put(entry("first", "one")).unwrap();

    // While it runs, `wrathd vault seal-secret` opens the same file and saves another.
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

#[test]
fn independent_writers_serialize_creation_puts_and_deletes() {
    let dir = std::env::temp_dir().join(format!("vault-writers-{}", uuid::Uuid::now_v7()));
    let path = dir.join("vault.bin");
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for i in 0..4 {
            let start = &start;
            let path = &path;
            scope.spawn(move || {
                start.wait();
                let store = VaultStore::encrypted_file_with_params(path, KEY, fast_params());
                // Derivation happens under the creation lock. Rendezvous again so
                // the first writer cannot finish its mutations while the rest open.
                start.wait();
                let store = store.unwrap();
                let temporary = format!("temporary-{i}");
                store.put(entry(&temporary, "old")).unwrap();
                for j in 0..4 {
                    store.put(entry(&format!("keep-{i}-{j}"), "new")).unwrap();
                }
                assert!(store
                    .delete(&PrincipalId::new("/adapters/hue").unwrap(), &temporary)
                    .unwrap());
            });
        }
    });
    let store = VaultStore::encrypted_file(&path, KEY).unwrap();
    #[cfg(unix)]
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    let kept = names(&store);
    assert_eq!(kept.len(), 16);
    assert!(kept.iter().all(|name| name.starts_with("keep-")));
    std::fs::remove_dir_all(dir).unwrap();
}
