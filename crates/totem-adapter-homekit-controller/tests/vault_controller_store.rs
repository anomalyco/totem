//! Vault-backed HomeKit controller pairing store.
//!
//! Covers the round trip (save, reload, remove), refusal of a damaged vault entry, a
//! `Debug` that never shows key material, and the move from
//! `homekit-controller-pairings.json` into the vault.
//!
//! Every timestamp comes from a fixed clock: no test here reads the wall clock.

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use rand_core::RngCore;
use totem_adapter_homekit::vault_slot::{
    MigrationOutcome, SlotName, VaultClock, VaultSlot, CONTROLLER_PAIRINGS_SECRET_NAME,
    HOMEKIT_RADIO_PROTOCOL,
};
use totem_adapter_homekit_controller::{
    ControllerPairingStore, ControllerStoreError, FileControllerStore, PairedAccessory,
    VaultControllerStore, VaultPairingStore, MAX_PAIRED_ACCESSORIES,
};
use totem_adapter_vault::{SecretEntry, SecretKind, SecretMetadata, SecretValue, VaultStore};
use totem_core::PrincipalId;

const CONTROLLER_ID: &str = "totem-vault-controller";

fn fixed_clock() -> VaultClock {
    let at = Utc
        .with_ymd_and_hms(2026, 3, 4, 5, 6, 7)
        .single()
        .expect("fixed instant");
    Arc::new(move || at)
}

fn owner() -> PrincipalId {
    PrincipalId::new("/adapters/totem-adapter-homekit-controller").expect("static principal")
}

fn slot(vault: &Arc<VaultStore>) -> VaultSlot {
    VaultSlot::new(
        Arc::clone(vault),
        owner(),
        SlotName::parse(CONTROLLER_PAIRINGS_SECRET_NAME).expect("static slot name"),
    )
    .with_clock(fixed_clock())
}

fn accessory(id: &[u8], byte: u8) -> PairedAccessory {
    PairedAccessory::new(id.to_vec(), [byte; 32], "vault test").expect("accessory")
}

fn sealed_bytes(vault: &VaultStore) -> Option<Vec<u8>> {
    vault
        .get(&owner(), CONTROLLER_PAIRINGS_SECRET_NAME)
        .expect("vault read")
        .map(|entry| entry.value.as_bytes().to_vec())
}

fn put_raw(vault: &VaultStore, value: &[u8]) {
    let at = fixed_clock()();
    vault
        .put(SecretEntry {
            metadata: SecretMetadata {
                adapter_id: owner(),
                secret_name: CONTROLLER_PAIRINGS_SECRET_NAME.to_string(),
                allowed_hosts: Vec::new(),
                kind: SecretKind::RadioKey {
                    protocol: HOMEKIT_RADIO_PROTOCOL.to_string(),
                },
                expires_at: None,
                created_at: at,
                updated_at: at,
            },
            value: SecretValue::new(value.to_vec()),
        })
        .expect("seed raw vault entry");
}

fn temp_path() -> PathBuf {
    let mut bytes = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut bytes);
    let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    std::env::temp_dir()
        .join(format!("totem-hkctl-vault-{suffix}"))
        .join("homekit-controller-pairings.json")
}

#[test]
fn the_vault_store_is_also_named_vault_pairing_store() {
    let vault = Arc::new(VaultStore::in_memory());
    let store: VaultPairingStore =
        VaultControllerStore::load_or_create(slot(&vault), CONTROLLER_ID).expect("store");
    assert_eq!(store.identity().id(), CONTROLLER_ID.as_bytes());
}

#[test]
fn controller_pairings_round_trip_through_the_vault() {
    let vault = Arc::new(VaultStore::in_memory());
    let store = VaultControllerStore::load_or_create(slot(&vault), CONTROLLER_ID).expect("store");
    assert!(!store.is_paired());
    let ltpk = store.identity().ltpk();

    store
        .put_accessory(accessory(b"AA:BB:CC:DD:EE:FF", 7))
        .expect("pair a");
    store
        .put_accessory(accessory(b"11:22:33:44:55:66", 9))
        .expect("pair b");

    let metadata = vault
        .list_metadata(Some(&owner()))
        .expect("metadata")
        .into_iter()
        .find(|meta| meta.secret_name == CONTROLLER_PAIRINGS_SECRET_NAME)
        .expect("sealed entry");
    assert!(metadata.kind.is_radio_key());
    assert!(metadata.allowed_hosts.is_empty());
    assert_eq!(metadata.updated_at, fixed_clock()());

    let reloaded =
        VaultControllerStore::load_or_create(slot(&vault), "ignored-on-load").expect("reload");
    assert_eq!(reloaded.identity().id(), CONTROLLER_ID.as_bytes());
    assert_eq!(reloaded.identity().ltpk(), ltpk);
    assert_eq!(reloaded.list_accessories().len(), 2);
    assert_eq!(
        reloaded
            .get_accessory(b"AA:BB:CC:DD:EE:FF")
            .expect("a")
            .ltpk,
        [7; 32]
    );

    assert!(reloaded
        .remove_accessory(b"AA:BB:CC:DD:EE:FF")
        .expect("remove"));
    assert!(!reloaded
        .remove_accessory(b"AA:BB:CC:DD:EE:FF")
        .expect("no-op"));
    let after = VaultControllerStore::load_or_create(slot(&vault), CONTROLLER_ID).expect("reload");
    assert!(after.get_accessory(b"AA:BB:CC:DD:EE:FF").is_none());
    assert_eq!(after.list_accessories().len(), 1);
}

#[test]
fn the_accessory_cap_holds_and_a_refused_change_writes_nothing() {
    let vault = Arc::new(VaultStore::in_memory());
    let store = VaultControllerStore::load_or_create(slot(&vault), CONTROLLER_ID).expect("store");
    for index in 0..MAX_PAIRED_ACCESSORIES {
        store
            .put_accessory(accessory(format!("acc-{index}").as_bytes(), index as u8))
            .expect("fits");
    }
    let before = sealed_bytes(&vault);
    assert!(matches!(
        store.put_accessory(accessory(b"one-too-many", 1)),
        Err(ControllerStoreError::Full)
    ));
    assert!(store.get_accessory(b"one-too-many").is_none());
    assert_eq!(sealed_bytes(&vault), before);
}

#[test]
fn a_damaged_controller_entry_is_refused_and_left_as_it_is() {
    for payload in [
        &b"\x00\x01 not json"[..],
        br#"{"controller_id":[],"secret_key":[1,2,3],"accessories":[]}"#,
    ] {
        let vault = Arc::new(VaultStore::in_memory());
        put_raw(&vault, payload);
        let error = VaultControllerStore::load_or_create(slot(&vault), CONTROLLER_ID)
            .expect_err("a damaged entry must not load");
        assert!(
            matches!(error, ControllerStoreError::VaultDamaged),
            "{error:?}"
        );
        assert_eq!(sealed_bytes(&vault).as_deref(), Some(payload));
    }
}

#[test]
fn debug_never_shows_the_controller_secret_key() {
    let vault = Arc::new(VaultStore::in_memory());
    let store = VaultControllerStore::load_or_create(slot(&vault), CONTROLLER_ID).expect("store");
    store
        .put_accessory(accessory(b"AA:BB:CC:DD:EE:FF", 0xAB))
        .expect("pair");
    let secret = *store.identity().secret_bytes();
    let secret_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let secret_list = format!("{:?}", secret.as_slice());
    let rendered = format!("{store:?}");
    assert!(
        rendered.contains("redacted") || rendered.contains("sealed"),
        "{rendered}"
    );
    assert!(!rendered.contains(&secret_hex), "{rendered}");
    assert!(!rendered.contains(&secret_list), "{rendered}");
    assert!(
        !rendered.to_ascii_lowercase().contains("abababab"),
        "{rendered}"
    );
}

#[test]
fn the_controller_file_moves_into_the_vault_and_is_removed() {
    let path = temp_path();
    let file = FileControllerStore::load_or_create(&path, CONTROLLER_ID).expect("file store");
    file.put_accessory(accessory(b"AA:BB:CC:DD:EE:FF", 7))
        .expect("pair");
    let ltpk = file.identity().ltpk();
    drop(file);

    let vault = Arc::new(VaultStore::in_memory());
    let (store, outcome) =
        VaultControllerStore::migrate_from_file_if_present(slot(&vault), &path, "ignored")
            .expect("migrate");
    assert_eq!(
        outcome,
        MigrationOutcome::Migrated {
            pairings: 1,
            file_removed: true
        }
    );
    assert!(!path.exists());
    assert_eq!(store.identity().ltpk(), ltpk);
    assert_eq!(store.identity().id(), CONTROLLER_ID.as_bytes());
    assert!(store.get_accessory(b"AA:BB:CC:DD:EE:FF").is_some());

    let (_, outcome) =
        VaultControllerStore::migrate_from_file_if_present(slot(&vault), &path, "ignored")
            .expect("second start");
    assert_eq!(outcome, MigrationOutcome::AlreadyInVault);
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn a_controller_file_of_another_identity_is_a_conflict_and_nothing_changes() {
    let path = temp_path();
    drop(FileControllerStore::load_or_create(&path, CONTROLLER_ID).expect("file store"));
    let file_bytes = std::fs::read(&path).expect("file bytes");
    let vault = Arc::new(VaultStore::in_memory());
    drop(VaultControllerStore::load_or_create(slot(&vault), CONTROLLER_ID).expect("vault"));
    let sealed = sealed_bytes(&vault);

    let error = VaultControllerStore::migrate_from_file_if_present(slot(&vault), &path, "x")
        .expect_err("two identities must not be merged");
    assert!(
        matches!(error, ControllerStoreError::MigrationConflict),
        "{error:?}"
    );
    assert_eq!(std::fs::read(&path).expect("kept"), file_bytes);
    assert_eq!(sealed_bytes(&vault), sealed);

    std::fs::write(&path, b"{ damaged").expect("damage the file");
    let empty = Arc::new(VaultStore::in_memory());
    assert!(matches!(
        VaultControllerStore::migrate_from_file_if_present(slot(&empty), &path, "x"),
        Err(ControllerStoreError::FileDamaged)
    ));
    assert!(sealed_bytes(&empty).is_none());
    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}
