//! Vault-backed Apple Home bridge pairing store.
//!
//! Covers the round trip (save, reload, remove), refusal of a damaged or foreign vault
//! entry, a `Debug` that never shows key material, the move from the `0600` pairing file
//! into the vault, and that the sealed pairings ride the vault's encrypted backup.
//!
//! Every timestamp comes from a fixed clock: no test here reads the wall clock.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use rand_core::RngCore;
use wrath_adapter_homekit::store::{
    FilePairingStore, PairedController, PairingStore, PairingStoreError,
};
use wrath_adapter_homekit::tlv8::PairingPermissions;
use wrath_adapter_homekit::vault_slot::{
    MigrationOutcome, SlotName, VaultClock, VaultSlot, VaultSlotError, BRIDGE_PAIRINGS_SECRET_NAME,
    HOMEKIT_RADIO_PROTOCOL,
};
use wrath_adapter_homekit::VaultPairingStore;
use wrath_adapter_vault::{
    BackupKdfParams, BackupScope, SecretEntry, SecretKind, SecretMetadata, SecretValue, VaultStore,
};
use wrath_core::PrincipalId;

const SETUP_CODE: &str = "314-15-926";
const PAIRING_ID: &str = "02:11:22:33:44:55";

fn fixed_clock() -> VaultClock {
    let at = Utc
        .with_ymd_and_hms(2026, 1, 2, 3, 4, 5)
        .single()
        .expect("fixed instant");
    Arc::new(move || at)
}

fn owner() -> PrincipalId {
    PrincipalId::new("/adapters/wrath-adapter-homekit").expect("static principal")
}

fn slot(vault: &Arc<VaultStore>) -> VaultSlot {
    VaultSlot::new(
        Arc::clone(vault),
        owner(),
        SlotName::parse(BRIDGE_PAIRINGS_SECRET_NAME).expect("static slot name"),
    )
    .with_clock(fixed_clock())
}

fn controller(id: &[u8], byte: u8) -> PairedController {
    PairedController {
        id: id.to_vec(),
        ltpk: [byte; 32],
        permissions: PairingPermissions::Admin,
    }
}

fn temp_dir() -> PathBuf {
    let mut bytes = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut bytes);
    let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("wrath-homekit-vault-{suffix}"));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn sealed_bytes(vault: &VaultStore) -> Option<Vec<u8>> {
    vault
        .get(&owner(), BRIDGE_PAIRINGS_SECRET_NAME)
        .expect("vault read")
        .map(|entry| entry.value.as_bytes().to_vec())
}

fn put_raw(vault: &VaultStore, kind: SecretKind, value: &[u8]) {
    let at = Utc
        .with_ymd_and_hms(2026, 1, 2, 3, 4, 5)
        .single()
        .expect("fixed instant");
    vault
        .put(SecretEntry {
            metadata: SecretMetadata {
                adapter_id: owner(),
                secret_name: BRIDGE_PAIRINGS_SECRET_NAME.to_string(),
                allowed_hosts: Vec::new(),
                kind,
                expires_at: None,
                created_at: at,
                updated_at: at,
            },
            value: SecretValue::new(value.to_vec()),
        })
        .expect("seed raw vault entry");
}

fn homekit_kind() -> SecretKind {
    SecretKind::RadioKey {
        protocol: HOMEKIT_RADIO_PROTOCOL.to_string(),
    }
}

#[test]
fn slot_names_are_parsed_not_trusted() {
    assert!(SlotName::parse(BRIDGE_PAIRINGS_SECRET_NAME).is_ok());
    for bad in ["", "has space", "a/b", "secret://x", "__oauth_bundle:x"] {
        assert!(
            matches!(SlotName::parse(bad), Err(VaultSlotError::InvalidName(_))),
            "{bad:?} must not parse as a slot name"
        );
    }
}

#[test]
fn a_topology_batch_seals_once_and_an_unchanged_batch_never_seals() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrath_adapter_homekit::store::PersistedAidEntry;
    use wrath_core::ThingId;

    let vault = Arc::new(VaultStore::in_memory());
    let seals = Arc::new(AtomicUsize::new(0));
    let counter = seals.clone();
    let counted = slot(&vault).with_clock(Arc::new(move || {
        counter.fetch_add(1, Ordering::Relaxed);
        fixed_clock()()
    }));
    let store = VaultPairingStore::load_or_create(counted, None, SETUP_CODE).unwrap();
    let mut ledger: Vec<_> = (2..=4)
        .map(|aid| PersistedAidEntry::new(ThingId::mint(), aid))
        .collect();
    seals.store(0, Ordering::Relaxed);
    assert!(store.commit_topology(&ledger, [1; 32], true).unwrap());
    assert_eq!(seals.load(Ordering::Relaxed), 1);
    assert!(!store.commit_topology(&ledger, [1; 32], true).unwrap());
    store.save_aid_assignment(ledger[0].thing_id, 2).unwrap();
    store.remove_aid_assignment(5).unwrap();
    assert_eq!(seals.load(Ordering::Relaxed), 1);

    // Metadata alone must survive reload without advancing c#.
    ledger[0].primary_path = Some("/rooms/hall/lamp".to_string());
    assert!(!store.commit_topology(&ledger, [1; 32], false).unwrap());
    assert_eq!(seals.load(Ordering::Relaxed), 2);
    let reloaded = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE).unwrap();
    assert_eq!(reloaded.load_ledger(), ledger);
    assert_eq!(reloaded.bridge_identity().config_number, 2);
}

#[test]
fn pairings_round_trip_through_the_vault() {
    let vault = Arc::new(VaultStore::in_memory());
    let store =
        VaultPairingStore::load_or_create(slot(&vault), Some(PAIRING_ID.into()), SETUP_CODE)
            .expect("create vault pairing store");
    assert!(!store.is_paired());
    let identity = store.bridge_identity();
    assert_eq!(identity.pairing_id, PAIRING_ID);
    assert_eq!(identity.config_number, 1);
    assert!(!store.sync_topology([1; 32], false).unwrap());

    store
        .put_pairing(controller(b"ios-iphone", 0x11))
        .expect("pair iphone");
    store
        .put_pairing(controller(b"ios-ipad", 0x22))
        .expect("pair ipad");
    assert_eq!(store.try_bump_config_number().expect("bump c#"), 2);
    assert_eq!(store.record_failed_setup_attempt().expect("count"), 1);

    // The entry is a persistent HomeKit radio key that no egress host may receive.
    let metadata = vault
        .list_metadata(Some(&owner()))
        .expect("list metadata")
        .into_iter()
        .find(|meta| meta.secret_name == BRIDGE_PAIRINGS_SECRET_NAME)
        .expect("sealed entry");
    assert_eq!(metadata.kind, homekit_kind());
    assert!(metadata.kind.requires_persistence());
    assert!(metadata.allowed_hosts.is_empty());
    assert_eq!(metadata.created_at, fixed_clock()());

    // A restart reads everything back from the vault.
    let reloaded = VaultPairingStore::load_or_create(slot(&vault), None, "999-99-999")
        .expect("reload vault pairing store");
    let again = reloaded.bridge_identity();
    assert_eq!(again.pairing_id, PAIRING_ID);
    assert_eq!(
        again.verifying_key().to_bytes(),
        identity.verifying_key().to_bytes(),
        "the long-term key must survive a restart"
    );
    assert_eq!(again.config_number, 2);
    assert!(!reloaded.sync_topology([1; 32], true).unwrap());
    assert!(reloaded.sync_topology([2; 32], false).unwrap());
    assert_eq!(reloaded.bridge_identity().config_number, 3);
    assert_eq!(
        reloaded.setup_code(),
        SETUP_CODE,
        "the stored code wins over the default"
    );
    assert_eq!(reloaded.failed_setup_attempts(), 1);
    assert_eq!(reloaded.list_pairings().len(), 2);
    assert_eq!(
        reloaded
            .get_pairing(b"ios-ipad")
            .expect("ipad pairing")
            .ltpk,
        [0x22; 32]
    );

    // Removal is persisted too.
    assert!(reloaded
        .remove_pairing(b"ios-iphone")
        .expect("remove iphone"));
    assert!(!reloaded
        .remove_pairing(b"ios-iphone")
        .expect("second remove is a no-op"));
    let after_remove = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE)
        .expect("reload after removal");
    assert!(after_remove.get_pairing(b"ios-iphone").is_none());
    assert!(after_remove.get_pairing(b"ios-ipad").is_some());

    let cleared = after_remove.clear_all_pairings().expect("clear all");
    assert_eq!(cleared, vec![b"ios-ipad".to_vec()]);
    after_remove
        .reset_failed_setup_attempts()
        .expect("reset count");
    let after_clear = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE)
        .expect("reload after clear");
    assert!(!after_clear.is_paired());
    assert_eq!(after_clear.failed_setup_attempts(), 0);
}

#[test]
fn the_pairing_cap_holds_in_the_vault_store() {
    let vault = Arc::new(VaultStore::in_memory());
    let store = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE).expect("store");
    for index in 0..wrath_adapter_homekit::store::MAX_PAIRED_CONTROLLERS {
        store
            .put_pairing(controller(format!("ctl-{index}").as_bytes(), 0x11))
            .expect("fits under the cap");
    }
    let before = sealed_bytes(&vault);
    assert!(matches!(
        store.put_pairing(controller(b"one-too-many", 0x33)),
        Err(PairingStoreError::MaxPeers(_))
    ));
    assert!(store.get_pairing(b"one-too-many").is_none());
    assert_eq!(
        sealed_bytes(&vault),
        before,
        "a refused change writes nothing"
    );
}

#[test]
fn a_damaged_vault_entry_is_refused_and_left_as_it_is() {
    let vault = Arc::new(VaultStore::in_memory());
    put_raw(&vault, homekit_kind(), b"{ not a pairing payload");
    let error = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE)
        .expect_err("a damaged entry must not load");
    assert!(
        matches!(error, PairingStoreError::VaultDamaged),
        "{error:?}"
    );
    assert_eq!(
        sealed_bytes(&vault).as_deref(),
        Some(&b"{ not a pairing payload"[..]),
        "a damaged entry is never overwritten with a fresh identity"
    );

    // A payload that parses as JSON but carries an impossible setup code is damaged too.
    let vault = Arc::new(VaultStore::in_memory());
    let created = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE).expect("store");
    drop(created);
    let mut value: serde_json::Value =
        serde_json::from_slice(&sealed_bytes(&vault).expect("sealed")).expect("json payload");
    value["setup_code"] = serde_json::Value::String("not-a-code".into());
    put_raw(
        &vault,
        homekit_kind(),
        &serde_json::to_vec(&value).expect("json"),
    );
    assert!(matches!(
        VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE),
        Err(PairingStoreError::VaultDamaged)
    ));

    // An entry of another kind under the same name is not ours to read or replace.
    let vault = Arc::new(VaultStore::in_memory());
    put_raw(&vault, SecretKind::StaticToken, b"api-key");
    let error = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE)
        .expect_err("a foreign entry must not load");
    assert!(
        matches!(
            error,
            PairingStoreError::Vault(VaultSlotError::WrongKind { .. })
        ),
        "{error:?}"
    );
    assert_eq!(sealed_bytes(&vault).as_deref(), Some(&b"api-key"[..]));
}

#[test]
fn debug_never_shows_the_long_term_key_or_the_setup_code() {
    let vault = Arc::new(VaultStore::in_memory());
    let store =
        VaultPairingStore::load_or_create(slot(&vault), Some(PAIRING_ID.into()), SETUP_CODE)
            .expect("store");
    store
        .put_pairing(controller(b"ios-iphone", 0xAB))
        .expect("pair");
    let secret = store.bridge_identity().signing_key.to_bytes();
    let secret_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let secret_list = format!("{:?}", secret.as_slice());

    for rendered in [format!("{store:?}"), format!("{:?}", slot(&vault))] {
        assert!(
            rendered.contains("redacted") || rendered.contains("sealed"),
            "{rendered}"
        );
        assert!(!rendered.contains(SETUP_CODE), "{rendered}");
        assert!(!rendered.contains("31415926"), "{rendered}");
        assert!(!rendered.contains(&secret_hex), "{rendered}");
        assert!(!rendered.contains(&secret_list), "{rendered}");
        assert!(
            !rendered.to_ascii_lowercase().contains("abababab"),
            "{rendered}"
        );
    }
}

fn file_store_with_two_pairings(path: &Path) -> FilePairingStore {
    let file = FilePairingStore::load_or_create(path, Some(PAIRING_ID.into()), SETUP_CODE)
        .expect("file store");
    file.put_pairing(controller(b"ios-iphone", 0x11))
        .expect("pair iphone");
    file.put_pairing(controller(b"ios-ipad", 0x22))
        .expect("pair ipad");
    file.try_bump_config_number().expect("bump c#");
    file
}

#[test]
fn a_pairing_file_moves_into_the_vault_and_the_file_is_removed() {
    let dir = temp_dir();
    let path = dir.join("pairings.json");
    let file = file_store_with_two_pairings(&path);
    let file_key = file.bridge_identity().verifying_key().to_bytes();
    drop(file);

    let vault = Arc::new(VaultStore::in_memory());
    let (store, outcome) =
        VaultPairingStore::migrate_from_file_if_present(slot(&vault), &path, None, "999-99-999")
            .expect("migrate");
    assert_eq!(
        outcome,
        MigrationOutcome::Migrated {
            pairings: 2,
            file_removed: true
        }
    );
    assert!(!path.exists(), "the clear-text pairing file must be gone");
    assert_eq!(store.bridge_identity().verifying_key().to_bytes(), file_key);
    assert_eq!(store.bridge_identity().config_number, 2);
    assert_eq!(store.setup_code(), SETUP_CODE);
    assert_eq!(store.list_pairings().len(), 2);

    // A later start finds the pairings in the vault and no file.
    let (again, outcome) =
        VaultPairingStore::migrate_from_file_if_present(slot(&vault), &path, None, SETUP_CODE)
            .expect("second start");
    assert_eq!(outcome, MigrationOutcome::AlreadyInVault);
    assert_eq!(again.bridge_identity().verifying_key().to_bytes(), file_key);
    assert_eq!(again.list_pairings().len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stale_pairing_file_of_the_same_bridge_is_removed_and_the_vault_wins() {
    let dir = temp_dir();
    let path = dir.join("pairings.json");
    drop(file_store_with_two_pairings(&path));
    let stale = std::fs::read(&path).expect("file bytes");

    let vault = Arc::new(VaultStore::in_memory());
    let (store, _) =
        VaultPairingStore::migrate_from_file_if_present(slot(&vault), &path, None, SETUP_CODE)
            .expect("migrate");
    // A controller removed after the move must stay removed.
    assert!(store.remove_pairing(b"ios-iphone").expect("remove"));
    drop(store);

    // The file comes back, for example after an interrupted move.
    std::fs::write(&path, &stale).expect("restore stale file");
    let (store, outcome) =
        VaultPairingStore::migrate_from_file_if_present(slot(&vault), &path, None, SETUP_CODE)
            .expect("second start");
    assert_eq!(
        outcome,
        MigrationOutcome::StaleFileRemoved { file_removed: true }
    );
    assert!(!path.exists());
    assert!(
        store.get_pairing(b"ios-iphone").is_none(),
        "a stale file must never bring back a removed controller"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_pairing_file_of_another_bridge_is_a_conflict_and_nothing_changes() {
    let dir = temp_dir();
    let path = dir.join("pairings.json");
    drop(file_store_with_two_pairings(&path));
    let file_bytes = std::fs::read(&path).expect("file bytes");

    let vault = Arc::new(VaultStore::in_memory());
    drop(VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE).expect("vault store"));
    let sealed = sealed_bytes(&vault);

    let error =
        VaultPairingStore::migrate_from_file_if_present(slot(&vault), &path, None, SETUP_CODE)
            .expect_err("two different bridge identities must not be merged");
    assert!(
        matches!(error, PairingStoreError::MigrationConflict),
        "{error:?}"
    );
    assert_eq!(std::fs::read(&path).expect("file kept"), file_bytes);
    assert_eq!(sealed_bytes(&vault), sealed);

    // A damaged file is reported plainly and kept.
    std::fs::write(&path, b"garbage").expect("write garbage");
    let empty = Arc::new(VaultStore::in_memory());
    assert!(matches!(
        VaultPairingStore::migrate_from_file_if_present(slot(&empty), &path, None, SETUP_CODE),
        Err(PairingStoreError::Damaged)
    ));
    assert!(
        sealed_bytes(&empty).is_none(),
        "nothing is sealed from a damaged file"
    );
    assert_eq!(std::fs::read(&path).expect("kept"), b"garbage");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nothing_anywhere_creates_a_fresh_identity_in_the_vault() {
    let dir = temp_dir();
    let path = dir.join("never-written.json");
    let vault = Arc::new(VaultStore::in_memory());
    let (store, outcome) = VaultPairingStore::migrate_from_file_if_present(
        slot(&vault),
        &path,
        Some(PAIRING_ID.into()),
        SETUP_CODE,
    )
    .expect("create");
    assert_eq!(outcome, MigrationOutcome::Created);
    assert_eq!(store.bridge_identity().pairing_id, PAIRING_ID);
    assert!(sealed_bytes(&vault).is_some());
    assert!(!path.exists(), "a vault store never writes a pairing file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bridge_pairings_ride_the_encrypted_vault_backup() {
    let dir = temp_dir();
    let params = BackupKdfParams {
        memory_kib: 4096,
        iterations: 2,
        parallelism: 1,
    };
    let vault = Arc::new(
        VaultStore::encrypted_file_with_params(dir.join("vault.json"), b"hub-vault-key", params)
            .expect("encrypted vault"),
    );
    let store = VaultPairingStore::load_or_create(slot(&vault), None, SETUP_CODE).expect("store");
    store
        .put_pairing(controller(b"ios-iphone", 0x11))
        .expect("pair");
    let key = store.bridge_identity().verifying_key().to_bytes();
    drop(store);

    let envelope = vault
        .export_encrypted_backup_with_params(
            b"backup-passphrase",
            BackupScope::RadioKeysOnly,
            params,
        )
        .expect("export backup");
    let restored = Arc::new(VaultStore::in_memory());
    restored
        .import_encrypted_backup(&envelope, b"backup-passphrase")
        .expect("import backup");
    let back = VaultPairingStore::load_or_create(slot(&restored), None, SETUP_CODE)
        .expect("restore from backup");
    assert_eq!(back.bridge_identity().verifying_key().to_bytes(), key);
    assert!(back.get_pairing(b"ios-iphone").is_some());
    let _ = std::fs::remove_dir_all(&dir);
}
