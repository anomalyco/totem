//! Apple Home pairing code: generated when the configuration does not set one.
//!
//! The HomeKit pairing store keeps the bridge identity and its setup code together
//! (mode `0600`). When `[homekit] setup_code` is empty, the hub generates a strong random
//! code the first time the store is created and reuses it forever after, so the code
//! printed by `wrathd homekit` is always the one Apple Home must be given.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use wrath_adapter_homekit::setup_uri::{
    format_setup_code, validate_setup_code_strength, SetupPayload, SetupUriError,
};
use wrath_adapter_homekit::{
    FilePairingStore, PairingStore, PairingStoreError, SlotName, VaultPairingStore, VaultSlot,
    BRIDGE_PAIRINGS_SECRET_NAME, CONTROLLER_PAIRINGS_SECRET_NAME,
};
use wrath_adapter_vault::VaultStore;
use wrath_core::PrincipalId;

/// Shown when Apple Home is not added to the hub.
pub const NOT_ADDED: &str =
    "Apple Home is not added to this hub. To add it, run: wrath integrations add homekit";

/// Shown when Apple Home was added from the app or the command line and then turned off.
pub const TURNED_OFF: &str =
    "Apple Home is turned off. To start it, run: wrath integrations on homekit";

/// Whether the pairing code may be shown: Apple Home must be added and on.
///
/// `section` is the merged `[homekit]` section, `from_app` whether it comes from the settings
/// saved by the app or `wrath integrations` (rather than wrath.toml at `config_path`). Nothing
/// is created when the answer is no.
pub fn check_added(
    section: Option<&crate::config::HomeKitSection>,
    from_app: bool,
    config_path: &Path,
) -> Result<(), String> {
    match section {
        None => Err(NOT_ADDED.to_string()),
        Some(section) if section.enabled => Ok(()),
        Some(_) if from_app => Err(TURNED_OFF.to_string()),
        Some(_) => Err(format!(
            "Apple Home is turned off in {}. To start it, set enabled = true under [homekit] there, then restart the hub.",
            config_path.display()
        )),
    }
}

/// Setup ID the bridge advertises (see `HomeKitBridgeConfig::default`).
pub const BRIDGE_SETUP_ID: &str = "TOTM";

/// Largest eight-digit setup code.
const SETUP_CODE_SPAN: u32 = 100_000_000;

/// Codes Apple Home or the hub's configuration check refuses.
const REFUSED_CODES: &[u32] = &[12_345_678, 87_654_321, 11_122_333, 3_145_154];

/// Generates a random `XXX-XX-XXX` code that every validator accepts.
pub fn generate_setup_code() -> Result<String, String> {
    for _ in 0..64 {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes)
            .map_err(|err| format!("the system random number generator failed: {err}"))?;
        // Rejection sampling keeps the distribution uniform over 0..10^8.
        let raw = u32::from_le_bytes(bytes);
        let limit = u32::MAX - (u32::MAX % SETUP_CODE_SPAN);
        if raw >= limit {
            continue;
        }
        let code = raw % SETUP_CODE_SPAN;
        if REFUSED_CODES.contains(&code) || validate_setup_code_strength(code).is_err() {
            continue;
        }
        return format_setup_code(code).map_err(|err| err.to_string());
    }
    Err("could not generate an Apple Home pairing code".to_string())
}

/// What a person needs to add the hub to Apple Home.
pub struct PairingDetails {
    /// `XXX-XX-XXX` code to type into Apple Home.
    pub setup_code: String,
    /// The bridge's HomeKit device id (`XX:XX:XX:XX:XX:XX`).
    pub device_id: String,
    /// Whether at least one Apple Home already paired with the hub.
    pub paired: bool,
    /// Number of Apple Home controllers paired to this bridge.
    pub paired_controllers: usize,
    /// Scannable QR code drawn with text characters, or why it could not be drawn.
    pub qr: Result<String, SetupUriError>,
    /// `X-HM://` setup link the QR code encodes.
    pub setup_uri: Option<String>,
    /// Pairing is locked after too many wrong codes: no Home app can add the hub with this
    /// code until Apple Home is removed and added again.
    pub locked: bool,
}

/// Shown instead of the code while pairing is locked after too many wrong codes.
pub const LOCKED: &str = "Apple Home pairing is locked after too many wrong codes, so no Home app can add the hub with its code. To get a new code, run wrath integrations remove homekit, then wrath integrations add homekit.";

/// Stable, order-independent vault secret name for a HomeKit controller instance.
///
/// The default controller prefix (`/homekit`) keeps [`CONTROLLER_PAIRINGS_SECRET_NAME`].
/// Any other prefix gets a deterministic valid [`SlotName`] built from a readable sanitized
/// slug plus a truncated SHA-256 hex digest of the exact `owned_prefix`, so reordering,
/// adding, or removing other controller blocks never shifts or collides vault slots.
pub fn controller_pairing_slot_name(owned_prefix: &str) -> SlotName {
    if owned_prefix == "/homekit" {
        return SlotName::parse(CONTROLLER_PAIRINGS_SECRET_NAME)
            .expect("default HomeKit controller slot name is valid");
    }
    let digest = Sha256::digest(owned_prefix.as_bytes());
    let mut hash_hex = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(&mut hash_hex, "{byte:02x}");
    }
    let mut slug = String::new();
    let mut last_dash = true;
    for ch in owned_prefix.trim_start_matches('/').chars() {
        if slug.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_') {
            slug.push(ch);
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    let raw = if slug.is_empty() {
        format!("{CONTROLLER_PAIRINGS_SECRET_NAME}-{hash_hex}")
    } else {
        format!("{CONTROLLER_PAIRINGS_SECRET_NAME}-{slug}-{hash_hex}")
    };
    SlotName::parse(raw).expect("derived HomeKit controller slot name is valid")
}

/// Opens (or creates) the pairing store and returns its pairing details.
///
/// When `vault` is `Some`, the pairings are read from (or migrated into) the vault slot
/// [`BRIDGE_PAIRINGS_SECRET_NAME`] under `/adapters/homekit` without creating a plaintext
/// pairing file at `path`. When `vault` is `None`, the plaintext store at `path` is used.
///
/// `configured_code` is used only when the store does not exist yet; an empty one is
/// replaced with a freshly generated code.
pub fn load_pairing_details(
    path: &Path,
    configured_code: &str,
    vault: Option<&Arc<VaultStore>>,
) -> Result<PairingDetails, String> {
    let code = if configured_code.trim().is_empty() {
        generate_setup_code()?
    } else {
        configured_code.trim().to_string()
    };
    let store: Arc<dyn PairingStore> = if let Some(vault_store) = vault {
        let owner = PrincipalId::new("/adapters/homekit")
            .map_err(|err| format!("could not open the Apple Home pairing store: {err}"))?;
        let slot_name = SlotName::parse(BRIDGE_PAIRINGS_SECRET_NAME)
            .map_err(|err| format!("could not open the Apple Home pairing store: {err}"))?;
        let slot = VaultSlot::new(Arc::clone(vault_store), owner, slot_name);
        let (store, _outcome) =
            VaultPairingStore::migrate_from_file_if_present(slot, path, None, code).map_err(
                |err| match err {
                    PairingStoreError::Damaged => format!(
                        "The Apple Home pairing file {} is damaged. Delete it and restart the hub, then remove the bridge from the Home app and pair again.",
                        path.display()
                    ),
                    PairingStoreError::VaultDamaged => {
                        "The Apple Home pairing entry in the vault is damaged. Run wrath integrations remove homekit, then wrath integrations add homekit, and pair again."
                            .to_string()
                    }
                    PairingStoreError::MigrationConflict => format!(
                        "Both the vault and {} hold different Apple Home bridge identities. Delete {} if the vault copy is the one you want, then restart the hub.",
                        path.display(),
                        path.display()
                    ),
                    other => {
                        format!("could not open the Apple Home pairing store in the vault: {other}")
                    }
                },
            )?;
        Arc::new(store)
    } else {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::access::create_private_dir(parent)?;
        }
        let store = FilePairingStore::load_or_create(path, None, code).map_err(|err| match err {
            PairingStoreError::Damaged => format!(
                "The Apple Home pairing file {} is damaged. Delete it and restart the hub, then remove the bridge from the Home app and pair again.",
                path.display()
            ),
            other => format!(
                "could not open the Apple Home pairing file {}: {other}",
                path.display()
            ),
        })?;
        Arc::new(store)
    };
    let setup_code = store.setup_code();
    let device_id = store.bridge_identity().pairing_id;
    let paired_controllers = store.list_pairings().len();
    let locked = store.failed_setup_attempts() >= wrath_adapter_homekit::pairing::MAX_PAIR_SETUP_ATTEMPTS;
    let payload = wrath_adapter_homekit::setup_uri::parse_setup_code(&setup_code)
        .and_then(|numeric| SetupPayload::bridge(numeric, BRIDGE_SETUP_ID));
    let setup_uri = payload.as_ref().ok().and_then(|p| p.encode_uri().ok());
    let qr = payload.and_then(|p| p.render_ascii_qr());
    Ok(PairingDetails {
        setup_code,
        device_id,
        paired: paired_controllers > 0,
        paired_controllers,
        qr,
        setup_uri,
        locked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_are_well_formed_and_not_trivial() {
        for _ in 0..200 {
            let code = generate_setup_code().expect("code");
            assert_eq!(code.len(), 10);
            assert_eq!(&code[3..4], "-");
            assert_eq!(&code[6..7], "-");
            let digits: String = code.chars().filter(char::is_ascii_digit).collect();
            assert_eq!(digits.len(), 8);
            let numeric: u32 = digits.parse().expect("digits");
            assert!(validate_setup_code_strength(numeric).is_ok());
            assert!(!REFUSED_CODES.contains(&numeric));
        }
    }

    #[test]
    fn the_code_is_only_shown_for_a_bridge_that_is_added_and_on() {
        let file = std::path::Path::new("wrath.toml");
        assert_eq!(check_added(None, false, file), Err(NOT_ADDED.to_string()));
        let mut section = crate::config::HomeKitSection {
            enabled: false,
            ..Default::default()
        };
        assert_eq!(check_added(Some(&section), true, file), Err(TURNED_OFF.to_string()));
        let in_file = check_added(Some(&section), false, file).unwrap_err();
        assert!(in_file.contains("wrath.toml") && in_file.contains("enabled = true"), "{in_file}");
        section.enabled = true;
        assert_eq!(check_added(Some(&section), true, file), Ok(()));
    }

    #[test]
    fn a_damaged_pairing_file_gets_a_plain_sentence_and_is_kept() {
        let dir = std::env::temp_dir().join(format!("wrath-hk-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("homekit-pairings.json");
        std::fs::write(&path, b"garbage not json").unwrap();
        let err = load_pairing_details(&path, "", None).err().expect("refused");
        assert!(err.contains("is damaged") && err.contains("Delete it"), "{err}");
        assert!(!err.contains("serialization") && !err.contains("expected value"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"garbage not json");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pairing_locked_after_too_many_wrong_codes_says_so() {
        let dir = std::env::temp_dir().join(format!("wrath-hk-{}", uuid::Uuid::now_v7()));
        let path = dir.join("homekit-pairings.json");
        assert!(!load_pairing_details(&path, "", None).expect("created").locked);
        let store = FilePairingStore::load_or_create(&path, None, String::new()).expect("opens");
        for _ in 0..wrath_adapter_homekit::pairing::MAX_PAIR_SETUP_ATTEMPTS {
            store.record_failed_setup_attempt().expect("counted");
        }
        drop(store);
        assert!(load_pairing_details(&path, "", None).expect("reused").locked);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pairing_details_are_created_once_and_reused() {
        let dir = std::env::temp_dir().join(format!("wrath-hk-{}", uuid::Uuid::now_v7()));
        let path = dir.join("homekit-pairings.json");
        let first = load_pairing_details(&path, "", None).expect("created");
        let store = FilePairingStore::load_or_create(&path, None, String::new()).unwrap();
        for id in [1, 2] {
            store.put_pairing(wrath_adapter_homekit::PairedController {
                id: vec![id],
                ltpk: [id; 32],
                permissions: wrath_adapter_homekit::PairingPermissions::Admin,
            }).unwrap();
        }
        let second = load_pairing_details(&path, "", None).expect("reused");
        assert!(second.paired);
        assert_eq!(second.paired_controllers, 2);
        assert_eq!(first.setup_code, second.setup_code);
        assert_eq!(first.device_id, second.device_id);
        assert!(!first.paired);
        assert_eq!(first.paired_controllers, 0);
        assert!(first.qr.is_ok());
        assert!(first
            .setup_uri
            .as_deref()
            .is_some_and(|uri| uri.starts_with("X-HM://") && uri.ends_with(BRIDGE_SETUP_ID)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn vault_pairing_details_do_not_create_plaintext_file() {
        let dir = std::env::temp_dir().join(format!("wrath-hk-vault-{}", uuid::Uuid::now_v7()));
        let path = dir.join("homekit-pairings.json");
        let vault = Arc::new(VaultStore::in_memory());
        let first = load_pairing_details(&path, "", Some(&vault)).expect("sealed in vault");
        let second = load_pairing_details(&path, "", Some(&vault)).expect("reused from vault");
        assert_eq!(first.setup_code, second.setup_code);
        assert_eq!(first.device_id, second.device_id);
        assert!(!path.exists(), "plaintext file must not be created when vault is active");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn controller_pairing_slot_name_is_stable_and_collision_free() {
        assert_eq!(
            controller_pairing_slot_name("/homekit").as_str(),
            CONTROLLER_PAIRINGS_SECRET_NAME
        );
        let a_dash_b = controller_pairing_slot_name("/homekit/a-b");
        let a_slash_b = controller_pairing_slot_name("/homekit/a/b");
        assert_ne!(a_dash_b, a_slash_b);
        assert_eq!(a_dash_b, controller_pairing_slot_name("/homekit/a-b"));
        assert!(a_dash_b.as_str().starts_with(CONTROLLER_PAIRINGS_SECRET_NAME));

        let root_slot = controller_pairing_slot_name("/");
        assert!(root_slot.as_str().starts_with(CONTROLLER_PAIRINGS_SECRET_NAME));
        assert_ne!(root_slot.as_str(), CONTROLLER_PAIRINGS_SECRET_NAME);

        let long_prefix = format!("/homekit/{}", "segment/".repeat(40));
        let long_slot = controller_pairing_slot_name(&long_prefix);
        assert!(long_slot.as_str().len() <= 128);
    }
}
