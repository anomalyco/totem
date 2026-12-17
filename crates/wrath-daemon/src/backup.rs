//! Passphrase-protected backup and restore for the Wrath daemon.
//!
//! A backup is a single file that bundles everything needed to rebuild a
//! daemon on a new host: the configuration document, a consistent snapshot of
//! the SQLite state database, the active Flow definitions, the sealed Vault
//! file, the HomeKit pairing store, and any extra key material (radio keys,
//! TLS client certificates) the operator selects.
//!
//! # Envelope
//!
//! ```text
//! +----------------+------------------+-------------------+-----------------+
//! | magic (8 B)    | header len (4 B) | header JSON (N B) | ciphertext      |
//! | "WRATHBK1"     | big-endian u32   | version, KDF ...  | + Poly1305 tag  |
//! +----------------+------------------+-------------------+-----------------+
//! ```
//!
//! The header is authenticated as AEAD associated data alongside the magic and
//! the length prefix, so flipping any bit in the magic, version, KDF
//! parameters, salt, nonce or timestamp makes decryption fail closed rather
//! than silently using attacker-chosen parameters.
//!
//! Key derivation is Argon2id (RFC 9106); the payload is sealed with
//! ChaCha20-Poly1305. Derived keys and decrypted plaintext live in
//! [`zeroize::Zeroizing`] buffers.
//!
//! Every bundled blob is hashed with SHA-256 into the authenticated manifest.
//! On restore those hashes are recomputed before any file is written, so a
//! corrupted or spliced bundle is rejected as a whole.

use crate::driver::{BuiltinIntegration, IntegrationDriver};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Utc};
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wrath_adapter_flow::FlowSpec;
use zeroize::Zeroizing;

/// Magic bytes at the start of every backup archive.
pub const BACKUP_ARCHIVE_MAGIC: &[u8; 8] = b"WRATHBK1";

/// Current backup archive format version.
pub const BACKUP_ARCHIVE_VERSION: u32 = 1;

/// Minimum accepted passphrase length in bytes.
pub const MIN_BACKUP_PASSPHRASE_LEN: usize = 12;

/// Canonical KDF identifier recorded in the archive header.
const BACKUP_KDF_ARGON2ID: &str = "argon2id";

/// Hard cap on the authenticated header size (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Hard cap on the decrypted bundle size (64 MiB).
const MAX_PLAINTEXT_BYTES: usize = 64 * 1024 * 1024;

/// Hard cap on the encoded archive size (80 MiB).
const MAX_ARCHIVE_BYTES: usize = 80 * 1024 * 1024;

/// Cap on the combined uncompressed size of all source files (32 MiB).
///
/// Base64 encoding inflates by roughly 4/3, keeping the serialized bundle
/// comfortably below [`MAX_PLAINTEXT_BYTES`].
const MAX_SOURCE_BYTES: usize = MAX_PLAINTEXT_BYTES / 2;

const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const AEAD_TAG_LEN: usize = 16;

const CONFIG_ENTRY: &str = "config/wrath.toml";
const ROOMS_ENTRY: &str = "config/rooms.toml";
const STATE_DB_ENTRY: &str = "state/state.db";
const FLOWS_ENTRY: &str = "flows/flows.json";
const VAULT_ENTRY: &str = "vault/vault.bin";
const HOMEKIT_ENTRY: &str = "homekit/pairings.bin";
const EXTRA_KEY_PREFIX: &str = "keys/";

const MIN_MEMORY_KIB: u32 = 1024;
const MAX_MEMORY_KIB: u32 = 512 * 1024;
const MIN_ITERATIONS: u32 = 1;
const MAX_ITERATIONS: u32 = 64;
const MIN_PARALLELISM: u32 = 1;
const MAX_PARALLELISM: u32 = 16;

/// Errors produced while creating or restoring an encrypted backup.
///
/// Messages never include secret material.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// A filesystem operation failed.
    #[error("backup I/O error at '{path}': {source}")]
    Io {
        /// Path involved in the failure.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The passphrase is shorter than [`MIN_BACKUP_PASSPHRASE_LEN`].
    #[error("backup passphrase must be at least 12 bytes")]
    PassphraseTooShort,
    /// Argon2id parameters are outside the accepted bounds.
    #[error("invalid Argon2id parameters: {0}")]
    InvalidKdfParams(String),
    /// A cryptographic primitive failed (CSPRNG, derivation, sealing).
    #[error("backup cryptography error: {0}")]
    Crypto(String),
    /// The archive is malformed, truncated or oversized.
    #[error("invalid backup archive: {0}")]
    InvalidArchive(String),
    /// The archive format version is not supported by this build.
    #[error("unsupported backup archive version {0}")]
    UnsupportedVersion(u32),
    /// A bundled entry does not match its manifest checksum.
    #[error("backup checksum mismatch for entry '{0}'")]
    ChecksumMismatch(String),
    /// An entry name is unsafe to use as a file name.
    #[error("invalid backup entry name '{0}'")]
    InvalidEntryName(String),
    /// No restore target was configured for a bundled entry.
    #[error("backup is missing a restore target for entry '{0}'")]
    MissingTarget(String),
    /// An entry that must be text was not valid UTF-8.
    #[error("bundle entry '{entry}' is not valid UTF-8")]
    InvalidUtf8 {
        /// Entry name.
        entry: String,
    },
    /// Serialization or deserialization of the bundle failed.
    #[error("backup serialization error: {0}")]
    Serialization(String),
    /// AEAD authentication failed: wrong passphrase or a tampered archive.
    #[error("backup authentication failed (wrong passphrase or tampered archive)")]
    AuthenticationFailed,
    /// A file is already where the new backup was to be written, and replacing it was not asked
    /// for. Nothing was written.
    #[error("'{}' already exists", .0.display())]
    OutputExists(PathBuf),
    /// A backup was to be restored into a folder, but this is a file.
    #[error("'{}' is not a folder", .0.display())]
    NotAFolder(PathBuf),
    /// A file was to be written where there is a folder.
    #[error("'{}' is a folder", .0.display())]
    IsAFolder(PathBuf),
    /// A restore found a folder in its target where the backup has a file. Nothing was changed.
    #[error("'{}' is a folder where the backup has a file", .0.display())]
    FolderInTheWay(PathBuf),
    /// The restored home could not be put in place, and the old one could not be moved back
    /// either: it is kept, whole, at `old`.
    #[error("the old home could not be put back; it is kept whole at '{}': {source}", .old.display())]
    SwapUndone {
        /// Where the old home is kept.
        old: PathBuf,
        /// Why it could not be moved back.
        #[source]
        source: std::io::Error,
    },
}

/// Argon2id cost parameters recorded in the archive header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupKdfParams {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Time cost (number of passes).
    pub iterations: u32,
    /// Degree of parallelism (lanes).
    pub parallelism: u32,
}

impl Default for BackupKdfParams {
    /// OWASP Argon2id baseline: 19 MiB, 2 passes, 1 lane.
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl BackupKdfParams {
    /// Builds validated parameters.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, BackupError> {
        let params = Self {
            memory_kib,
            iterations,
            parallelism,
        };
        params.validate()?;
        Ok(params)
    }

    /// Rejects degenerate or DoS-inducing cost parameters.
    pub fn validate(&self) -> Result<(), BackupError> {
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(BackupError::InvalidKdfParams(format!(
                "memory_kib {} outside {MIN_MEMORY_KIB}..={MAX_MEMORY_KIB}",
                self.memory_kib
            )));
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err(BackupError::InvalidKdfParams(format!(
                "iterations {} outside {MIN_ITERATIONS}..={MAX_ITERATIONS}",
                self.iterations
            )));
        }
        if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&self.parallelism) {
            return Err(BackupError::InvalidKdfParams(format!(
                "parallelism {} outside {MIN_PARALLELISM}..={MAX_PARALLELISM}",
                self.parallelism
            )));
        }
        Ok(())
    }
}

/// What a backup of a hub takes from its data folder (and the files it names elsewhere).
///
/// This is the one list `wrathd backup create` uses. A test starts a real hub, has it write
/// everything it writes, and fails when a file in the data folder is neither taken here nor
/// named in [`LEFT_OUT_OF_BACKUPS`] with a reason.
#[derive(Debug, Clone, Default)]
pub struct HubBackupSources {
    /// The home's rooms, kept in the configuration tree.
    pub rooms_path: Option<PathBuf>,
    /// The state database (devices, routines, scenes, access tokens).
    pub state_db_path: Option<PathBuf>,
    /// The sealed vault.
    pub vault_path: Option<PathBuf>,
    /// The Apple Home pairing store.
    pub homekit_pairing_path: Option<PathBuf>,
    /// Other files paired with their stable archive names.
    pub extra_files: Vec<(String, PathBuf)>,
    /// What the hub needs to come back that is not where the configuration puts it, in words,
    /// with where it should be. A backup without it could not bring the hub back, so
    /// [`HubBackupSources::require_complete`] refuses to make one.
    pub missing: Vec<(String, PathBuf)>,
}

impl HubBackupSources {
    /// `Ok` when nothing the hub needs is missing; otherwise the words that say what is
    /// missing, where it should be, and what to do. Nothing is written then.
    pub fn require_complete(&self) -> Result<(), String> {
        if self.missing.is_empty() {
            return Ok(());
        }
        let list: Vec<String> = self
            .missing
            .iter()
            .map(|(what, path)| format!("{what} at {}", path.display()))
            .collect();
        Err(format!(
            "no backup was made: the configuration names {}, and it is not there, so a backup \
             could not bring the hub back. Fix: start the hub once with this configuration, or \
             correct the path in wrath.toml",
            list.join(", and ")
        ))
    }

    /// Every file this backup reads, for checking coverage.
    pub fn files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = [
            &self.rooms_path,
            &self.state_db_path,
            &self.vault_path,
            &self.homekit_pairing_path,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
        files.extend(self.extra_files.iter().map(|(_, path)| path.clone()));
        files
    }
}

/// Files and folders in the data folder a backup leaves out on purpose, relative to the data
/// folder (a trailing `/` means the whole folder), each with the reason.
///
/// SQLite's own side files (`-wal`, `-shm`, `-journal`) go with their database: the state
/// database is copied through SQLite, which includes what is still in its side files.
pub const LEFT_OUT_OF_BACKUPS: &[(&str, &str)] = &[
    (
        "hub.lock",
        "it only marks that a hub is running and where it answers; a restored hub makes its own",
    ),
    (
        "recorder.db",
        "activity history can be very large and is not needed to rebuild the hub; it starts \
         again empty after a restore",
    ),
    ("backups/", "backups are not put inside other backups"),
    (
        "config/history/",
        "earlier versions of the home's configuration; the current files are in the backup",
    ),
    ("config/.lock", "it only marks that the configuration is being changed"),
    (crate::runtime::INSTEON_CATALOG_FILE, "rebuilt from the connected Insteon modem"),
    (
        "logs/",
        "local error logs are diagnostic output kept on this computer and are not needed to restore the hub",
    ),
];

/// Where an integration added from the app keeps its pairings with Apple Home accessories.
pub const HOMEKIT_CONTROLLER_PAIRINGS_FILE: &str = crate::config::CONTROLLER_PAIRINGS_FILE;

/// The shared inventory. Primary entries have dedicated fields in the archive;
/// all other names are single, validated components in its keys namespace.
struct BackupFileBinding {
    archive_key: String,
    live_path: PathBuf,
    required: bool,
}

/// Include persisted state even for a driver that is currently switched off.
/// Configuration tree files and the hub databases are bound separately below.
pub(crate) fn builtin_files(
    driver: BuiltinIntegration,
    config: &crate::config::DaemonConfig,
) -> Vec<(String, PathBuf)> {
    use BuiltinIntegration::*;
    let data = &config.daemon.data_dir;
    let local = |name: &str| (name.to_owned(), data.join(name));
    match driver {
        Energy => vec![local(crate::runtime::ENERGY_STATE_FILE)],
        Helpers => vec![local(crate::runtime::HELPERS_STATE_FILE)],
        Alarm => vec![local(crate::runtime::ALARM_STATE_FILE)],
        AdaptiveLighting => vec![local(crate::runtime::ADAPTIVE_LIGHTING_STATE_FILE)],
        Scheduler => vec![local(crate::runtime::SCHEDULER_STATE_FILE)],
        HomeKit => vec![(HOMEKIT_ENTRY.into(), config.homekit_pairing_store())],
        HomeKitController => {
            let mut files = vec![local(HOMEKIT_CONTROLLER_PAIRINGS_FILE)];
            let mut stores = BTreeSet::from([data.join(HOMEKIT_CONTROLLER_PAIRINGS_FILE)]);
            for (i, controller) in config.all_homekit_controllers().into_iter().enumerate() {
                let path = &controller.pairing_store_path;
                if stores.insert(path.clone()) {
                    files.push((format!("homekit-controller-pairings-{}.json", i + 1), path.clone()));
                }
            }
            files
        }
        Sun | Discovery | Setup | HaBridge | Hue | Lutron | Insteon | Http | Mqtt | EspHome
        | ZWave | Matter | Aladdin | Presence | Weather | Config | Backup | Diagnostics
        | Camera | Voice | Zigbee | AppleTv | Cast | Ble | PowerCalc | Health | RoomPresence
        | Nest | Federation => Vec::new(),
    }
}

/// Discovery supplies the variable names from disk on backup and from the
/// authenticated archive on restore. Neither needs the other filesystem.
fn collect_backup_bindings<'a>(
    config: &crate::config::DaemonConfig,
    names: impl IntoIterator<Item = &'a str>,
    restore_root: Option<&Path>,
) -> Vec<BackupFileBinding> {
    use crate::{access, config, managed, plugins};

    let data = &config.daemon.data_dir;
    let root = restore_root.unwrap_or(data);
    // A folder restore can relocate paths within the original data folder,
    // but must never follow an archived path outside the staging directory.
    let configured = |path: PathBuf, default: &str| {
        if restore_root.is_none() {
            return path;
        }
        let relative = path.strip_prefix(data).ok().filter(|p| {
            !p.as_os_str().is_empty()
                && p.components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
        });
        root.join(relative.unwrap_or_else(|| Path::new(default)))
    };
    let tree = configured(crate::runtime::configuration_root(config), "config");
    let mut files = Vec::new();
    let mut bind = |key: &str, live_path, required| {
        files.push(BackupFileBinding {
            archive_key: key.into(),
            live_path,
            required,
        });
    };
    bind(ROOMS_ENTRY, tree.join("rooms.toml"), false);
    bind(
        STATE_DB_ENTRY,
        configured(config.daemon.state_db.clone(), config::STATE_DB_FILE),
        true,
    );
    let vault = config.vault.as_ref().filter(|v| v.enabled);
    if let Some(vault) = vault {
        bind(
            VAULT_ENTRY,
            configured(vault.path.clone(), config::VAULT_FILE),
            true,
        );
    } else if restore_root.is_some() {
        bind(VAULT_ENTRY, root.join(config::VAULT_FILE), false);
    }
    let needs_key = vault.is_some_and(|v| v.passphrase.as_deref().is_none_or(|s| s.trim().is_empty()));
    bind(
        access::VAULT_KEY_FILE,
        configured(access::vault_key_file(config), access::VAULT_KEY_FILE),
        needs_key,
    );
    let token = access::access_token_file(config).unwrap_or_else(|| data.join(access::ACCESS_TOKEN_FILE));
    bind(
        access::ACCESS_TOKEN_FILE,
        configured(token, access::ACCESS_TOKEN_FILE),
        false,
    );
    bind("config-home.toml", tree.join("home.toml"), false);

    let mut numbered = BTreeSet::new();
    for driver in BuiltinIntegration::ALL {
        for (key, path) in driver.backup_files(config) {
            let fallback = if key == HOMEKIT_ENTRY { config::HOMEKIT_PAIRINGS_FILE } else { &key };
            bind(&key, configured(path, fallback), false);
            if *driver == BuiltinIntegration::HomeKitController {
                numbered.insert(key);
            }
        }
    }
    for key in names {
        let id = |prefix: &str, suffix: &str| {
            key.strip_prefix(prefix)?
                .strip_suffix(suffix)
                .filter(|id| managed::valid_id(id))
        };
        if key.strip_prefix("homekit-controller-pairings-")
            .and_then(|tail| tail.strip_suffix(".json"))
            .is_some_and(|n| n.parse::<usize>().is_ok())
            && !numbered.contains(key)
        {
            // Some older archives have no daemon document to name the controller store.
            bind(key, root.join(key), false);
        } else if let Some(file) = key
            .strip_prefix("config-flow-")
            .filter(|s| validate_entry_name(s).is_ok())
        {
            bind(key, tree.join("flows").join(file), false);
        } else if let Some(id) = id("integration-", ".toml") {
            bind(key, managed::managed_file(root, id), true);
        } else if let Some(id) = id("plugin-state-", ".json") {
            bind(key, plugins::state_file(root, id), true);
        } else if let Some(id) = id("plugin-settings-", ".json") {
            bind(
                key,
                root.join(plugins::SETTINGS_DIR).join(format!("{id}.json")),
                true,
            );
        } else {
            for file in [
                wrath_plugin_host::package::MANIFEST_FILE,
                wrath_plugin_host::package::CODEC_FILE,
            ] {
                if let Some(id) = id("plugin-", &format!("-{file}")) {
                    bind(key, root.join(plugins::PLUGINS_DIR).join(id).join(file), true);
                }
            }
        }
    }
    files
}

/// The files a backup of the hub described by `config` takes, beyond its configuration file.
pub fn hub_backup_sources(config: &crate::config::DaemonConfig) -> HubBackupSources {
    let data = &config.daemon.data_dir;
    let mut sources = HubBackupSources::default();
    let merged = crate::managed::merge_managed(config);
    let registry = crate::driver::IntegrationRegistry::configured(&merged.config);
    for id in merged.config.integrations.keys() {
        if registry.get(id).is_none() && crate::managed::valid_id(id) {
            sources.missing.push((
                format!("the integration {id}"),
                data.join(crate::plugins::PLUGINS_DIR).join(id),
            ));
        }
    }

    // Retain both packages awaiting setup and settings awaiting migration.
    let mut discovered: BTreeMap<_, _> = registry.backup_files(config).collect();
    for (id, _) in crate::managed::read_files(data) {
        discovered.insert(
            format!("integration-{id}.toml"),
            crate::managed::managed_file(data, &id),
        );
    }
    for (id, path) in crate::managed::legacy_files(data) {
        discovered.insert(format!("plugin-settings-{id}.json"), path);
    }
    if let Ok(entries) = std::fs::read_dir(crate::runtime::configuration_root(config).join("flows")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(file) = path.file_name().and_then(|name| name.to_str()) {
                let key = format!("config-flow-{file}");
                if path.is_file() && validate_entry_name(&key).is_ok() {
                    discovered.insert(key, path);
                }
            }
        }
    }
    let bindings = collect_backup_bindings(config, discovered.keys().map(String::as_str), None);
    for BackupFileBinding {
        archive_key,
        live_path,
        required,
    } in bindings
    {
        if discovered
            .get(&archive_key)
            .is_some_and(|path| path == &live_path)
        {
            discovered.remove(&archive_key);
        }
        if !live_path.exists() {
            if required {
                let what = match archive_key.as_str() {
                    STATE_DB_ENTRY => "the state database (devices, routines, scenes and access tokens)",
                    VAULT_ENTRY => "the vault",
                    crate::access::VAULT_KEY_FILE => "the vault key",
                    other => other,
                };
                sources.missing.push((what.into(), live_path));
            }
            continue;
        }
        match archive_key.as_str() {
            ROOMS_ENTRY => sources.rooms_path = Some(live_path),
            STATE_DB_ENTRY => sources.state_db_path = Some(live_path),
            VAULT_ENTRY => sources.vault_path = Some(live_path),
            HOMEKIT_ENTRY => sources.homekit_pairing_path = Some(live_path),
            _ => sources.extra_files.push((archive_key, live_path)),
        }
    }
    // Refuse a new driver file unless its key resolves back to the same path.
    sources.missing.extend(discovered);
    sources
}

/// Files the hub described by `config` writes that a backup leaves out on purpose, each with
/// the reason: [`LEFT_OUT_OF_BACKUPS`] in the data folder, and the activity history and backup
/// folder wherever the configuration puts them.
pub fn hub_left_out(config: &crate::config::DaemonConfig) -> Vec<(PathBuf, &'static str)> {
    let data_dir = &config.daemon.data_dir;
    let mut left_out: Vec<(PathBuf, &'static str)> =
        LEFT_OUT_OF_BACKUPS.iter().map(|(name, reason)| (data_dir.join(name), *reason)).collect();
    let reason_of = |name: &str| {
        LEFT_OUT_OF_BACKUPS
            .iter()
            .find(|(left, _)| *left == name)
            .map_or("", |(_, reason)| *reason)
    };
    if let Some(path) = config.recorder.as_ref().and_then(|section| section.db_path.clone()) {
        left_out.push((path, reason_of("recorder.db")));
    }
    if let Some(dir) = config.backup.as_ref().and_then(|section| section.archive_dir.clone()) {
        left_out.push((dir.join(""), reason_of("backups/")));
    }
    let config_root = crate::runtime::configuration_root(config);
    left_out.push((config_root.join("history").join(""), reason_of("config/history/")));
    left_out.push((config_root.join(".lock"), reason_of("config/.lock")));
    left_out
}

/// Names of what is already in `dir`, sorted; empty when `dir` is empty or does not exist.
pub fn restore_target_contents(dir: &Path) -> std::io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        let mut name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            name.push('/');
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

/// The refusal for a restore into a folder that already has files in it.
pub fn restore_target_not_empty(dir: &Path, present: &[String]) -> String {
    const SHOWN: usize = 10;
    let mut listed = present.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if present.len() > SHOWN {
        listed.push_str(&format!(" and {} more", present.len() - SHOWN));
    }
    format!(
        "{} is not empty, so nothing was restored. It has: {listed}. Fix: choose an empty or \
         new folder with --target-dir, or add --replace to write the backup's files over these",
        dir.display()
    )
}

/// Inputs to [`create_encrypted_backup`].
///
/// Every path is optional except the Flow definitions: absent paths are simply
/// excluded from the archive. `extra_key_files` pairs a safe file name with the
/// source path so restored copies keep a stable, non-traversable identity.
#[derive(Debug, Clone)]
pub struct BackupCreateRequest {
    /// Configuration document to include.
    pub config_path: Option<PathBuf>,
    /// The home's rooms (`rooms.toml` in the configuration tree) to include.
    pub rooms_path: Option<PathBuf>,
    /// SQLite state database to snapshot.
    pub state_db_path: Option<PathBuf>,
    /// Active Flow definitions to include.
    pub active_flows: Vec<FlowSpec>,
    /// Sealed Vault file to include.
    pub vault_path: Option<PathBuf>,
    /// HomeKit pairing store to include.
    pub homekit_pairing_path: Option<PathBuf>,
    /// Additional key files, paired with the safe name they restore under.
    pub extra_key_files: Vec<(String, PathBuf)>,
    /// Argon2id cost parameters used to derive the archive key.
    pub kdf_params: BackupKdfParams,
}

/// Authenticated inventory of the archive contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    /// Bundle format version.
    pub version: u32,
    /// Creation timestamp, also authenticated in the archive header.
    pub created_at: DateTime<Utc>,
    /// Whether a configuration document is bundled.
    pub has_config: bool,
    /// Whether the home's rooms (`rooms.toml`) are bundled. Older backups have none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_rooms: bool,
    /// Whether a state database snapshot is bundled.
    pub has_state_db: bool,
    /// Number of bundled Flow definitions.
    pub flow_count: usize,
    /// Number of scenes the state database snapshot keeps. Older backups do not say.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub scene_count: usize,
    /// Number of access tokens (not taken away) the state database snapshot keeps. Older
    /// backups do not say.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub access_count: usize,
    /// Whether the sealed Vault file is bundled.
    pub has_vault: bool,
    /// Whether the HomeKit pairing store is bundled.
    pub has_homekit_pairings: bool,
    /// Safe names of bundled extra key files.
    pub extra_key_files: Vec<String>,
    /// Hex SHA-256 of every bundled blob, keyed by entry name.
    pub entries_sha256: BTreeMap<String, String>,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// What a backup keeps, in a person's words: "configuration, rooms, devices, 10 routines,
/// 1 scene, 2 access tokens, vault".
pub fn describe_contents(manifest: &BackupManifest) -> String {
    let count = |n: usize, one: &str, many: &str| match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    };
    let mut parts = Vec::new();
    if manifest.has_config {
        parts.push("configuration".to_string());
    }
    if manifest.has_rooms {
        parts.push("rooms".to_string());
    }
    if manifest.has_state_db {
        parts.push("devices".to_string());
    }
    parts.push(count(manifest.flow_count, "routine", "routines"));
    if manifest.scene_count > 0 {
        parts.push(count(manifest.scene_count, "scene", "scenes"));
    }
    if manifest.access_count > 0 {
        parts.push(count(manifest.access_count, "access token", "access tokens"));
    }
    if manifest.has_vault {
        parts.push("vault".to_string());
    }
    if manifest.has_homekit_pairings {
        parts.push("Apple Home pairing".to_string());
    }
    // Each other file by the name it is restored under, so the list says exactly what is kept.
    parts.extend(manifest.extra_key_files.iter().cloned());
    parts.join(", ")
}

/// How many scenes and access tokens (not taken away) the state database at `path` keeps,
/// read without changing it. A database that cannot be read counts none.
fn count_kept(path: &Path) -> (usize, usize) {
    let Ok(conn) = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return (0, 0);
    };
    let count = |sql: &str| {
        conn.query_row(sql, [], |row| row.get::<_, i64>(0))
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
    };
    (
        count("SELECT count(*) FROM scenes"),
        count("SELECT count(*) FROM principals WHERE revoked = 0"),
    )
}

/// Where [`restore_encrypted_backup`] writes each bundled entry.
///
/// A target is only required when the archive actually contains that entry.
#[derive(Debug, Clone, Default)]
pub struct BackupRestoreTargets {
    /// Destination for the configuration document.
    pub config_path: Option<PathBuf>,
    /// Destination for the home's rooms (`rooms.toml`).
    pub rooms_path: Option<PathBuf>,
    /// Destination for the restored SQLite state database.
    pub state_db_path: Option<PathBuf>,
    /// Destination for the sealed Vault file.
    pub vault_path: Option<PathBuf>,
    /// Destination for the HomeKit pairing store.
    pub homekit_pairing_path: Option<PathBuf>,
    /// Directory that receives bundled extra key files.
    pub extra_keys_dir: Option<PathBuf>,
}

/// Outcome of a successful restore.
#[derive(Debug, Clone)]
pub struct BackupRestoreReport {
    /// Authenticated manifest from the archive.
    pub manifest: BackupManifest,
    /// Files that were written.
    pub restored_files: Vec<PathBuf>,
    /// Flow definitions contained in the archive.
    pub restored_flows: Vec<FlowSpec>,
    /// What earlier interrupted restores of the same folder had left beside it, removed.
    pub removed_leftovers: Vec<PathBuf>,
}

/// Authenticated archive header. Serialized once and bound into the AEAD AAD.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveHeader {
    version: u32,
    kdf: String,
    kdf_params: BackupKdfParams,
    salt_b64: String,
    nonce_b64: String,
    created_at: DateTime<Utc>,
}

/// Decrypted archive payload.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupBundle {
    manifest: BackupManifest,
    config_toml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rooms_toml: Option<String>,
    state_db_b64: Option<String>,
    active_flows: Vec<FlowSpec>,
    vault_b64: Option<String>,
    homekit_pairings_b64: Option<String>,
    extra_key_files: BTreeMap<String, String>,
}

/// Creates an encrypted backup archive at `output_path`.
///
/// A file already at `output_path` is never written over: the call fails with
/// [`BackupError::OutputExists`] and nothing is written. Use
/// [`create_encrypted_backup_replacing`] to replace it.
pub fn create_encrypted_backup(
    req: &BackupCreateRequest,
    passphrase: &[u8],
    output_path: &Path,
) -> Result<BackupManifest, BackupError> {
    create_backup_at(req, passphrase, output_path, false)
}

/// Creates an encrypted backup archive at `output_path`, replacing a backup already there.
///
/// The new archive is written completely to a temporary file beside it first; the old one is
/// only replaced (in one rename) once that has succeeded, so a failure leaves it as it was.
pub fn create_encrypted_backup_replacing(
    req: &BackupCreateRequest,
    passphrase: &[u8],
    output_path: &Path,
) -> Result<BackupManifest, BackupError> {
    create_backup_at(req, passphrase, output_path, true)
}

fn create_backup_at(
    req: &BackupCreateRequest,
    passphrase: &[u8],
    output_path: &Path,
    replace: bool,
) -> Result<BackupManifest, BackupError> {
    // Checked first so nothing is read or derived for a backup that would be refused; checked
    // again, without a gap, when the finished archive is put in place.
    match std::fs::metadata(output_path) {
        Ok(meta) if meta.is_dir() => return Err(BackupError::IsAFolder(output_path.to_path_buf())),
        _ if !replace && std::fs::symlink_metadata(output_path).is_ok() => {
            return Err(BackupError::OutputExists(output_path.to_path_buf()))
        }
        _ => {}
    }
    check_passphrase(passphrase)?;
    req.kdf_params.validate()?;

    let mut budget = MAX_SOURCE_BYTES;
    let mut entries_sha256: BTreeMap<String, String> = BTreeMap::new();

    let config_toml = match &req.config_path {
        Some(path) => {
            let bytes = read_entry(path, &mut budget)?;
            let text = String::from_utf8(bytes).map_err(|_| BackupError::InvalidUtf8 {
                entry: CONFIG_ENTRY.to_string(),
            })?;
            entries_sha256.insert(CONFIG_ENTRY.to_string(), sha256_hex(text.as_bytes()));
            Some(text)
        }
        None => None,
    };

    let rooms_toml = match &req.rooms_path {
        Some(path) => {
            let bytes = read_entry(path, &mut budget)?;
            let text = String::from_utf8(bytes).map_err(|_| BackupError::InvalidUtf8 {
                entry: ROOMS_ENTRY.to_string(),
            })?;
            entries_sha256.insert(ROOMS_ENTRY.to_string(), sha256_hex(text.as_bytes()));
            Some(text)
        }
        None => None,
    };

    let (scene_count, access_count) = req.state_db_path.as_deref().map(count_kept).unwrap_or_default();
    let state_db_bytes = match &req.state_db_path {
        Some(path) => {
            let bytes = snapshot_sqlite(path)?;
            if bytes.len() > budget {
                return Err(BackupError::InvalidArchive(
                    "state database snapshot exceeds the backup size budget".to_string(),
                ));
            }
            budget -= bytes.len();
            entries_sha256.insert(STATE_DB_ENTRY.to_string(), sha256_hex(&bytes));
            Some(bytes)
        }
        None => None,
    };

    let flows_json = serde_json::to_vec(&req.active_flows)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;
    if flows_json.len() > budget {
        return Err(BackupError::InvalidArchive(
            "Flow definitions exceed the backup size budget".to_string(),
        ));
    }
    budget -= flows_json.len();
    entries_sha256.insert(FLOWS_ENTRY.to_string(), sha256_hex(&flows_json));

    let vault_bytes = read_optional_entry(
        &req.vault_path,
        VAULT_ENTRY,
        &mut budget,
        &mut entries_sha256,
    )?;
    let homekit_bytes = read_optional_entry(
        &req.homekit_pairing_path,
        HOMEKIT_ENTRY,
        &mut budget,
        &mut entries_sha256,
    )?;

    let mut extra_keys: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (name, path) in &req.extra_key_files {
        validate_entry_name(name)?;
        if extra_keys.contains_key(name) {
            return Err(BackupError::InvalidEntryName(format!(
                "duplicate extra key file name '{name}'"
            )));
        }
        let entry = format!("{EXTRA_KEY_PREFIX}{name}");
        let bytes = read_entry(path, &mut budget)?;
        entries_sha256.insert(entry, sha256_hex(&bytes));
        extra_keys.insert(name.clone(), bytes);
    }

    let created_at = Utc::now();
    let manifest = BackupManifest {
        version: BACKUP_ARCHIVE_VERSION,
        created_at,
        has_config: config_toml.is_some(),
        has_rooms: rooms_toml.is_some(),
        has_state_db: state_db_bytes.is_some(),
        flow_count: req.active_flows.len(),
        scene_count,
        access_count,
        has_vault: vault_bytes.is_some(),
        has_homekit_pairings: homekit_bytes.is_some(),
        extra_key_files: extra_keys.keys().cloned().collect(),
        entries_sha256,
    };

    let bundle = BackupBundle {
        manifest: manifest.clone(),
        config_toml,
        rooms_toml,
        state_db_b64: state_db_bytes.as_deref().map(|bytes| BASE64.encode(bytes)),
        active_flows: req.active_flows.clone(),
        vault_b64: vault_bytes.as_deref().map(|bytes| BASE64.encode(bytes)),
        homekit_pairings_b64: homekit_bytes.as_deref().map(|bytes| BASE64.encode(bytes)),
        extra_key_files: extra_keys
            .iter()
            .map(|(name, bytes)| (name.clone(), BASE64.encode(bytes)))
            .collect(),
    };

    let plaintext = Zeroizing::new(
        serde_json::to_vec(&bundle).map_err(|e| BackupError::Serialization(e.to_string()))?,
    );
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(BackupError::InvalidArchive(format!(
            "backup payload exceeds {MAX_PLAINTEXT_BYTES} bytes"
        )));
    }

    let salt = random_bytes::<SALT_LEN>()?;
    let nonce = random_bytes::<NONCE_LEN>()?;

    let header = ArchiveHeader {
        version: BACKUP_ARCHIVE_VERSION,
        kdf: BACKUP_KDF_ARGON2ID.to_string(),
        kdf_params: req.kdf_params,
        salt_b64: BASE64.encode(salt),
        nonce_b64: BASE64.encode(nonce),
        created_at,
    };
    let header_json =
        serde_json::to_vec(&header).map_err(|e| BackupError::Serialization(e.to_string()))?;
    if header_json.len() > MAX_HEADER_BYTES {
        return Err(BackupError::InvalidArchive(format!(
            "backup header exceeds {MAX_HEADER_BYTES} bytes"
        )));
    }
    let header_len = u32::try_from(header_json.len())
        .map_err(|_| BackupError::InvalidArchive("backup header is too large".to_string()))?;

    let aad = build_aad(header_len, &header_json);
    let key = derive_key(passphrase, &salt, req.kdf_params)?;
    let cipher = new_cipher(&key)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| BackupError::Crypto(format!("backup encryption failed: {e}")))?;

    let archive_len = BACKUP_ARCHIVE_MAGIC
        .len()
        .saturating_add(4)
        .saturating_add(header_json.len())
        .saturating_add(ciphertext.len());
    if archive_len > MAX_ARCHIVE_BYTES {
        return Err(BackupError::InvalidArchive(format!(
            "backup archive exceeds {MAX_ARCHIVE_BYTES} bytes"
        )));
    }

    let mut archive = Vec::with_capacity(archive_len);
    archive.extend_from_slice(BACKUP_ARCHIVE_MAGIC);
    archive.extend_from_slice(&header_len.to_be_bytes());
    archive.extend_from_slice(&header_json);
    archive.extend_from_slice(&ciphertext);

    if replace {
        write_atomic_private(output_path, &archive)?;
    } else {
        write_new_private(output_path, &archive)?;
    }
    Ok(manifest)
}

/// A decrypted archive whose every entry matched its authenticated checksum.
struct OpenedArchive {
    bundle: BackupBundle,
    state_db_bytes: Option<Zeroizing<Vec<u8>>>,
    vault_bytes: Option<Zeroizing<Vec<u8>>>,
    homekit_bytes: Option<Zeroizing<Vec<u8>>>,
    extra_key_files: Vec<(String, Zeroizing<Vec<u8>>)>,
}

/// Decrypts and fully checks an archive without writing anything.
///
/// Verifies the AEAD tag, the manifest against the bundled entries, every SHA-256 and
/// every bundled Flow, exactly as a restore would before touching the filesystem.
pub fn verify_encrypted_backup(
    archive_path: &Path,
    passphrase: &[u8],
) -> Result<BackupManifest, BackupError> {
    open_archive(archive_path, passphrase).map(|opened| opened.bundle.manifest)
}

fn open_archive(archive_path: &Path, passphrase: &[u8]) -> Result<OpenedArchive, BackupError> {
    check_passphrase(passphrase)?;

    let archive = read_bounded(archive_path, MAX_ARCHIVE_BYTES)?;
    if archive.len() < BACKUP_ARCHIVE_MAGIC.len() + 4 {
        return Err(BackupError::InvalidArchive(
            "archive is shorter than the fixed header".to_string(),
        ));
    }
    if &archive[..BACKUP_ARCHIVE_MAGIC.len()] != BACKUP_ARCHIVE_MAGIC {
        return Err(BackupError::InvalidArchive(
            "archive magic does not match".to_string(),
        ));
    }

    let len_offset = BACKUP_ARCHIVE_MAGIC.len();
    let mut header_len_bytes = [0u8; 4];
    header_len_bytes.copy_from_slice(&archive[len_offset..len_offset + 4]);
    let header_len = u32::from_be_bytes(header_len_bytes) as usize;
    if header_len == 0 || header_len > MAX_HEADER_BYTES {
        return Err(BackupError::InvalidArchive(format!(
            "header length {header_len} is out of bounds"
        )));
    }
    let header_start = len_offset + 4;
    let header_end = header_start
        .checked_add(header_len)
        .ok_or_else(|| BackupError::InvalidArchive("header length overflow".to_string()))?;
    if header_end >= archive.len() {
        return Err(BackupError::InvalidArchive(
            "archive is truncated inside the header".to_string(),
        ));
    }

    let header: ArchiveHeader = serde_json::from_slice(&archive[header_start..header_end])
        .map_err(|e| BackupError::InvalidArchive(format!("corrupt archive header: {e}")))?;
    if header.version != BACKUP_ARCHIVE_VERSION {
        return Err(BackupError::UnsupportedVersion(header.version));
    }
    if header.kdf != BACKUP_KDF_ARGON2ID {
        return Err(BackupError::InvalidArchive(format!(
            "unsupported KDF '{}'",
            header.kdf
        )));
    }
    header.kdf_params.validate()?;

    let salt = decode_fixed(&header.salt_b64, SALT_LEN, "salt")?;
    let nonce = decode_fixed(&header.nonce_b64, NONCE_LEN, "nonce")?;

    let ciphertext = &archive[header_end..];
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(BackupError::InvalidArchive(
            "archive ciphertext is too short".to_string(),
        ));
    }
    if ciphertext.len() > MAX_PLAINTEXT_BYTES + AEAD_TAG_LEN {
        return Err(BackupError::InvalidArchive(format!(
            "archive ciphertext exceeds {MAX_PLAINTEXT_BYTES} bytes of payload"
        )));
    }

    let aad = build_aad(header_len as u32, &archive[header_start..header_end]);
    let key = derive_key(passphrase, &salt, header.kdf_params)?;
    let cipher = new_cipher(&key)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| BackupError::AuthenticationFailed)?,
    );
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(BackupError::InvalidArchive(
            "decrypted payload is too large".to_string(),
        ));
    }

    let bundle: BackupBundle = serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| BackupError::InvalidArchive(format!("corrupt backup payload: {e}")))?;
    let manifest = &bundle.manifest;

    if manifest.version != BACKUP_ARCHIVE_VERSION {
        return Err(BackupError::UnsupportedVersion(manifest.version));
    }
    if manifest.created_at != header.created_at {
        return Err(BackupError::InvalidArchive(
            "manifest timestamp does not match the authenticated header".to_string(),
        ));
    }
    if manifest.has_config != bundle.config_toml.is_some()
        || manifest.has_rooms != bundle.rooms_toml.is_some()
        || manifest.has_state_db != bundle.state_db_b64.is_some()
        || manifest.has_vault != bundle.vault_b64.is_some()
        || manifest.has_homekit_pairings != bundle.homekit_pairings_b64.is_some()
        || manifest.flow_count != bundle.active_flows.len()
    {
        return Err(BackupError::InvalidArchive(
            "manifest flags do not match the bundled entries".to_string(),
        ));
    }

    // Decode everything and recompute the authenticated checksums before any
    // filesystem side effect.
    let mut computed: BTreeMap<String, String> = BTreeMap::new();
    if let Some(text) = &bundle.config_toml {
        computed.insert(CONFIG_ENTRY.to_string(), sha256_hex(text.as_bytes()));
    }
    if let Some(text) = &bundle.rooms_toml {
        computed.insert(ROOMS_ENTRY.to_string(), sha256_hex(text.as_bytes()));
    }

    let state_db_bytes = match &bundle.state_db_b64 {
        Some(encoded) => {
            let bytes = Zeroizing::new(decode_blob(STATE_DB_ENTRY, encoded)?);
            computed.insert(STATE_DB_ENTRY.to_string(), sha256_hex(&bytes));
            Some(bytes)
        }
        None => None,
    };

    let flows_json = serde_json::to_vec(&bundle.active_flows)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;
    computed.insert(FLOWS_ENTRY.to_string(), sha256_hex(&flows_json));

    let vault_bytes = decode_optional_blob(VAULT_ENTRY, &bundle.vault_b64, &mut computed)?
        .map(Zeroizing::new);
    let homekit_bytes =
        decode_optional_blob(HOMEKIT_ENTRY, &bundle.homekit_pairings_b64, &mut computed)?
            .map(Zeroizing::new);

    let mut extra_key_files: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    for (name, encoded) in &bundle.extra_key_files {
        validate_entry_name(name)?;
        let entry = format!("{EXTRA_KEY_PREFIX}{name}");
        let bytes = Zeroizing::new(decode_blob(&entry, encoded)?);
        computed.insert(entry, sha256_hex(&bytes));
        extra_key_files.push((name.clone(), bytes));
    }

    verify_entry_checksums(manifest, &computed)?;

    for flow in &bundle.active_flows {
        flow.validate().map_err(|reason| {
            BackupError::InvalidArchive(format!("bundled flow '{}' is invalid: {reason}", flow.id))
        })?;
    }

    Ok(OpenedArchive {
        bundle,
        state_db_bytes,
        vault_bytes,
        homekit_bytes,
        extra_key_files,
    })
}

/// Restores an encrypted backup archive into `targets`.
///
/// The AEAD tag is verified first, then every bundled blob's SHA-256 is checked
/// against the authenticated manifest, and only then are files written (each
/// atomically, with mode `0600` on Unix).
pub fn restore_encrypted_backup(
    archive_path: &Path,
    passphrase: &[u8],
    targets: &BackupRestoreTargets,
) -> Result<BackupRestoreReport, BackupError> {
    let opened = open_archive(archive_path, passphrase)?;
    write_restored(opened, targets, None).map(|(report, _)| report)
}

/// Resolve and preflight the complete write plan before replacing any files.
/// The explicit-target API unpacks extra keys verbatim; only a folder restore
/// has a staging root in which to recreate the hub's directory layout.
fn write_restored(
    opened: OpenedArchive,
    targets: &BackupRestoreTargets,
    staging: Option<&Path>,
) -> Result<(BackupRestoreReport, Vec<(PathBuf, String)>), BackupError> {
    let OpenedArchive {
        bundle,
        state_db_bytes,
        vault_bytes,
        homekit_bytes,
        extra_key_files,
    } = opened;

    let mut live = BTreeMap::new();
    if let Some(root) = staging {
        // Read only the layout. Never expand secrets from the restoring machine.
        // An archive without a usable daemon document still has the default layout.
        let config = bundle
            .config_toml
            .as_deref()
            .and_then(|text| {
                crate::config::DaemonConfig::parse_unvalidated(text, |name| Some(format!("${{{name}}}")), None).ok()
            })
            .unwrap_or_default();
        let names = extra_key_files.iter().map(|(name, _)| name.as_str());
        for binding in collect_backup_bindings(&config, names, Some(root)) {
            live.insert(binding.archive_key, binding.live_path);
        }
    }

    let mut plan = Vec::new();
    for (key, target, contents) in [
        (
            CONFIG_ENTRY,
            &targets.config_path,
            bundle.config_toml.as_ref().map(|s| s.as_bytes()),
        ),
        (
            ROOMS_ENTRY,
            &targets.rooms_path,
            bundle.rooms_toml.as_ref().map(|s| s.as_bytes()),
        ),
        (
            STATE_DB_ENTRY,
            &targets.state_db_path,
            state_db_bytes.as_ref().map(|b| b.as_slice()),
        ),
        (
            VAULT_ENTRY,
            &targets.vault_path,
            vault_bytes.as_ref().map(|b| b.as_slice()),
        ),
        (
            HOMEKIT_ENTRY,
            &targets.homekit_pairing_path,
            homekit_bytes.as_ref().map(|b| b.as_slice()),
        ),
    ] {
        if let Some(bytes) = contents {
            let path = live
                .remove(key)
                .or_else(|| target.clone())
                .ok_or_else(|| BackupError::MissingTarget(key.into()))?;
            if staging.is_none() {
                ensure_safe_target(&path)?;
            }
            plan.push((key, path, bytes));
        }
    }
    for (key, bytes) in &extra_key_files {
        let dir = targets
            .extra_keys_dir
            .as_ref()
            .ok_or_else(|| BackupError::MissingTarget(EXTRA_KEY_PREFIX.into()))?;
        if let Some(path) = live.remove(key) {
            plan.push((key.as_str(), path, bytes.as_slice()));
            // Older restore instructions take the vault key from keys/vault.key.
            if key != crate::access::VAULT_KEY_FILE {
                continue;
            }
        }
        plan.push((key.as_str(), dir.join(key), bytes.as_slice()));
    }

    let mut destinations = BTreeSet::new();
    for (key, path, _) in &plan {
        if !destinations.insert(path) {
            return Err(BackupError::InvalidArchive(format!(
                "duplicate restore target for {key}"
            )));
        }
        if let Some(root) = staging {
            if let Ok(relative) = path.strip_prefix(root) {
                // Check every component: an old home may contain symlinks even
                // several levels above a flow, plugin or pairing store.
                let mut dir = root.to_path_buf();
                for part in relative.parent().into_iter().flat_map(Path::components) {
                    let std::path::Component::Normal(name) = part else {
                        return Err(BackupError::InvalidArchive(format!(
                            "invalid restore path for {key}"
                        )));
                    };
                    dir.push(name);
                    prepare_directory(&dir)?;
                }
            }
        } else if let Some(dir) = &targets.extra_keys_dir {
            if path.parent() == Some(dir) {
                if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                    prepare_directory(parent)?;
                }
                prepare_directory(dir)?;
            }
        }
        ensure_safe_target(path)?;
    }

    // A previous restore may have left a second, now stale access token.
    // Remove it only inside staging, after checking the keys directory itself.
    if let (Some(root), Some(dir)) = (staging, &targets.extra_keys_dir) {
        let old = dir.join(crate::access::ACCESS_TOKEN_FILE);
        if dir.starts_with(root)
            && !destinations.contains(&old)
            && bundle
                .extra_key_files
                .contains_key(crate::access::ACCESS_TOKEN_FILE)
            && std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir())
            && std::fs::symlink_metadata(&old).is_ok_and(|meta| meta.is_file())
        {
            std::fs::remove_file(&old).map_err(|e| io_error(&old, e))?;
        }
    }

    let mut written = Vec::new();
    for (key, path, bytes) in plan {
        if key == STATE_DB_ENTRY {
            remove_sqlite_sidecars(&path)?;
        }
        write_atomic_private(&path, bytes)?;
        if key == STATE_DB_ENTRY {
            remove_sqlite_sidecars(&path)?;
        }
        written.push((path, sha256_hex(bytes)));
    }
    Ok((
        BackupRestoreReport {
            manifest: bundle.manifest,
            restored_files: written.iter().map(|(path, _)| path.clone()).collect(),
            restored_flows: bundle.active_flows,
            removed_leftovers: Vec::new(),
        },
        written,
    ))
}

/// Restores an encrypted backup into the folder `target_dir` as one change.
///
/// The archive is opened and checked first, so a wrong passphrase or a damaged file changes
/// nothing, not even creating the folder. The restored home is then built in a new folder beside
/// the target: a copy of what the target holds (so files of the person's that the backup does
/// not hold are kept), with the backup's files written over it. Every written file is read back
/// and compared with the backup. Only then is the old folder moved aside and the new one put in
/// its place; the old folder is removed once that is done, and put back if the swap fails. A
/// restore therefore either completes or leaves the target exactly as it was.
///
/// `config_out` is where the configuration goes (default `<target_dir>/wrath.toml`); outside
/// the target folder it is written beside its final place first and moved there with the swap.
pub fn restore_encrypted_backup_into_folder(
    archive_path: &Path,
    passphrase: &[u8],
    target_dir: &Path,
    config_out: Option<&Path>,
) -> Result<BackupRestoreReport, BackupError> {
    let opened = open_archive(archive_path, passphrase)?;

    let existing = match std::fs::symlink_metadata(target_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(BackupError::InvalidArchive(format!(
                "refusing to restore into symlinked directory '{}'",
                target_dir.display()
            )))
        }
        Ok(meta) if !meta.is_dir() => return Err(BackupError::NotAFolder(target_dir.to_path_buf())),
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(io_error(target_dir, e)),
    };
    let name = target_dir
        .file_name()
        .ok_or_else(|| BackupError::NotAFolder(target_dir.to_path_buf()))?
        .to_string_lossy()
        .into_owned();
    let parent = match target_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent).map_err(|e| io_error(&parent, e))?;
    // What earlier restores of this folder left when they were stopped part way.
    let removed_leftovers = remove_restore_leftovers(target_dir);
    let suffix = unique_suffix();
    // Held until this restore ends, so another restore never takes its folder for a leftover.
    let _lock = RestoreLock::take(target_dir, &suffix)?;
    let staging = SetAside::new(parent.join(format!(".{name}.restoring.{suffix}")));
    let before = parent.join(format!(".{name}.before-restore.{suffix}"));
    create_private_dir(staging.path())?;
    if existing {
        copy_folder(target_dir, staging.path())?;
    }

    let staged = |path: &Path| staging.path().join(path.strip_prefix(target_dir).unwrap_or(path));
    let outside_config = config_out.filter(|path| !path.starts_with(target_dir));
    let config_temp = outside_config.map(|path| {
        let file = path.file_name().map_or_else(|| "wrath.toml".into(), |n| n.to_string_lossy().into_owned());
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        SetAside::new(dir.join(format!(".{file}.restoring.{suffix}")))
    });
    let targets = BackupRestoreTargets {
        config_path: Some(match (config_out, &config_temp) {
            (_, Some(temp)) => temp.path().to_path_buf(),
            (Some(path), None) => staged(path),
            (None, None) => staging.path().join("wrath.toml"),
        }),
        extra_keys_dir: Some(staging.path().join("keys")),
        ..BackupRestoreTargets::default()
    };
    if let Some(temp) = &config_temp {
        ensure_safe_target(outside_config.unwrap_or(temp.path()))?;
    }
    // A folder in the way is named where the person has it, in the target, never in the
    // staging folder the restore works in.
    let (mut report, written) = write_restored(opened, &targets, Some(staging.path())).map_err(|err| match err {
        BackupError::IsAFolder(path) => match path.strip_prefix(staging.path()) {
            Ok(inside) => BackupError::FolderInTheWay(target_dir.join(inside)),
            Err(_) => BackupError::FolderInTheWay(path),
        },
        other => other,
    })?;

    // Every file reads back as the backup holds it before anything is swapped.
    for (path, expected) in &written {
        let bytes = std::fs::read(path).map_err(|e| io_error(path, e))?;
        if &sha256_hex(&bytes) != expected {
            return Err(BackupError::ChecksumMismatch(path.display().to_string()));
        }
    }

    // The swap: the old folder aside, the new one in its place, the old one back if that fails.
    if existing {
        std::fs::rename(target_dir, &before).map_err(|e| io_error(target_dir, e))?;
    }
    if let Err(e) = std::fs::rename(staging.path(), target_dir) {
        if existing {
            std::fs::rename(&before, target_dir).map_err(|undo| BackupError::SwapUndone {
                old: before.clone(),
                source: undo,
            })?;
        }
        return Err(io_error(target_dir, e));
    }
    let staging_path = staging.keep();
    let config_temp_path = config_temp.as_ref().map(|temp| temp.path().to_path_buf());
    if let (Some(temp), Some(config)) = (config_temp, outside_config) {
        if let Err(e) = std::fs::rename(temp.path(), config) {
            // Put the old folder back, so nothing of the restore is left half done.
            let _ = std::fs::rename(target_dir, &staging_path);
            let _ = std::fs::remove_dir_all(&staging_path);
            if existing {
                std::fs::rename(&before, target_dir).map_err(|undo| BackupError::SwapUndone {
                    old: before.clone(),
                    source: undo,
                })?;
            }
            return Err(io_error(config, e));
        }
        temp.keep();
    }
    if existing {
        remove_old_folder(&before);
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(&parent) {
            let _ = dir.sync_all();
        }
    }

    report.removed_leftovers = removed_leftovers;
    for path in &mut report.restored_files {
        if let Ok(inside) = path.strip_prefix(&staging_path) {
            *path = target_dir.join(inside);
        } else if let (Some(temp), Some(config)) = (&config_temp_path, outside_config) {
            if path == temp {
                *path = config.to_path_buf();
            }
        }
    }
    Ok(report)
}

/// What an interrupted restore of a folder left beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreLeftover {
    /// The folder it left.
    pub path: PathBuf,
    /// How much it holds.
    pub bytes: u64,
    /// Whether the next restore removes it: a half-built new home always, an old home set
    /// aside only while the folder it came from is there (otherwise it is the only copy).
    pub removable: bool,
}

/// Which of the folders a restore makes beside its target a leftover is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftoverKind {
    /// `.<name>.restoring.<suffix>`: the new home being built.
    Building,
    /// `.<name>.before-restore.<suffix>`: the old home, set aside for the swap.
    SetAside,
}

/// Whether `suffix` is one [`unique_suffix`] makes: three numbers joined by `-`.
fn is_restore_suffix(suffix: &str) -> bool {
    let parts: Vec<&str> = suffix.split('-').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Where a restore of `target_dir` with `suffix` holds its lock.
fn restore_lock_path(target_dir: &Path, suffix: &str) -> Option<PathBuf> {
    let name = target_dir.file_name()?.to_string_lossy().into_owned();
    Some(restore_parent(target_dir).join(format!(".{name}.restoring.{suffix}.lock")))
}

fn restore_parent(target_dir: &Path) -> PathBuf {
    match target_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// A lock a running restore holds beside its target, so no other restore and no check takes
/// its folders for leftovers. Removed when the restore ends.
struct RestoreLock {
    path: PathBuf,
    _file: File,
}

impl RestoreLock {
    fn take(target_dir: &Path, suffix: &str) -> Result<Self, BackupError> {
        let path = restore_lock_path(target_dir, suffix)
            .ok_or_else(|| BackupError::NotAFolder(target_dir.to_path_buf()))?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        file.lock().map_err(|e| io_error(&path, e))?;
        Ok(Self { path, _file: file })
    }
}

impl Drop for RestoreLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether a restore that is still running holds the lock for `suffix`.
fn restore_running(target_dir: &Path, suffix: &str) -> bool {
    let Some(lock) = restore_lock_path(target_dir, suffix) else {
        return false;
    };
    match File::open(&lock) {
        Ok(file) => matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        Err(_) => false,
    }
}

fn folder_bytes(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => folder_bytes(&entry.path()),
            Ok(kind) if kind.is_file() => entry.metadata().map_or(0, |meta| meta.len()),
            _ => 0,
        })
        .sum()
}

/// What earlier restores of `target_dir` left beside it when they were stopped part way.
///
/// Only folders that are its own count: in the target's parent folder, named exactly as a
/// restore of this target names them (`.<name>.restoring.<n>-<n>-<n>` or
/// `.<name>.before-restore.<n>-<n>-<n>`), real folders rather than links, and not held by a
/// restore that is still running.
pub fn restore_leftovers(target_dir: &Path) -> Vec<RestoreLeftover> {
    let Some(name) = target_dir.file_name().map(|name| name.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let parent = restore_parent(target_dir);
    let Ok(entries) = std::fs::read_dir(&parent) else {
        return Vec::new();
    };
    let building = format!(".{name}.restoring.");
    let set_aside = format!(".{name}.before-restore.");
    let target_there = std::fs::symlink_metadata(target_dir).is_ok_and(|meta| meta.is_dir());
    let mut found: Vec<RestoreLeftover> = entries
        .flatten()
        .filter_map(|entry| {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let (kind, suffix) = match file_name.strip_prefix(&building) {
                Some(suffix) => (LeftoverKind::Building, suffix.to_owned()),
                None => (LeftoverKind::SetAside, file_name.strip_prefix(&set_aside)?.to_owned()),
            };
            let meta = std::fs::symlink_metadata(entry.path()).ok()?;
            if !is_restore_suffix(&suffix) || meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            if restore_running(target_dir, &suffix) {
                return None;
            }
            let path = entry.path();
            Some(RestoreLeftover {
                bytes: folder_bytes(&path),
                removable: kind == LeftoverKind::Building || target_there,
                path,
            })
        })
        .collect();
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// Removes what [`restore_leftovers`] finds that may be removed, returning what was removed.
pub fn remove_restore_leftovers(target_dir: &Path) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    for leftover in restore_leftovers(target_dir).into_iter().filter(|leftover| leftover.removable) {
        remove_old_folder(&leftover.path);
        if !leftover.path.exists() {
            if let Some(suffix) = leftover
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.rsplit('.').next())
            {
                if let Some(lock) = restore_lock_path(target_dir, suffix) {
                    let _ = std::fs::remove_file(lock);
                }
            }
            removed.push(leftover.path);
        }
    }
    removed
}

/// A file or folder a restore made beside its target: removed when dropped unless kept.
struct SetAside {
    path: PathBuf,
    keep: bool,
}

impl SetAside {
    fn new(path: PathBuf) -> Self {
        Self { path, keep: false }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// It has become part of the result: never remove it.
    fn keep(mut self) -> PathBuf {
        self.keep = true;
        std::mem::take(&mut self.path)
    }
}

impl Drop for SetAside {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.is_dir() => {
                let _ = std::fs::remove_dir_all(&self.path);
            }
            Ok(_) => {
                let _ = std::fs::remove_file(&self.path);
            }
            Err(_) => {}
        }
    }
}

/// Removes the old home a restore replaced, including folders its owner had made read-only.
fn remove_old_folder(dir: &Path) {
    #[cfg(unix)]
    fn open_up(dir: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    open_up(&entry.path());
                }
            }
        }
    }
    #[cfg(unix)]
    open_up(dir);
    let _ = std::fs::remove_dir_all(dir);
}

/// Creates `dir` readable and writable by its owner only.
fn create_private_dir(dir: &Path) -> Result<(), BackupError> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|e| io_error(dir, e))
}

/// Copies everything in `from` into the empty folder `to`: folders (made private), files with
/// their permissions, and links as links.
fn copy_folder(from: &Path, to: &Path) -> Result<(), BackupError> {
    for entry in std::fs::read_dir(from).map_err(|e| io_error(from, e))? {
        let entry = entry.map_err(|e| io_error(from, e))?;
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().map_err(|e| io_error(&source, e))?;
        if kind.is_symlink() {
            #[cfg(unix)]
            {
                let link = std::fs::read_link(&source).map_err(|e| io_error(&source, e))?;
                std::os::unix::fs::symlink(link, &target).map_err(|e| io_error(&target, e))?;
            }
        } else if kind.is_dir() {
            create_private_dir(&target)?;
            copy_folder(&source, &target)?;
        } else if kind.is_file() {
            std::fs::copy(&source, &target).map_err(|e| io_error(&source, e))?;
        }
    }
    Ok(())
}

fn check_passphrase(passphrase: &[u8]) -> Result<(), BackupError> {
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN {
        return Err(BackupError::PassphraseTooShort);
    }
    Ok(())
}

fn build_aad(header_len: u32, header_json: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BACKUP_ARCHIVE_MAGIC.len() + 4 + header_json.len());
    aad.extend_from_slice(BACKUP_ARCHIVE_MAGIC);
    aad.extend_from_slice(&header_len.to_be_bytes());
    aad.extend_from_slice(header_json);
    aad
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    kdf_params: BackupKdfParams,
) -> Result<Zeroizing<[u8; 32]>, BackupError> {
    let params = Params::new(
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(32),
    )
    .map_err(|e| BackupError::InvalidKdfParams(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| BackupError::Crypto(format!("Argon2id derivation failed: {e}")))?;
    Ok(key)
}

fn new_cipher(key: &[u8; 32]) -> Result<ChaCha20Poly1305, BackupError> {
    ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| BackupError::Crypto(format!("cipher init failed: {e}")))
}

fn random_bytes<const N: usize>() -> Result<[u8; N], BackupError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf)
        .map_err(|e| BackupError::Crypto(format!("OS CSPRNG failure: {e}")))?;
    Ok(buf)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn io_error(path: &Path, source: std::io::Error) -> BackupError {
    BackupError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, BackupError> {
    let metadata = std::fs::metadata(path).map_err(|e| io_error(path, e))?;
    if !metadata.is_file() {
        return Err(BackupError::InvalidArchive(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > max_bytes as u64 {
        return Err(BackupError::InvalidArchive(format!(
            "'{}' exceeds {max_bytes} bytes",
            path.display()
        )));
    }

    let mut file = File::open(path).map_err(|e| io_error(path, e))?;
    let mut buf = Vec::with_capacity(metadata.len() as usize);
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    std::io::Read::by_ref(&mut file)
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| io_error(path, e))?;
    if buf.len() > max_bytes {
        return Err(BackupError::InvalidArchive(format!(
            "'{}' exceeds {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

fn read_entry(path: &Path, budget: &mut usize) -> Result<Vec<u8>, BackupError> {
    let bytes = read_bounded(path, *budget)?;
    *budget = budget.saturating_sub(bytes.len());
    Ok(bytes)
}

fn read_optional_entry(
    source: &Option<PathBuf>,
    entry: &str,
    budget: &mut usize,
    entries: &mut BTreeMap<String, String>,
) -> Result<Option<Vec<u8>>, BackupError> {
    match source {
        Some(path) => {
            let bytes = read_entry(path, budget)?;
            entries.insert(entry.to_string(), sha256_hex(&bytes));
            Ok(Some(bytes))
        }
        None => Ok(None),
    }
}

fn decode_fixed(encoded: &str, expected_len: usize, label: &str) -> Result<Vec<u8>, BackupError> {
    let bytes = BASE64
        .decode(encoded)
        .map_err(|e| BackupError::InvalidArchive(format!("invalid {label} encoding: {e}")))?;
    if bytes.len() != expected_len {
        return Err(BackupError::InvalidArchive(format!(
            "invalid {label} length {} (expected {expected_len})",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn decode_blob(entry: &str, encoded: &str) -> Result<Vec<u8>, BackupError> {
    if encoded.len() > MAX_PLAINTEXT_BYTES {
        return Err(BackupError::InvalidArchive(format!(
            "entry '{entry}' is larger than the payload cap"
        )));
    }
    BASE64.decode(encoded).map_err(|e| {
        BackupError::InvalidArchive(format!("entry '{entry}' is not valid base64: {e}"))
    })
}

fn decode_optional_blob(
    entry: &str,
    encoded: &Option<String>,
    computed: &mut BTreeMap<String, String>,
) -> Result<Option<Vec<u8>>, BackupError> {
    match encoded {
        Some(encoded) => {
            let bytes = decode_blob(entry, encoded)?;
            computed.insert(entry.to_string(), sha256_hex(&bytes));
            Ok(Some(bytes))
        }
        None => Ok(None),
    }
}

/// Rejects file names that could escape the restore directory.
fn validate_entry_name(name: &str) -> Result<(), BackupError> {
    if name.is_empty() || name.len() > 128 {
        return Err(BackupError::InvalidEntryName(name.to_string()));
    }
    if name == "." || name == ".." {
        return Err(BackupError::InvalidEntryName(name.to_string()));
    }
    if name
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    {
        return Err(BackupError::InvalidEntryName(name.to_string()));
    }
    Ok(())
}

fn verify_entry_checksums(
    manifest: &BackupManifest,
    computed: &BTreeMap<String, String>,
) -> Result<(), BackupError> {
    let manifest_names: BTreeSet<&String> = manifest.entries_sha256.keys().collect();
    let computed_names: BTreeSet<&String> = computed.keys().collect();
    if manifest_names != computed_names {
        return Err(BackupError::InvalidArchive(
            "manifest entry list does not match the bundled payload".to_string(),
        ));
    }
    for (entry, digest) in computed {
        match manifest.entries_sha256.get(entry) {
            Some(expected) if expected == digest => {}
            Some(_) => return Err(BackupError::ChecksumMismatch(entry.clone())),
            None => {
                return Err(BackupError::InvalidArchive(format!(
                    "manifest is missing entry '{entry}'"
                )))
            }
        }
    }
    Ok(())
}

/// Snapshots a SQLite database through the online backup API.
///
/// Using SQLite's own backup rather than a byte copy guarantees a consistent
/// point-in-time image even while the daemon has the database open with a
/// write-ahead log; a raw copy of the main file could miss committed pages
/// still living in `-wal`.
fn snapshot_sqlite(path: &Path) -> Result<Vec<u8>, BackupError> {
    let source =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| {
            BackupError::InvalidArchive(format!(
                "cannot open state database '{}' for snapshot: {e}",
                path.display()
            ))
        })?;

    let temp = TempSqliteFile::new()?;
    let mut destination = Connection::open(temp.path()).map_err(|e| {
        BackupError::InvalidArchive(format!(
            "cannot open snapshot destination '{}': {e}",
            temp.path().display()
        ))
    })?;
    {
        let backup = Backup::new(&source, &mut destination).map_err(|e| {
            BackupError::InvalidArchive(format!("state database backup failed to start: {e}"))
        })?;
        backup
            .run_to_completion(256, Duration::from_millis(5), None)
            .map_err(|e| {
                BackupError::InvalidArchive(format!("state database backup failed: {e}"))
            })?;
    }
    drop(destination);
    drop(source);

    let bytes = read_bounded(temp.path(), MAX_SOURCE_BYTES)?;
    Ok(bytes)
}

/// Private temporary file used for the SQLite snapshot; removed on drop.
struct TempSqliteFile {
    path: PathBuf,
}

impl TempSqliteFile {
    fn new() -> Result<Self, BackupError> {
        let path =
            std::env::temp_dir().join(format!(".wrath-state-snapshot-{}.db", unique_suffix()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(|e| io_error(&path, e))?;
        drop(file);
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSqliteFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut raw = self.path.as_os_str().to_os_string();
            raw.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(raw));
        }
    }
}

/// Refuses to write through a symlink or over a non-regular file.
fn ensure_safe_target(path: &Path) -> Result<(), BackupError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(BackupError::InvalidArchive(format!(
                    "refusing to write restored file through symlink '{}'",
                    path.display()
                )));
            }
            if metadata.is_dir() {
                return Err(BackupError::IsAFolder(path.to_path_buf()));
            }
            if !metadata.is_file() {
                return Err(BackupError::InvalidArchive(format!(
                    "restore target '{}' is not a regular file",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(path, e)),
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            match std::fs::symlink_metadata(parent) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() {
                        return Err(BackupError::InvalidArchive(format!(
                            "refusing to restore into symlinked directory '{}'",
                            parent.display()
                        )));
                    }
                    if !metadata.is_dir() {
                        return Err(BackupError::InvalidArchive(format!(
                            "restore parent '{}' is not a directory",
                            parent.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(BackupError::InvalidArchive(format!(
                        "restore parent '{}' does not exist",
                        parent.display()
                    )))
                }
                Err(e) => return Err(io_error(parent, e)),
            }
        }
    }
    Ok(())
}

fn prepare_directory(dir: &Path) -> Result<(), BackupError> {
    match std::fs::symlink_metadata(dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(BackupError::InvalidArchive(format!(
                    "refusing to restore into symlinked directory '{}'",
                    dir.display()
                )));
            }
            if !metadata.is_dir() {
                return Err(BackupError::InvalidArchive(format!(
                    "restore target '{}' is not a directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(|e| io_error(dir, e))
        }
        Err(e) => Err(io_error(dir, e)),
    }
}

/// Writes `bytes` to `path` atomically with owner-only permissions.
fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    ensure_safe_target(path)?;

    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| BackupError::InvalidArchive("target path has no file name".to_string()))?
        .to_string_lossy()
        .into_owned();
    let temp_path = parent.join(format!(".{file_name}.tmp.{}", unique_suffix()));

    let result = write_temp_and_rename(&temp_path, path, bytes);
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result?;

    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Writes `bytes` to `path` with owner-only permissions, only when nothing is there yet.
///
/// The bytes go to a temporary file first and are then linked into place, which fails rather
/// than replace a file that appeared meanwhile.
fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    ensure_safe_target(path)?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| BackupError::InvalidArchive("target path has no file name".to_string()))?
        .to_string_lossy()
        .into_owned();
    let temp_path = parent.join(format!(".{file_name}.tmp.{}", unique_suffix()));
    let result = write_temp(&temp_path, bytes).and_then(|()| {
        std::fs::hard_link(&temp_path, path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                BackupError::OutputExists(path.to_path_buf())
            } else {
                io_error(path, e)
            }
        })
    });
    let _ = std::fs::remove_file(&temp_path);
    result?;
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn write_temp(temp_path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    // The temporary name is the hub's own: a folder it may not write in is named instead.
    let folder = match temp_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut file = options.open(temp_path).map_err(|e| io_error(folder, e))?;
    file.write_all(bytes).map_err(|e| io_error(temp_path, e))?;
    file.sync_all().map_err(|e| io_error(temp_path, e))
}

fn write_temp_and_rename(
    temp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
) -> Result<(), BackupError> {
    write_temp(temp_path, bytes)?;
    std::fs::rename(temp_path, final_path).map_err(|e| io_error(final_path, e))
}

/// Returns a process-unique token for temporary file names.
fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{}-{nanos}-{sequence}", std::process::id())
}

fn remove_sqlite_sidecars(path: &Path) -> Result<(), BackupError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut raw = path.as_os_str().to_os_string();
        raw.push(suffix);
        let sidecar = PathBuf::from(raw);
        match std::fs::remove_file(&sidecar) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(&sidecar, e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    const PASSPHRASE: &[u8] = b"correct horse battery staple";
    const ROOMS_FIXTURE: &str = "[[rooms]]\nid = \"kitchen\"\nname = \"Kitchen\"\nthing_paths = [\"/shelly/plug\"]\n";

    #[test]
    fn a_manifest_from_before_rooms_were_backed_up_still_reads() {
        let older = serde_json::json!({
            "version": BACKUP_ARCHIVE_VERSION,
            "created_at": "2026-01-01T00:00:00Z",
            "has_config": true,
            "has_state_db": false,
            "flow_count": 0,
            "has_vault": false,
            "has_homekit_pairings": false,
            "extra_key_files": [],
            "entries_sha256": {}
        });
        let manifest: BackupManifest = serde_json::from_value(older.clone()).expect("older manifest");
        assert!(!manifest.has_rooms);
        // A backup without rooms is written exactly as before, so older hubs read it too.
        assert_eq!(serde_json::to_value(&manifest).expect("serialise"), older);
    }

    fn cheap_kdf() -> BackupKdfParams {
        BackupKdfParams::new(1024, 1, 1).expect("valid cheap KDF parameters")
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wrath-backup-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn sample_flow() -> FlowSpec {
        serde_json::from_value(serde_json::json!({
            "id": "notify",
            "enabled": true,
            "trigger_route": {
                "filter": {
                    "target": { "kind": "path_glob", "value": "/zones/**" },
                    "schema": { "kind": "any" }
                }
            },
            "filter_predicates": [],
            "transform": { "kind": "identity" },
            "emit_actions": [
                {
                    "kind": "emit_fact",
                    "target_path": "/events/notify",
                    "schema": "notification@1"
                }
            ]
        }))
        .expect("sample flow")
    }

    fn make_state_db(path: &Path, marker: &str) {
        let conn = Connection::open(path).expect("open state db");
        conn.execute_batch("CREATE TABLE things (path TEXT PRIMARY KEY, label TEXT NOT NULL);")
            .expect("create schema");
        conn.execute(
            "INSERT INTO things (path, label) VALUES (?1, ?2)",
            rusqlite::params!["/zones/alpha", marker],
        )
        .expect("insert row");
    }

    fn read_marker(path: &Path) -> String {
        let conn = Connection::open(path).expect("reopen state db");
        conn.query_row(
            "SELECT label FROM things WHERE path = '/zones/alpha'",
            rusqlite::params![],
            |row| row.get::<_, String>(0),
        )
        .expect("read marker")
    }

    fn create_fixture(dir: &Path) -> (BackupCreateRequest, PathBuf) {
        let config_path = dir.join("wrath.toml");
        std::fs::write(&config_path, "[daemon]\nbus_id = \"home\"\n").expect("write config");

        let state_db = dir.join("state.db");
        make_state_db(&state_db, "from-backup");

        let vault_path = dir.join("vault.bin");
        std::fs::write(&vault_path, b"sealed-vault-bytes").expect("write vault");

        let homekit_path = dir.join("pairings.bin");
        std::fs::write(&homekit_path, b"homekit-pairing-store").expect("write homekit");

        let key_path = dir.join("lutron-client.pem");
        std::fs::write(&key_path, b"private-key-material").expect("write key");

        let rooms_path = dir.join("rooms.toml");
        std::fs::write(&rooms_path, ROOMS_FIXTURE).expect("write rooms");

        let request = BackupCreateRequest {
            config_path: Some(config_path),
            rooms_path: Some(rooms_path),
            state_db_path: Some(state_db),
            active_flows: vec![sample_flow()],
            vault_path: Some(vault_path),
            homekit_pairing_path: Some(homekit_path),
            extra_key_files: vec![("lutron-client.pem".to_string(), key_path)],
            kdf_params: cheap_kdf(),
        };
        let archive = dir.join("backup.wrathbk");
        (request, archive)
    }

    #[cfg(unix)]
    #[test]
    fn folder_restore_refuses_a_symlink_above_the_flows_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (mut request, archive) = create_fixture(dir.path());
        let file = dir.path().join("flow.json");
        std::fs::write(&file, "{}").unwrap();
        request.extra_key_files.push(("config-flow-demo.json".into(), file));
        create_encrypted_backup(&request, PASSPHRASE, &archive).unwrap();
        let home = dir.path().join("home");
        let outside = dir.path().join("outside");
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("config")).unwrap();

        let error = restore_encrypted_backup_into_folder(&archive, PASSPHRASE, &home, None).unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error}");
        assert!(!outside.join("flows").exists());
        assert!(!home.join("wrath.toml").exists());
    }

    /// A folder of its own for a restore test, named without reading the clock.
    fn restore_scratch(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wrath-restore-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn a_restore_removes_what_earlier_interrupted_restores_of_its_target_left_and_nothing_else() {
        let scratch = restore_scratch("leftovers");
        let (request, archive) = create_fixture(&scratch);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create backup");
        let home = scratch.join("home");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::write(home.join("sentinel"), b"old").expect("sentinel");

        // What killed restores of `home` left: a staging folder and an old home set aside after
        // the new one was in place.
        let staging = scratch.join(".home.restoring.40306-1796533052263855000-0");
        std::fs::create_dir_all(staging.join("keys")).expect("staging");
        std::fs::write(staging.join("state.db"), vec![0_u8; 4096]).expect("staging file");
        let set_aside = scratch.join(".home.before-restore.40306-1796533052263855000-1");
        std::fs::create_dir_all(&set_aside).expect("set aside");
        // Not its own: another folder's, a name it never makes, and a link.
        let other = scratch.join(".garden.restoring.1-2-0");
        let unlike = scratch.join(".home.restoring.mine");
        let linked_to = scratch.join("precious");
        std::fs::create_dir_all(&other).expect("other");
        std::fs::create_dir_all(&unlike).expect("unlike");
        std::fs::create_dir_all(&linked_to).expect("precious");
        std::fs::write(linked_to.join("keep"), b"keep").expect("precious file");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&linked_to, scratch.join(".home.restoring.7-7-7")).expect("link");

        let found = restore_leftovers(&home);
        assert_eq!(found.len(), 2, "{found:?}");

        let report = restore_encrypted_backup_into_folder(&archive, PASSPHRASE, &home, None).expect("restore");
        assert_eq!(report.removed_leftovers.len(), 2, "{:?}", report.removed_leftovers);
        assert!(!staging.exists() && !set_aside.exists());
        assert!(other.exists() && unlike.exists() && linked_to.join("keep").exists());
        assert!(restore_leftovers(&home).is_empty());
        assert_eq!(std::fs::read(home.join("sentinel")).expect("kept"), b"old");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn a_restore_in_progress_is_not_a_leftover() {
        let scratch = restore_scratch("in-progress");
        let home = scratch.join("home");
        std::fs::create_dir_all(&home).expect("home");
        let staging = scratch.join(".home.restoring.11-22-0");
        std::fs::create_dir_all(&staging).expect("staging");
        let lock = RestoreLock::take(&home, "11-22-0").expect("lock");
        assert!(restore_leftovers(&home).is_empty(), "held by a restore still running");
        drop(lock);
        assert_eq!(restore_leftovers(&home).len(), 1);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn an_old_home_set_aside_while_its_folder_is_missing_is_never_removed() {
        let scratch = restore_scratch("set-aside-only");
        let home = scratch.join("home");
        let set_aside = scratch.join(".home.before-restore.5-6-0");
        std::fs::create_dir_all(&set_aside).expect("set aside");
        let found = restore_leftovers(&home);
        assert_eq!(found.len(), 1);
        assert!(!found[0].removable, "it is the only copy of the old home");
        assert!(remove_restore_leftovers(&home).is_empty());
        assert!(set_aside.exists());
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn create_and_restore_round_trip() {
        let source_dir = temp_dir("roundtrip-src");
        let (request, archive) = create_fixture(&source_dir);

        let manifest =
            create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create backup");
        assert_eq!(manifest.version, BACKUP_ARCHIVE_VERSION);
        assert!(manifest.has_config);
        assert!(manifest.has_rooms);
        assert!(manifest.has_state_db);
        assert!(manifest.has_vault);
        assert!(manifest.has_homekit_pairings);
        assert_eq!(manifest.flow_count, 1);
        assert_eq!(
            manifest.extra_key_files,
            vec!["lutron-client.pem".to_string()]
        );
        assert_eq!(manifest.entries_sha256.len(), 7);

        let bytes = std::fs::read(&archive).expect("read archive");
        assert!(bytes.starts_with(BACKUP_ARCHIVE_MAGIC));

        let restore_dir = temp_dir("roundtrip-dst");
        let targets = BackupRestoreTargets {
            config_path: Some(restore_dir.join("wrath.toml")),
            rooms_path: Some(restore_dir.join("rooms.toml")),
            state_db_path: Some(restore_dir.join("state.db")),
            vault_path: Some(restore_dir.join("vault.bin")),
            homekit_pairing_path: Some(restore_dir.join("pairings.bin")),
            extra_keys_dir: Some(restore_dir.join("keys")),
        };

        let report =
            restore_encrypted_backup(&archive, PASSPHRASE, &targets).expect("restore backup");

        assert_eq!(report.manifest, manifest);
        assert_eq!(report.restored_flows.len(), 1);
        assert_eq!(report.restored_flows[0].id, "notify");
        assert_eq!(report.restored_files.len(), 6);

        assert_eq!(
            std::fs::read_to_string(restore_dir.join("wrath.toml")).expect("config"),
            "[daemon]\nbus_id = \"home\"\n"
        );
        assert_eq!(
            std::fs::read_to_string(restore_dir.join("rooms.toml")).expect("rooms"),
            ROOMS_FIXTURE
        );
        assert_eq!(read_marker(&restore_dir.join("state.db")), "from-backup");
        assert_eq!(
            std::fs::read(restore_dir.join("vault.bin"))
                .expect("vault")
                .as_slice(),
            b"sealed-vault-bytes".as_slice()
        );
        assert_eq!(
            std::fs::read(restore_dir.join("pairings.bin"))
                .expect("pairings")
                .as_slice(),
            b"homekit-pairing-store".as_slice()
        );
        assert_eq!(
            std::fs::read(restore_dir.join("keys/lutron-client.pem"))
                .expect("key")
                .as_slice(),
            b"private-key-material".as_slice()
        );

        #[cfg(unix)]
        for path in &report.restored_files {
            let mode = std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{} is not 0600", path.display());
        }

        for dir in [source_dir, restore_dir] {
            std::fs::remove_dir_all(dir).expect("clean temp dir");
        }
    }

    #[test]
    fn snapshot_captures_committed_wal_pages() {
        let dir = temp_dir("wal");
        let state_db = dir.join("state.db");

        let live = Connection::open(&state_db).expect("open state db");
        live.execute_batch("PRAGMA journal_mode=WAL;")
            .expect("enable WAL");
        live.execute_batch("CREATE TABLE things (path TEXT PRIMARY KEY, label TEXT NOT NULL);")
            .expect("create schema");
        live.execute(
            "INSERT INTO things (path, label) VALUES ('/zones/alpha', 'in-wal')",
            [],
        )
        .expect("insert row");
        assert!(state_db.with_extension("db-wal").exists());

        let request = BackupCreateRequest {
            config_path: None,
            rooms_path: None,
            state_db_path: Some(state_db.clone()),
            active_flows: Vec::new(),
            vault_path: None,
            homekit_pairing_path: None,
            extra_key_files: Vec::new(),
            kdf_params: cheap_kdf(),
        };
        let archive = dir.join("wal.wrathbk");
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create backup");

        let restore_dir = dir.join("restore");
        std::fs::create_dir_all(&restore_dir).expect("create restore dir");
        let targets = BackupRestoreTargets {
            state_db_path: Some(restore_dir.join("state.db")),
            ..BackupRestoreTargets::default()
        };
        restore_encrypted_backup(&archive, PASSPHRASE, &targets).expect("restore");
        assert_eq!(read_marker(&restore_dir.join("state.db")), "in-wal");

        drop(live);
        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn wrong_passphrase_fails() {
        let dir = temp_dir("wrong-pass");
        let (request, archive) = create_fixture(&dir);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create");

        let targets = BackupRestoreTargets {
            config_path: Some(dir.join("out.toml")),
            ..BackupRestoreTargets::default()
        };
        let err = restore_encrypted_backup(&archive, b"not-the-right-passphrase", &targets)
            .expect_err("wrong passphrase");
        assert!(matches!(err, BackupError::AuthenticationFailed));
        assert!(!dir.join("out.toml").exists());

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let dir = temp_dir("tamper-ct");
        let (request, archive) = create_fixture(&dir);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create");

        let mut bytes = std::fs::read(&archive).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&archive, &bytes).expect("rewrite");
        let targets = BackupRestoreTargets::default();
        let err = restore_encrypted_backup(&archive, PASSPHRASE, &targets)
            .expect_err("tampered ciphertext");
        assert!(matches!(err, BackupError::AuthenticationFailed));

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn tampered_header_fails() {
        let dir = temp_dir("tamper-header");
        let (request, archive) = create_fixture(&dir);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create");

        let mut bytes = std::fs::read(&archive).expect("read");
        // Flip a bit inside the JSON header: the document stays parseable but
        // no longer matches the AAD used to seal it.
        let header_start = BACKUP_ARCHIVE_MAGIC.len() + 4;
        bytes[header_start] ^= 0x01;
        std::fs::write(&archive, &bytes).expect("rewrite");

        let targets = BackupRestoreTargets::default();
        let err =
            restore_encrypted_backup(&archive, PASSPHRASE, &targets).expect_err("tampered header");
        match err {
            BackupError::AuthenticationFailed | BackupError::InvalidArchive(_) => {}
            other => panic!("unexpected error: {other}"),
        }

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn truncated_archive_fails() {
        let dir = temp_dir("truncated");
        let (request, archive) = create_fixture(&dir);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create");

        let bytes = std::fs::read(&archive).expect("read");
        std::fs::write(&archive, &bytes[..12]).expect("rewrite");

        let err = restore_encrypted_backup(&archive, PASSPHRASE, &BackupRestoreTargets::default())
            .expect_err("truncated archive");
        assert!(matches!(err, BackupError::InvalidArchive(_)));

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn rejects_short_passphrase() {
        let dir = temp_dir("short-pass");
        let (request, archive) = create_fixture(&dir);
        let err = create_encrypted_backup(&request, b"too-short", &archive)
            .expect_err("short passphrase");
        assert!(matches!(err, BackupError::PassphraseTooShort));
        assert!(!archive.exists());

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn rejects_path_traversal_in_key_names() {
        let dir = temp_dir("traversal");
        std::fs::write(dir.join("payload.bin"), b"x").expect("write payload");

        for bad in ["../escape.pem", "..", ".", "a/b.pem", "a\\b.pem", ""] {
            let request = BackupCreateRequest {
                config_path: None,
                rooms_path: None,
                state_db_path: None,
                active_flows: Vec::new(),
                vault_path: None,
                homekit_pairing_path: None,
                extra_key_files: vec![(bad.to_string(), dir.join("payload.bin"))],
                kdf_params: cheap_kdf(),
            };
            let err = create_encrypted_backup(&request, PASSPHRASE, &dir.join("out.wrathbk"))
                .expect_err("unsafe name");
            assert!(
                matches!(err, BackupError::InvalidEntryName(_)),
                "unexpected result for {bad:?}"
            );
        }

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn entry_name_validation_accepts_safe_names() {
        for good in ["key.pem", "zwave-s2.key", "a_b-c.0", "A1"] {
            validate_entry_name(good).expect("safe name");
        }
        assert!(validate_entry_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn checksum_mismatch_is_rejected() {
        let mut entries = BTreeMap::new();
        entries.insert("config/wrath.toml".to_string(), "aa".repeat(32));
        let manifest = BackupManifest {
            version: BACKUP_ARCHIVE_VERSION,
            created_at: Utc::now(),
            has_config: true,
            has_rooms: false,
            has_state_db: false,
            flow_count: 0,
            scene_count: 0,
            access_count: 0,
            has_vault: false,
            has_homekit_pairings: false,
            extra_key_files: Vec::new(),
            entries_sha256: entries,
        };

        let mut computed = BTreeMap::new();
        computed.insert("config/wrath.toml".to_string(), "bb".repeat(32));
        let err = verify_entry_checksums(&manifest, &computed).expect_err("mismatch");
        assert!(
            matches!(err, BackupError::ChecksumMismatch(entry) if entry == "config/wrath.toml")
        );

        let err = verify_entry_checksums(&manifest, &BTreeMap::new()).expect_err("missing");
        assert!(matches!(err, BackupError::InvalidArchive(_)));
    }

    #[test]
    fn rejects_invalid_kdf_parameters() {
        for (memory, iterations, parallelism) in
            [(1023, 1, 1), (1024, 0, 1), (1024, 1, 0), (600_000, 2, 1)]
        {
            let err = BackupKdfParams::new(memory, iterations, parallelism)
                .expect_err("out-of-range parameters");
            assert!(matches!(err, BackupError::InvalidKdfParams(_)));
        }
        assert!(BackupKdfParams::new(19_456, 2, 1).is_ok());
    }

    #[test]
    fn restore_requires_targets_for_bundled_entries() {
        let dir = temp_dir("missing-target");
        let (request, archive) = create_fixture(&dir);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create");

        let err = restore_encrypted_backup(&archive, PASSPHRASE, &BackupRestoreTargets::default())
            .expect_err("no targets");
        assert!(matches!(err, BackupError::MissingTarget(_)));

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_restore_through_symlink() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let (request, archive) = create_fixture(&dir);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create");

        let outside = dir.join("outside.toml");
        std::fs::write(&outside, b"do-not-touch").expect("write outside");
        let link = dir.join("config-link.toml");
        symlink(&outside, &link).expect("create symlink");

        let targets = BackupRestoreTargets {
            config_path: Some(link),
            ..BackupRestoreTargets::default()
        };
        let err =
            restore_encrypted_backup(&archive, PASSPHRASE, &targets).expect_err("symlink target");
        assert!(matches!(err, BackupError::InvalidArchive(_)));
        assert_eq!(
            std::fs::read(&outside).expect("outside").as_slice(),
            b"do-not-touch".as_slice()
        );

        std::fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn archive_respects_header_size_cap() {
        let dir = temp_dir("header-cap");
        let (request, archive) = create_fixture(&dir);
        create_encrypted_backup(&request, PASSPHRASE, &archive).expect("create");

        let mut bytes = std::fs::read(&archive).expect("read");
        bytes[8..12].copy_from_slice(&(u32::MAX).to_be_bytes());
        std::fs::write(&archive, &bytes).expect("rewrite");

        let err = restore_encrypted_backup(&archive, PASSPHRASE, &BackupRestoreTargets::default())
            .expect_err("oversized header claim");
        assert!(matches!(err, BackupError::InvalidArchive(_)));

        std::fs::remove_dir_all(dir).expect("clean");
    }
}
