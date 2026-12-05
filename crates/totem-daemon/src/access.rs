//! The hub's own credentials on disk: the access token and the vault key.
//!
//! A default install needs no environment variables. When the configuration names neither
//! `daemon.root_token` nor `daemon.root_token_file`, the hub keeps its access token in
//! `<data_dir>/access-token`; when `[vault]` has no passphrase, the vault is sealed with a
//! random key kept in `<data_dir>/vault.key`. Both files are created once with mode `0600`
//! and reused on every later run, so phones and apps stay signed in across restarts.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::config::DaemonConfig;

/// File name of the persisted access token inside the data directory.
pub const ACCESS_TOKEN_FILE: &str = "access-token";

/// File name of the generated vault key inside the data directory.
pub const VAULT_KEY_FILE: &str = "vault.key";

/// Shortest token or key the hub accepts from a file.
const MIN_SECRET_LEN: usize = 32;

/// Where the access token came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    /// `daemon.root_token`, expanded from the environment or the vault.
    Configured,
    /// A token file the hub reads on every start.
    File {
        /// The token file.
        path: PathBuf,
        /// `true` when this run created it.
        created: bool,
    },
}

/// The hub's access token and where it lives.
pub struct AccessToken {
    /// The token itself. Never log it.
    pub token: Zeroizing<String>,
    /// Where it came from.
    pub source: TokenSource,
}

/// Returns the token file the hub uses, or `None` when the token is set inline.
pub fn access_token_file(config: &DaemonConfig) -> Option<PathBuf> {
    if config
        .daemon
        .root_token
        .as_deref()
        .is_some_and(|token| !token.trim().is_empty())
    {
        return None;
    }
    Some(
        config
            .daemon
            .root_token_file
            .clone()
            .unwrap_or_else(|| config.daemon.data_dir.join(ACCESS_TOKEN_FILE)),
    )
}

/// Loads the access token, creating the token file on first use.
pub fn load_or_create_access_token(config: &DaemonConfig) -> Result<AccessToken, String> {
    match access_token_file(config) {
        None => {
            let raw = config.daemon.root_token.as_deref().unwrap_or_default().trim();
            check_secret(raw).map_err(|problem| {
                format!(
                    "[daemon] root_token: {problem}. Fix: use a token of at least {MIN_SECRET_LEN} \
                     printable characters, or remove root_token and let the hub keep its own"
                )
            })?;
            Ok(AccessToken {
                token: Zeroizing::new(raw.to_string()),
                source: TokenSource::Configured,
            })
        }
        Some(path) => {
            let (token, created) = load_or_create_secret_file(&path, generate_access_token)?;
            Ok(AccessToken {
                token,
                source: TokenSource::File { path, created },
            })
        }
    }
}

/// The vault key file used when `[vault]` has no passphrase.
pub fn vault_key_file(config: &DaemonConfig) -> PathBuf {
    config.daemon.data_dir.join(VAULT_KEY_FILE)
}

/// Returns the vault passphrase: the configured one, or the generated key file.
///
/// The key file is only created when the vault file does not exist yet: a missing key for
/// an existing vault would silently produce a key that cannot open it.
pub fn vault_passphrase(config: &DaemonConfig) -> Result<Zeroizing<String>, String> {
    let section = config.vault.as_ref().ok_or_else(|| {
        "the configuration has no [vault] section. Fix: add [vault] with enabled = true".to_string()
    })?;
    if let Some(passphrase) = section
        .passphrase
        .as_deref()
        .filter(|passphrase| !passphrase.trim().is_empty())
    {
        return Ok(Zeroizing::new(passphrase.to_string()));
    }
    let key_path = vault_key_file(config);
    if !key_path.exists() && section.path.exists() {
        return Err(format!(
            "the vault at {} exists but its key file {} is missing. Fix: restore the key file \
             from a backup, or set [vault] passphrase to the passphrase that sealed it",
            section.path.display(),
            key_path.display()
        ));
    }
    load_or_create_secret_file(&key_path, generate_vault_key).map(|(key, _)| key)
}

/// Opens the vault a configuration describes with `passphrase`, proving the key first.
///
/// A key that does not open what the vault already holds is refused before anything is read
/// or written, and the refusal names where the key came from (the key file or the passphrase).
pub fn open_vault(
    config: &DaemonConfig,
    section: &crate::config::VaultSection,
    passphrase: &str,
) -> Result<totem_adapter_vault::VaultStore, String> {
    totem_adapter_vault::VaultStore::encrypted_file(section.path.clone(), passphrase.as_bytes())
        .map_err(|err| match err {
            totem_adapter_vault::VaultError::WrongKey { .. } => {
                let uses_key_file = section
                    .passphrase
                    .as_deref()
                    .is_none_or(|passphrase| passphrase.trim().is_empty());
                let source = if uses_key_file {
                    format!(
                        "the vault key in {} is not the key that sealed this vault",
                        vault_key_file(config).display()
                    )
                } else {
                    "[vault] passphrase is not the key that sealed this vault".to_string()
                };
                format!(
                    "{source} ({}). Nothing was read from it or written to it. Fix: put back the \
                     key that sealed it (restore it from a backup), then try again",
                    section.path.display()
                )
            }
            other => format!(
                "the vault at {} could not be opened: {other}",
                section.path.display()
            ),
        })
}

/// A fresh access token: `totem_root_` plus 256 random bits.
pub fn generate_access_token() -> Result<String, String> {
    Ok(format!("totem_root_{}", random_b64(32)?))
}

/// A fresh vault key: 256 random bits.
pub fn generate_vault_key() -> Result<String, String> {
    random_b64(32)
}

fn random_b64(len: usize) -> Result<String, String> {
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    getrandom::fill(bytes.as_mut_slice())
        .map_err(|err| format!("the system random number generator failed: {err}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes.as_slice()))
}

fn check_secret(value: &str) -> Result<(), String> {
    if value.len() < MIN_SECRET_LEN {
        return Err(format!(
            "it is {} characters long; at least {MIN_SECRET_LEN} are needed",
            value.len()
        ));
    }
    if value.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("it contains spaces or non-printable characters".to_string());
    }
    Ok(())
}

/// Reads a one-line secret from `path`, or creates the file with `generate` (mode `0600`).
///
/// Returns the secret and whether this call created the file.
pub fn load_or_create_secret_file(
    path: &Path,
    generate: impl FnOnce() -> Result<String, String>,
) -> Result<(Zeroizing<String>, bool), String> {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            let contents = Zeroizing::new(contents);
            let value = contents.trim();
            check_secret(value).map_err(|problem| {
                format!(
                    "{} is not usable: {problem}. Fix: delete the file and start the hub again \
                     to create a new one",
                    path.display()
                )
            })?;
            Ok((Zeroizing::new(value.to_string()), false))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let value = Zeroizing::new(generate()?);
            write_new_private_file(path, value.as_bytes())?;
            Ok((value, true))
        }
        Err(err) => Err(format!(
            "could not read {}: {}. Fix: check that the hub's user can read it",
            path.display(),
            plain_io(&err)
        )),
    }
}

/// Writes `contents` (plus a newline) to a new file only the owner can read.
pub fn write_new_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_private_dir(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|err| {
        format!(
            "could not create {}: {}. Fix: check that the hub's user can write to {}",
            path.display(),
            plain_io(&err),
            path.parent().unwrap_or(Path::new(".")).display()
        )
    })?;
    file.write_all(contents)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("could not write {}: {}", path.display(), plain_io(&err)))
}

/// Creates `path` (and parents) with mode `0700` when it does not exist yet.
pub fn create_private_dir(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(path).map_err(|err| {
        format!(
            "could not create the folder {}: {}",
            path.display(),
            plain_io(&err)
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "could not restrict the folder {}: {}",
                path.display(),
                plain_io(&err)
            )
        })?;
    }
    Ok(())
}

/// An I/O error without the `(os error N)` suffix.
pub fn plain_io(err: &std::io::Error) -> String {
    let text = err.to_string();
    let text = match text.find(" (os error") {
        Some(idx) => text[..idx].to_string(),
        None => text,
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => "unknown error".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("totem-access-{tag}-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn secret_file_is_created_once_then_reused() {
        let dir = temp_dir("reuse");
        let path = dir.join("nested").join(ACCESS_TOKEN_FILE);
        let (first, created) =
            load_or_create_secret_file(&path, generate_access_token).expect("created");
        assert!(created);
        assert!(first.starts_with("totem_root_"));
        let (second, created) = load_or_create_secret_file(&path, || {
            Err("must not generate twice".to_string())
        })
        .expect("reused");
        assert!(!created);
        assert_eq!(first.as_str(), second.as_str());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_short_token_file_is_refused_with_a_fix() {
        let dir = temp_dir("short");
        let path = dir.join(ACCESS_TOKEN_FILE);
        std::fs::write(&path, "short\n").expect("write");
        let err = load_or_create_secret_file(&path, generate_access_token)
            .expect_err("refused");
        assert!(err.contains("at least 32"), "{err}");
        assert!(err.contains("Fix:"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plain_io_drops_the_errno() {
        let err = std::io::Error::from_raw_os_error(2);
        assert_eq!(plain_io(&err), "no such file or directory");
    }

    #[test]
    fn inline_root_token_wins_over_the_default_file() {
        let mut config = DaemonConfig::default();
        assert_eq!(
            access_token_file(&config),
            Some(config.daemon.data_dir.join(ACCESS_TOKEN_FILE))
        );
        config.daemon.root_token = Some("x".repeat(40));
        assert_eq!(access_token_file(&config), None);
        let token = load_or_create_access_token(&config).expect("inline token");
        assert_eq!(token.source, TokenSource::Configured);
    }
}
