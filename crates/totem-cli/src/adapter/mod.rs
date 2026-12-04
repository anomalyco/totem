//! `totem adapter`: offline authoring, verification, capability-diff and registry-search
//! commands for Totem adapters.
//!
//! Every command here is strictly local and deterministic: it reads files from disk, runs the
//! `totem-registry` trust gates (SHA-256 digest, Ed25519 signature, WASM import allowlist,
//! Exfiltration Triangle, signed revocation kill-switch, capability diff) and prints a report.
//! Nothing in this module opens a socket, contacts a Totem server, or reads ambient
//! environment authority.
//!
//! # Hygiene rules every submodule must follow
//!
//! 1. **Fail closed.** A missing trust input (trusted keyring, revocation list) is an error,
//!    never a silent skip, unless the operator explicitly opted in with a flag that names the
//!    skipped gates in the output.
//! 2. **Sanitize before printing.** Anything derived from file contents is untrusted: render
//!    human output through [`write_line`] (which strips ANSI/control characters) and keep
//!    `--json` output pure JSON via [`write_json`].
//! 3. **Bound every read.** Use [`read_json_file`] / [`read_text_file`] / [`read_bytes`]; they
//!    refuse oversized inputs instead of allocating without limit.
//! 4. **Never write secrets to stdout.** Private key material is written only through
//!    [`write_private_json_file`] (mode `0600` on Unix) and is never echoed.

pub mod diff;
pub mod keys;
pub mod new;
pub mod search;
pub mod verify;

use std::fs;
use std::io::{Read as _, Write};
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;

use crate::cli::AdapterCommand;
use crate::format::sanitize_terminal;

/// Maximum size of a JSON metadata file (manifest, keyring, revocation list, index).
///
/// Registry metadata is small by construction; anything larger is a mistake or an attempt to
/// make the CLI allocate without bound.
pub const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum size of an adapter artifact (`.wasm` component or sandboxed process bundle).
pub const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

/// Errors returned by `totem adapter` subcommands.
#[derive(Debug, Error)]
pub enum AdapterError {
    /// A command-line argument is missing, malformed or unsafe.
    #[error("invalid argument: {0}")]
    InvalidArg(String),

    /// A file could not be read.
    #[error("failed to read '{path}': {source}")]
    Read {
        /// Path that could not be read.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// A file could not be written.
    #[error("failed to write '{path}': {source}")]
    Write {
        /// Path that could not be written.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// A file was refused because it exceeds the bounded read limit.
    #[error("refusing to read '{path}': {size} bytes exceeds the {limit} byte limit")]
    TooLarge {
        /// Offending path.
        path: String,
        /// Observed size in bytes.
        size: u64,
        /// Configured limit in bytes.
        limit: u64,
    },

    /// A JSON file could not be parsed.
    #[error("failed to parse JSON '{path}': {source}")]
    Parse {
        /// Path that could not be parsed.
        path: String,
        /// Underlying serde error.
        source: serde_json::Error,
    },

    /// A value could not be encoded as JSON.
    #[error("failed to encode JSON: {0}")]
    Encode(#[from] serde_json::Error),

    /// Writing the report failed.
    #[error("output I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A `totem-registry` trust gate rejected the input.
    #[error("registry gate failed: {0}")]
    Registry(#[from] totem_registry::RegistryError),

    /// `totem-core` rejected an adapter manifest.
    #[error("adapter manifest invalid: {0}")]
    Manifest(#[from] totem_core::ManifestError),

    /// Any other command failure with an operator-readable explanation.
    #[error("{0}")]
    Failed(String),
}

/// Non-error terminal states that map to distinct process exit codes.
///
/// Keeping these out of [`AdapterError`] lets CI distinguish "the gate said no" from "the tool
/// broke", which is exactly what a zero-human-review pipeline needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterOutcome {
    /// Every requested gate passed. Exit code `0`.
    Success,
    /// A capability escalation was detected. Exit code `2`.
    Escalation,
    /// The package is revoked by the signed kill-switch list. Exit code `3`.
    Revoked,
}

impl AdapterOutcome {
    /// Process exit code for this outcome.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Escalation => 2,
            Self::Revoked => 3,
        }
    }

    /// Operator-readable explanation used when the outcome is not [`Self::Success`].
    pub fn message(self) -> &'static str {
        match self {
            Self::Success => "ok",
            Self::Escalation => {
                "capability escalation required: this version widens the adapter's security boundary"
            }
            Self::Revoked => "package is revoked by the signed revocation list",
        }
    }
}

/// Dispatches an `totem adapter` subcommand.
pub fn run<W: Write>(
    command: &AdapterCommand,
    json: bool,
    out: &mut W,
) -> Result<AdapterOutcome, AdapterError> {
    match command {
        AdapterCommand::New(args) => new::run(args, json, out),
        AdapterCommand::Verify(args) => verify::run(args, json, out),
        AdapterCommand::Diff(args) => diff::run(args, json, out),
        AdapterCommand::Search(args) => search::run(args, json, out),
        AdapterCommand::Keygen(args) => keys::run_keygen(args, json, out),
        AdapterCommand::Sign(args) => keys::run_sign(args, json, out),
    }
}

/// Reads a bounded JSON metadata file and deserializes it.
pub fn read_json_file<T: DeserializeOwned>(path: &Path) -> Result<T, AdapterError> {
    let bytes = read_bounded(path, MAX_METADATA_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|source| AdapterError::Parse {
        path: path.display().to_string(),
        source,
    })
}

/// Reads a bounded UTF-8 text metadata file.
///
/// Bounded by [`MAX_METADATA_BYTES`] and refused for anything that is not a regular file, exactly
/// like [`read_json_file`]. Bytes that are not valid UTF-8 are reported as an I/O error of kind
/// `InvalidData` rather than silently lossily decoded.
pub fn read_text_file(path: &Path) -> Result<String, AdapterError> {
    let bytes = read_bounded(path, MAX_METADATA_BYTES)?;
    String::from_utf8(bytes).map_err(|_| AdapterError::Read {
        path: path.display().to_string(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, "not valid UTF-8 text"),
    })
}

/// Reads a bounded adapter artifact (`.wasm` component or sandboxed process bundle).
pub fn read_bytes(path: &Path) -> Result<Vec<u8>, AdapterError> {
    read_bounded(path, MAX_ARTIFACT_BYTES)
}

/// Reads at most `limit` bytes from `path`.
///
/// The file is opened **once** and every decision is taken on that same handle: the regular-file
/// check and the declared length come from `file.metadata()`, and the bytes come from
/// `file.take(limit + 1)`. Nothing is checked on a path and then re-resolved, so a file that is
/// swapped or grown between the check and the read can never be read past `limit`.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, AdapterError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|source| AdapterError::Read {
            path: path.display().to_string(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| AdapterError::Read {
        path: path.display().to_string(),
        source,
    })?;
    if !meta.is_file() {
        return Err(AdapterError::Read {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"),
        });
    }
    if meta.len() > limit {
        return Err(AdapterError::TooLarge {
            path: path.display().to_string(),
            size: meta.len(),
            limit,
        });
    }

    let mut buf = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| AdapterError::Read {
            path: path.display().to_string(),
            source,
        })?;
    if buf.len() as u64 > limit {
        return Err(AdapterError::TooLarge {
            path: path.display().to_string(),
            size: buf.len() as u64,
            limit,
        });
    }
    Ok(buf)
}

/// Writes pretty-printed JSON to `path`, creating parent directories as needed.
pub fn write_json_file<T: Serialize>(path: &Path, value: &T) -> Result<(), AdapterError> {
    let text = serde_json::to_string_pretty(value)?;
    write_text_file(path, &text)
}

/// Writes JSON to `path` with owner-only permissions (`0600` on Unix).
///
/// Used exclusively for private key material, and its contents are never echoed.
///
/// The file is created exclusively with `create_new` on **every** platform. Unlike an `exists`
/// check followed by `fs::write`, that refuses an existing path *and* a dangling symlink (which
/// `exists` reports as absent and a plain write would happily write through), and it closes the
/// gap between the check and the write, so the caller's cleanup can rely on this call having
/// created the file and nothing else. On Unix the file additionally gets mode `0600` from the
/// first byte and is never widened afterwards; on other platforms exclusive creation is the
/// guarantee this function provides.
///
/// If anything fails after the file was created it is removed again, so a partial private key
/// file never lingers to block the next `keygen` until an operator deletes it by hand.
pub fn write_private_json_file<T: Serialize>(path: &Path, value: &T) -> Result<(), AdapterError> {
    if path.exists() {
        return Err(AdapterError::InvalidArg(format!(
            "refusing to overwrite existing file '{}'",
            path.display()
        )));
    }
    let text = serde_json::to_string_pretty(value)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AdapterError::Write {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    // `create_new` is the authoritative refusal: an existing path and a dangling symlink both
    // surface here as `AlreadyExists`.
    let mut file = options.open(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::AlreadyExists {
            AdapterError::InvalidArg(format!(
                "refusing to overwrite existing file '{}'",
                path.display()
            ))
        } else {
            AdapterError::Write {
                path: path.display().to_string(),
                source,
            }
        }
    })?;

    // This call created the file exclusively, so removing it on failure can only remove this
    // call's own partial write, never a pre-existing key.
    let written = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(text.as_bytes())
    })();

    if let Err(source) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(AdapterError::Write {
            path: path.display().to_string(),
            source,
        });
    }

    Ok(())
}

/// Writes `text` to `path`, creating parent directories as needed.
pub fn write_text_file(path: &Path, text: &str) -> Result<(), AdapterError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AdapterError::Write {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    fs::write(path, text).map_err(|source| AdapterError::Write {
        path: path.display().to_string(),
        source,
    })
}

/// Writes a machine-readable JSON report to `out` (used for `--json`).
pub fn write_json<W: Write, T: Serialize>(out: &mut W, value: &T) -> Result<(), AdapterError> {
    let text = serde_json::to_string_pretty(value)?;
    writeln!(out, "{text}")?;
    Ok(())
}

/// Writes one human-readable line to `out`, stripping ANSI escapes, control characters and
/// Unicode format characters.
///
/// Every line that embeds file-derived (untrusted) text must go through this helper. Beyond
/// [`sanitize_terminal`], the bidirectional overrides and isolates (`U+202A..U+202E`,
/// `U+2066..U+2069`), the zero-width characters (`U+200B..U+200D`) and the byte-order mark
/// (`U+FEFF`) are dropped, so untrusted text cannot reorder or hide what the operator reads.
pub fn write_line<W: Write>(out: &mut W, line: &str) -> Result<(), AdapterError> {
    writeln!(out, "{}", sanitize_untrusted(line))?;
    Ok(())
}

/// The text [`write_line`] prints: [`sanitize_terminal`], then without the Unicode format
/// characters that can reorder or hide what the operator reads.
pub fn sanitize_untrusted(line: &str) -> String {
    sanitize_terminal(line)
        .chars()
        .filter(|c| !is_unicode_format_char(*c))
        .collect()
}

/// Returns `true` for the Unicode format characters that can reorder or hide terminal text.
fn is_unicode_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200B}'..='\u{200D}'
            | '\u{FEFF}'
    )
}

/// Writes one human-readable line built only from trusted, compile-time text.
pub fn write_trusted_line<W: Write>(out: &mut W, line: &str) -> Result<(), AdapterError> {
    writeln!(out, "{line}")?;
    Ok(())
}
