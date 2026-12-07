//! A plugin as it lies on disk: a folder with `plugin.toml` and `codec.js`.
//!
//! `totem plugins test`, `totem plugins install` and the hub's loader all read a plugin through
//! [`load_plugin`], so what one accepts the others accept, and what one refuses the others
//! refuse with the same sentence. The folder and both files must be plain (no symbolic link
//! anywhere), small, and UTF-8; the manifest must derive and the codec must compile and define
//! what the manifest needs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::manifest::{Derived, PluginManifest};
use crate::psychoscript::PsychoScriptCodec;

/// The manifest's file name.
pub const MANIFEST_FILE: &str = "plugin.toml";
/// The codec's file name.
pub const CODEC_FILE: &str = "codec.js";
/// The recorded replies `totem plugins test` replays.
pub const REPLIES_FILE: &str = "tests/replies.toml";
/// The largest `plugin.toml`.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// The largest `codec.js`.
pub const MAX_CODEC_BYTES: u64 = crate::psychoscript::MAX_CODEC_BYTES as u64;
/// The largest `tests/replies.toml`.
pub const MAX_REPLIES_BYTES: u64 = 1024 * 1024;

/// Why a plugin folder cannot be used: one plain sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PluginProblem(pub String);

/// The two files of a plugin, read.
#[derive(Debug, Clone)]
pub struct PluginFiles {
    pub dir: PathBuf,
    pub manifest_text: String,
    pub codec_text: String,
    pub manifest: PluginManifest,
}

/// A plugin ready to run: its derived manifest and its compiled codec.
#[derive(Debug, Clone)]
pub struct LoadedPlugin {
    pub files: PluginFiles,
    pub derived: Derived,
    pub codec: Arc<PsychoScriptCodec>,
}

/// Checks that `path` is a plain folder, not a symbolic link.
pub fn plain_dir(path: &Path) -> Result<(), PluginProblem> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| PluginProblem(format!("there is no plugin folder at {}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(PluginProblem(format!(
            "{} is a symbolic link; a plugin folder must be a plain folder",
            path.display()
        )));
    }
    if !meta.is_dir() {
        return Err(PluginProblem(format!("{} is not a folder", path.display())));
    }
    Ok(())
}

/// Reads `dir/name` as UTF-8 text of at most `max` bytes, refusing a symbolic link.
pub fn read_plain_file(dir: &Path, name: &str, max: u64) -> Result<String, PluginProblem> {
    let path = dir.join(name);
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|_| PluginProblem(format!("the plugin has no {name}")))?;
    if meta.file_type().is_symlink() {
        return Err(PluginProblem(format!(
            "{name} is a symbolic link; a plugin's files must be plain files"
        )));
    }
    if !meta.is_file() {
        return Err(PluginProblem(format!("{name} is not a file")));
    }
    if meta.len() > max {
        return Err(PluginProblem(format!(
            "{name} is larger than {} KiB",
            max / 1024
        )));
    }
    let bytes = std::fs::read(&path)
        .map_err(|err| PluginProblem(format!("{name} could not be read: {err}")))?;
    String::from_utf8(bytes).map_err(|_| PluginProblem(format!("{name} is not UTF-8 text")))
}

/// Reads a plugin folder's two files and parses the manifest.
pub fn read_plugin(dir: &Path) -> Result<PluginFiles, PluginProblem> {
    plain_dir(dir)?;
    let manifest_text = read_plain_file(dir, MANIFEST_FILE, MAX_MANIFEST_BYTES)?;
    let codec_text = read_plain_file(dir, CODEC_FILE, MAX_CODEC_BYTES)?;
    let manifest = PluginManifest::parse(&manifest_text)
        .map_err(|e| PluginProblem(format!("{MANIFEST_FILE}: {e}")))?;
    Ok(PluginFiles {
        dir: dir.to_path_buf(),
        manifest_text,
        codec_text,
        manifest,
    })
}

/// Reads, derives and compiles the plugin in `dir`. `lan_ranges` replaces the manifest's local
/// ranges, for a test rig that reaches a fake device on loopback; nothing that loads a real
/// plugin passes it.
pub fn load_plugin(dir: &Path, lan_ranges: Option<&[&str]>) -> Result<LoadedPlugin, PluginProblem> {
    let files = read_plugin(dir)?;
    let derived = match lan_ranges {
        Some(ranges) => files.manifest.derive_with_lan_ranges(ranges),
        None => files.manifest.derive(),
    }
    .map_err(|e| PluginProblem(format!("{MANIFEST_FILE}: {e}")))?;
    let codec = PsychoScriptCodec::compile(&files.codec_text, &derived)
        .map_err(|e| PluginProblem(e.to_string()))?;
    Ok(LoadedPlugin {
        files,
        derived,
        codec: Arc::new(codec),
    })
}
