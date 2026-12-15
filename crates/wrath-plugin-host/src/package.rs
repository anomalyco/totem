//! A plain folder with `index.js` or `plugin.toml` and `codec.js`.
//!
//! `wrath plugins test`, `wrath plugins install` and the hub's loader all read a plugin through
//! [`load_plugin`], so what one accepts the others accept, and what one refuses the others
//! refuse with the same sentence. The folder and both files must be plain (no symbolic link
//! anywhere), small, and UTF-8; the manifest must derive and the codec must compile and define
//! what the manifest needs.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::manifest::{Derived, PluginManifest};
use crate::psychoscript::PsychoScriptCodec;

/// The manifest's file name.
pub const MANIFEST_FILE: &str = "plugin.toml";
/// The codec's file name.
pub const CODEC_FILE: &str = "codec.js";
/// The recorded replies `wrath plugins test` replays.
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

/// Both supported formats. A folder with a manifest keeps its original meaning.
#[derive(Debug, Clone)]
pub enum LoadedIntegration {
    Legacy(Box<LoadedPlugin>),
    Script(Box<crate::ScriptPackage>),
}

pub fn load_integration(
    dir: &Path,
    lan_ranges: Option<&[&str]>,
) -> Result<LoadedIntegration, PluginProblem> {
    plain_dir(dir)?;
    match std::fs::symlink_metadata(dir.join(MANIFEST_FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let source = read_plain_file(dir, "index.js", MAX_CODEC_BYTES)?;
            crate::ScriptPackage::compile(&source, lan_ranges)
                .map(Box::new)
                .map(LoadedIntegration::Script)
        }
        _ => load_plugin(dir, lan_ranges)
            .map(Box::new)
            .map(LoadedIntegration::Legacy),
    }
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

/// Reads `dir/name` as UTF-8 text of at most `max` bytes, refusing a symbolic link anywhere
/// along `name` and refusing any path component that leaves `dir`.
pub fn read_plain_file(dir: &Path, name: &str, max: u64) -> Result<String, PluginProblem> {
    read_optional_plain_file(dir, name, max)?
        .ok_or_else(|| PluginProblem(format!("the plugin has no {name}")))
}

/// Like [`read_plain_file`], returning `Ok(None)` when `dir/name` (or an intermediate folder)
/// does not exist, while still refusing symbolic links, traversal, non-files, oversize files
/// and non-UTF-8 text.
pub fn read_optional_plain_file(
    dir: &Path,
    name: &str,
    max: u64,
) -> Result<Option<String>, PluginProblem> {
    let mut parts = Vec::new();
    for component in Path::new(name).components() {
        match component {
            Component::Normal(part) => parts.push(part),
            _ => {
                return Err(PluginProblem(format!(
                    "{name} is not a plain relative path inside the plugin folder"
                )))
            }
        }
    }
    if parts.is_empty() {
        return Err(PluginProblem(format!("{name} is not a file")));
    }
    let mut path = dir.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        path.push(part);
        let is_last = i + 1 == parts.len();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(PluginProblem(format!("{name} could not be read: {err}")));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(PluginProblem(format!(
                "{name} is a symbolic link; a plugin's files must be plain files"
            )));
        }
        if is_last {
            if !meta.is_file() {
                return Err(PluginProblem(format!("{name} is not a file")));
            }
            if meta.len() > max {
                return Err(PluginProblem(format!(
                    "{name} is larger than {} KiB",
                    max / 1024
                )));
            }
        } else if !meta.is_dir() {
            return Err(PluginProblem(format!("{name} is not a file")));
        }
    }
    let bytes = std::fs::read(&path)
        .map_err(|err| PluginProblem(format!("{name} could not be read: {err}")))?;
    let text =
        String::from_utf8(bytes).map_err(|_| PluginProblem(format!("{name} is not UTF-8 text")))?;
    Ok(Some(text))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_plain_file_rejects_traversal_and_absolute_paths() {
        let dir = std::env::temp_dir().join(format!("wrath-pkg-traversal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tests")).unwrap();
        std::fs::write(dir.join("plugin.toml"), "ok").unwrap();

        assert!(read_plain_file(&dir, "../plugin.toml", 1024).is_err());
        assert!(read_plain_file(&dir, "tests/../plugin.toml", 1024).is_err());
        assert!(read_plain_file(&dir, "/etc/passwd", 1024).is_err());
        assert!(read_plain_file(&dir, "", 1024).is_err());
        assert_eq!(
            read_optional_plain_file(&dir, "tests/replies.toml", 1024).unwrap(),
            None
        );

        #[cfg(unix)]
        {
            let outside = dir.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("replies.toml"), "secret").unwrap();
            std::fs::remove_dir_all(dir.join("tests")).unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("tests")).unwrap();
            let err = read_plain_file(&dir, "tests/replies.toml", 1024).unwrap_err();
            assert!(err.to_string().contains("symbolic link"), "{err}");
            let err = read_optional_plain_file(&dir, "tests/replies.toml", 1024).unwrap_err();
            assert!(err.to_string().contains("symbolic link"), "{err}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
