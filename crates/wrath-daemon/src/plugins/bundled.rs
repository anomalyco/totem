//! First-party plugins are offered from the binary. Only Add writes a plugin to disk.
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use wrath_plugin_host::manifest::Derived;
use wrath_plugin_host::package::{plain_dir, CODEC_FILE, MANIFEST_FILE};
use wrath_plugin_host::{PluginManifest, PsychoScriptCodec};

use super::PLUGINS_DIR;

struct Bundle {
    id: &'static str,
    manifest: &'static str,
    codec: &'static str,
}

macro_rules! bundle {
    ($id:literal) => {
        Bundle {
            id: $id,
            manifest: include_str!(concat!(
                "../../../../examples/plugins/",
                $id,
                "/plugin.toml"
            )),
            codec: include_str!(concat!("../../../../examples/plugins/", $id, "/codec.js")),
        }
    };
}

// Shelly and WiZ have built-in forms with the same ids.
const BUNDLES: &[Bundle] = &[
    bundle!("august-yale"),
    bundle!("came-connect"),
    bundle!("ecobee"),
    bundle!("govee-cloud"),
    bundle!("kasa"),
    bundle!("nuki"),
    bundle!("rachio"),
    bundle!("ring"),
    bundle!("schlage"),
    bundle!("somfy-tahoma"),
    bundle!("tesla"),
    bundle!("yeelight"),
];

impl Bundle {
    fn derive(&self) -> Result<Derived, String> {
        let derived = PluginManifest::parse(self.manifest)
            .and_then(|manifest| manifest.derive())
            .map_err(|err| err.to_string())?;
        if derived.id != self.id || crate::integrations::static_id(self.id).is_some() {
            return Err("the plugin id does not match its folder or is already in use".into());
        }
        PsychoScriptCodec::compile(self.codec, &derived).map_err(|err| err.to_string())?;
        Ok(derived)
    }
}

// Validate the embedded sources once per hub. The normal loader checks the staged files
// before installation and any local edits on the next start.
pub(super) fn catalog() -> BTreeMap<&'static str, Derived> {
    BUNDLES
        .iter()
        .filter_map(|bundle| match bundle.derive() {
            Ok(derived) => Some((bundle.id, derived)),
            Err(reason) => {
                tracing::warn!(plugin = bundle.id, %reason, "Could not offer the bundled plugin");
                None
            }
        })
        .collect()
}

/// Publishes both files together. Existing folders, files and symbolic links stay untouched.
pub fn install_bundled_plugin(data_dir: &Path, id: &str) -> io::Result<PathBuf> {
    stage(data_dir, id)?.install()
}

pub(crate) struct StagedBundle {
    pub(super) dir: PathBuf,
    pub(super) target: PathBuf,
    pub(super) id: &'static str,
}

impl StagedBundle {
    pub fn install(self) -> io::Result<PathBuf> {
        // Another installer may have claimed the name while the form was being saved.
        let root = self.target.parent().ok_or(io::ErrorKind::InvalidInput)?;
        plain_dir(root).map_err(io::Error::other)?;
        require_absent(&self.target)?;
        fs::rename(&self.dir, &self.target)?;
        if let Ok(dir) = fs::File::open(root) {
            let _ = dir.sync_all();
        }
        Ok(self.target.clone())
    }
}

impl Drop for StagedBundle {
    fn drop(&mut self) {
        // Only the private staging path belongs to this attempt.
        if let Err(err) = fs::remove_dir_all(&self.dir) {
            if err.kind() != io::ErrorKind::NotFound {
                tracing::warn!(plugin = self.id, %err, "Could not remove the staged plugin");
            }
        }
    }
}

fn require_absent(target: &Path) -> io::Result<()> {
    match fs::symlink_metadata(target) {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub(super) fn stage(data_dir: &Path, id: &str) -> io::Result<StagedBundle> {
    let bundle = BUNDLES
        .iter()
        .find(|bundle| bundle.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Unknown bundled plugin"))?;
    let root = data_dir.join(PLUGINS_DIR);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    match builder.create(&root) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            plain_dir(&root).map_err(io::Error::other)?;
        }
        Err(err) => return Err(err),
    }
    let target = root.join(bundle.id);
    require_absent(&target)?;

    // Scans skip dot folders. A rename cannot replace another writer's populated folder.
    let dir = root.join(format!(".install-{}", uuid::Uuid::now_v7()));
    builder.create(&dir)?;
    let staged = StagedBundle {
        dir,
        target,
        id: bundle.id,
    };
    crate::managed::write_private(&staged.dir.join(MANIFEST_FILE), bundle.manifest.as_bytes())?;
    crate::managed::write_private(&staged.dir.join(CODEC_FILE), bundle.codec.as_bytes())?;
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_first_party_plugin_is_bundled_or_has_a_builtin_form() {
        const BUILT_IN_ADAPTER_IDS: &[&str] = &["shelly", "wiz"];
        for id in BUILT_IN_ADAPTER_IDS {
            assert!(
                crate::catalog::spec(id).is_some_and(|spec| spec.addable()),
                "{id}"
            );
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let mut folders = Vec::new();
        for entry in fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                folders.push(entry.file_name().into_string().unwrap());
            }
        }
        folders.sort();

        let mut offered: Vec<_> = catalog().into_keys().collect();
        assert_eq!(offered.len(), BUNDLES.len(), "invalid or duplicate bundle");
        offered.extend_from_slice(BUILT_IN_ADAPTER_IDS);
        offered.sort_unstable();
        assert_eq!(
            folders, offered,
            "add missing first-party plugins to BUNDLES"
        );
    }

    #[test]
    fn installing_a_bundle_never_replaces_local_edits_or_accepts_an_arbitrary_path() {
        let data = tempfile::tempdir().unwrap();
        for id in ["shelly", "wiz", "../ring", "other"] {
            assert!(install_bundled_plugin(data.path(), id).is_err());
        }
        let pending = stage(data.path(), "ring").unwrap();
        let dir = install_bundled_plugin(data.path(), "ring").unwrap();
        assert!(pending.install().is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for (path, mode) in [
                (dir.clone(), 0o700),
                (dir.join(MANIFEST_FILE), 0o600),
                (dir.join(CODEC_FILE), 0o600),
            ] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    mode
                );
            }
        }
        fs::write(dir.join(CODEC_FILE), "local changes").unwrap();
        assert!(install_bundled_plugin(data.path(), "ring").is_err());
        assert_eq!(
            fs::read_to_string(dir.join(CODEC_FILE)).unwrap(),
            "local changes"
        );
        assert_eq!(fs::read_dir(dir.parent().unwrap()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn installing_a_bundle_refuses_a_linked_root() {
        let data = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), data.path().join(PLUGINS_DIR)).unwrap();
        assert!(install_bundled_plugin(data.path(), "ring").is_err());
        assert!(!outside.path().join("ring").exists());
    }
}
