//! Bidirectional Path prefix remapping between local and federated buses.
//!
//! For example, an edge node's `/local/**` subtree can be mounted on the Hub
//! at `/edge/garage/**` without either bus hardcoding the other's layout.

use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::{CoreError, Path, PathGlob};

/// Bidirectional mapping between a `local_prefix` on this bus and a `remote_prefix`
/// on the wire / remote bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathPrefixMap {
    pub local_prefix: Path,
    pub remote_prefix: Path,
}

impl PathPrefixMap {
    /// Creates a new bidirectional prefix mapping.
    pub fn new(local_prefix: Path, remote_prefix: Path) -> Self {
        Self {
            local_prefix,
            remote_prefix,
        }
    }

    /// Creates a mapping from validated path strings.
    pub fn parse(local_prefix: &str, remote_prefix: &str) -> Result<Self, CoreError> {
        Ok(Self {
            local_prefix: Path::new(local_prefix)?,
            remote_prefix: Path::new(remote_prefix)?,
        })
    }

    /// Identity mapping (`/` <-> `/`) that preserves paths unchanged.
    pub fn identity() -> Self {
        let root = Path::new("/").expect("root path is valid");
        Self {
            local_prefix: root.clone(),
            remote_prefix: root,
        }
    }

    /// Maps a local path to its wire representation if it falls under `local_prefix`.
    pub fn to_wire(&self, local_path: &Path) -> Option<Path> {
        replace_prefix(local_path, &self.local_prefix, &self.remote_prefix)
    }

    /// Maps a wire path to its local representation if it falls under `remote_prefix`.
    pub fn from_wire(&self, wire_path: &Path) -> Option<Path> {
        replace_prefix(wire_path, &self.remote_prefix, &self.local_prefix)
    }

    /// Returns a recursive `PathGlob` covering the entire `local_prefix` subtree.
    pub fn local_glob(&self) -> PathGlob {
        if self.local_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", self.local_prefix.as_str()))
                .expect("valid Path plus /** is a valid PathGlob")
        }
    }

    /// Returns a recursive `PathGlob` covering the entire `remote_prefix` subtree.
    pub fn remote_glob(&self) -> PathGlob {
        if self.remote_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", self.remote_prefix.as_str()))
                .expect("valid Path plus /** is a valid PathGlob")
        }
    }
}

/// Replaces `from_prefix` with `to_prefix` on `path` if `path.is_under(from_prefix)`.
pub fn replace_prefix(path: &Path, from_prefix: &Path, to_prefix: &Path) -> Option<Path> {
    if !path.is_under(from_prefix) {
        return None;
    }
    if from_prefix == to_prefix {
        return Some(path.clone());
    }
    if from_prefix.as_str() == "/" {
        if path.as_str() == "/" {
            return Some(to_prefix.clone());
        }
        return Path::new(format!("{}{}", to_prefix.as_str(), path.as_str())).ok();
    }
    if path == from_prefix {
        return Some(to_prefix.clone());
    }
    let suffix = &path.as_str()[from_prefix.as_str().len()..];
    if to_prefix.as_str() == "/" {
        Path::new(suffix).ok()
    } else {
        Path::new(format!("{}{}", to_prefix.as_str(), suffix)).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaps_nested_and_exact_paths_cleanly() {
        let map = PathPrefixMap::parse("/local", "/edge/garage").unwrap();

        let local = Path::new("/local/sensors/temp-1").unwrap();
        let wire = map.to_wire(&local).unwrap();
        assert_eq!(wire.as_str(), "/edge/garage/sensors/temp-1");
        assert_eq!(map.from_wire(&wire).unwrap(), local);

        let exact = Path::new("/local").unwrap();
        let wire_exact = map.to_wire(&exact).unwrap();
        assert_eq!(wire_exact.as_str(), "/edge/garage");
        assert_eq!(map.from_wire(&wire_exact).unwrap(), exact);

        // Segment boundary safety: /local-other must NOT match /local.
        let sibling = Path::new("/local-other/sensor").unwrap();
        assert_eq!(map.to_wire(&sibling), None);

        // Unrelated subtree must NOT match.
        let unrelated = Path::new("/system/bus").unwrap();
        assert_eq!(map.to_wire(&unrelated), None);
        assert_eq!(map.from_wire(&unrelated), None);
    }

    #[test]
    fn identity_and_root_mappings_work() {
        let id = PathPrefixMap::identity();
        let p = Path::new("/edge/node-1/sensor").unwrap();
        assert_eq!(id.to_wire(&p).unwrap(), p);
        assert_eq!(id.from_wire(&p).unwrap(), p);

        let mount_all = PathPrefixMap::parse("/", "/edge/node-1").unwrap();
        let sub = Path::new("/sensors/a").unwrap();
        let mounted = mount_all.to_wire(&sub).unwrap();
        assert_eq!(mounted.as_str(), "/edge/node-1/sensors/a");
        assert_eq!(mount_all.from_wire(&mounted).unwrap(), sub);
    }
}
