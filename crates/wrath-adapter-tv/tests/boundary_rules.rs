//! Boundary audits for the television adapter.
//!
//! What every integration shares is checked for all of them by
//! `crates/wrath-daemon/tests/integration_boundaries.rs`; the tests here pin what is particular
//! to this crate.

use std::fs;
use std::path::{Path, PathBuf};

#[cfg(feature = "host")]
use wrath_adapter_sdk::wrath_core::Schema;
#[cfg(feature = "host")]
use wrath_adapter_tv::host;

/// Dependency names this crate is allowed to declare.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "serde",
    "serde_json",
    "wrath-adapter-sdk",
    "wrath-adapter-media",
    "wrath-adapter-vault",
    "async-trait",
    "axum",
    "futures-util",
    "reqwest",
    "tokio",
    "tokio-rustls",
    "tokio-tungstenite",
    // A Vidaa television's broker checks credentials that are MD5 digests of the clock.
    "md5",
    // Tests only: the certificates of a fake television that speaks TLS.
    "rcgen",
];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn scrub(line: &str) -> String {
    line.replace("#![forbid(unsafe_code)]", "")
        .replace("#![deny(unsafe_code)]", "")
}

/// Every non-comment line of a source file, with its 1-based number.
fn code_lines(source: &str) -> Vec<(usize, String)> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                return None;
            }
            Some((index + 1, scrub(line)))
        })
        .collect()
}

/// Every non-comment line before the file's `#[cfg(test)]` module.
fn production_code_lines(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (index, line) in source.lines().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        out.push((index + 1, scrub(line)));
    }
    out
}

fn walk_rust_sources(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|err| panic!("read_dir {}: {err}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            walk_rust_sources(&path, root, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let source = fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            out.push((rel, source));
        }
    }
}

fn rust_sources_in(relative_dir: &str) -> Vec<(String, String)> {
    let root = crate_root();
    let dir = root.join(relative_dir);
    let mut files = Vec::new();
    walk_rust_sources(&dir, &root, &mut files);
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

fn src_files() -> Vec<(String, String)> {
    let files = rust_sources_in("src");
    assert!(!files.is_empty(), "src/ must contain at least one module");
    files
}

fn dependencies_block(manifest: &str) -> String {
    let start = manifest
        .find("[dependencies]")
        .expect("Cargo.toml must declare a [dependencies] section");
    let rest = &manifest[start + "[dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    rest[..end].to_string()
}

fn dev_dependencies_block(manifest: &str) -> String {
    let start = manifest
        .find("[dev-dependencies]")
        .expect("Cargo.toml must declare a [dev-dependencies] section");
    let rest = &manifest[start + "[dev-dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    rest[..end].to_string()
}

/// Every dependency line of a manifest block, as `(name, whole line)`.
fn dependency_lines(block: &str) -> Vec<(String, String)> {
    block
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let name = line
                .split('=')
                .next()
                .unwrap_or_default()
                .trim()
                .split('.')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned();
            (name, line.to_owned())
        })
        .collect()
}

#[test]
fn the_manifest_declares_no_new_external_crate() {
    let manifest = read("Cargo.toml");
    assert!(
        !manifest.contains("[target.") && !manifest.contains("[dependencies."),
        "Cargo.toml must not hide dependencies in [target.*] or [dependencies.*] tables"
    );

    for (name, line) in dependency_lines(&dependencies_block(&manifest)) {
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name.as_str()),
            "[dependencies] declares {name:?}, which is not on the allowlist:\n{line}"
        );
        assert!(
            line.contains("workspace = true") || line.contains("path = \"../wrath-"),
            "dependency {name} must come from the workspace or a sibling crate:\n{line}"
        );
    }

    for (name, line) in dependency_lines(&dev_dependencies_block(&manifest)) {
        assert!(
            ALLOWED_DEPENDENCIES.contains(&name.as_str()),
            "[dev-dependencies] declares {name:?}, which is not on the allowlist:\n{line}"
        );
        assert!(
            line.contains("workspace = true") || line.contains("path = \"../wrath-"),
            "dev-dependency {name} must come from the workspace or a sibling crate:\n{line}"
        );
    }
}

#[cfg(feature = "host")]
#[test]
fn the_player_descriptor_matches_the_one_the_media_adapter_registers() {
    let ours: Schema = host::media_player_schema().expect("our descriptor builds");
    let theirs: Schema =
        wrath_adapter_media::host::media_player_schema().expect("the media descriptor builds");
    assert_eq!(
        ours, theirs,
        "media_player@1 must be registered identically by both adapters, or the second \
         registration fails in the core"
    );
}

#[cfg(feature = "host")]
#[test]
fn the_tv_descriptor_is_the_one_the_homekit_controller_registers() {
    // The controller's `tv@1` descriptor is reproduced here as a literal rather than depended on:
    // this crate must not depend on the controller, and a drift must still be a failing test
    // rather than a mount-time registration conflict.
    let expected = serde_json::json!({
        "type": "object",
        "properties": {
            "on": { "type": "boolean" },
            "active_identifier": { "type": "integer", "minimum": 0 },
            "configured_name": { "type": "string" },
            "sleep_discovery_mode": { "type": "string" },
            "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
            "closed_captions": { "type": "boolean" },
            "picture_mode": { "type": "string" },
            "power_mode_selection": { "type": "string" },
            "remote_key": { "type": "string" }
        }
    });
    let ours: Schema = host::tv_schema().expect("our descriptor builds");
    assert_eq!(ours.json_schema, expected);
    assert!(ours.retained);
    assert_eq!(
        ours.description,
        "Normalized television power, input and remote-key state and control"
    );
}

#[test]
fn no_pure_value_can_carry_a_credential() {
    // The planner emits a Tizen query without a token and Bravia headers without the pre-shared
    // key; the shell adds both from the vault at the moment a socket is opened.
    let codec_source = read("src/codec.rs");
    let codec_lines = production_code_lines(&codec_source);
    for needle in [
        "client-key",
        "client_key",
        "X-Auth-PSK",
        "PSK_HEADER",
        "token=",
    ] {
        for (number, line) in &codec_lines {
            assert!(
                !line.contains(needle),
                "src/codec.rs:{number} must not build a credential into a value: found {needle:?}:\n    {}",
                line.trim()
            );
        }
    }

    let host_source = read("src/host.rs");
    assert!(
        host_source.contains("bravia::PSK_HEADER"),
        "the shell must be the module that adds the pre-shared key"
    );
    assert!(
        host_source.contains("endpoint::query_pair(\"token\""),
        "the shell must be the module that adds the pairing token"
    );
}

#[test]
fn no_source_file_carries_a_credential() {
    for (label, source) in src_files() {
        for (number, line) in code_lines(&source) {
            for needle in ["api_key", "password", "Authorization:", "Bearer "] {
                assert!(
                    !line.contains(needle),
                    "{label}:{number} must not carry {needle:?}:\n    {}",
                    line.trim()
                );
            }
        }
    }
}
