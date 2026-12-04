//! Unsafe code is forbidden by the build, not by convention.
//!
//! The root workspace sets `unsafe_code = "forbid"` in `[workspace.lints.rust]` and every
//! member opts in with `[lints] workspace = true`, so `unsafe` anywhere in them is a compile
//! error that no `#[allow]` can lift. The app workspace does the same. This test reads every
//! tracked `Cargo.toml` and fails when a crate does not take the rule, unless it is one of
//! the exceptions below, each with its reason; an exception still has to deny unsafe code.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Crates that deny unsafe code instead of forbidding it, and why. `deny` still fails the
/// build on `unsafe`; it lets the named module carry an `#[allow(unsafe_code)]`.
const DENY_INSTEAD_OF_FORBID: &[(&str, &str)] = &[
    (
        "crates/totem-wasm-guest-sdk/Cargo.toml",
        "wit-bindgen expands the Component Model export shims as unsafe",
    ),
    (
        "crates/totem-alloc-counter/Cargo.toml",
        "implementing GlobalAlloc is unsafe by definition",
    ),
    (
        "examples/wasm-weather-adapter/Cargo.toml",
        "a guest adapter expands the SDK's export shims, which are unsafe",
    ),
    (
        "examples/wasm-adapter-template/Cargo.toml",
        "a guest adapter expands the SDK's export shims, which are unsafe; `totem dev adapter new` writes this manifest byte for byte, so the template denies in src/lib.rs",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("workspace root")
}

fn tracked_manifests(root: &Path) -> Vec<String> {
    let out = Command::new("git")
        .args(["ls-files", "--", "Cargo.toml", "*/Cargo.toml"])
        .current_dir(root)
        .output()
        .expect("git ls-files runs");
    assert!(out.status.success(), "git ls-files failed");
    String::from_utf8(out.stdout)
        .expect("utf-8 paths")
        .lines()
        .map(str::to_string)
        .collect()
}

fn parse(root: &Path, relative: &str) -> toml::Table {
    let text = std::fs::read_to_string(root.join(relative))
        .unwrap_or_else(|err| panic!("cannot read {relative}: {err}"));
    text.parse::<toml::Table>()
        .unwrap_or_else(|err| panic!("{relative} is not TOML: {err}"))
}

fn lookup<'a>(table: &'a toml::Table, keys: &[&str]) -> Option<&'a toml::Value> {
    let (first, rest) = keys.split_first()?;
    let mut value = table.get(*first)?;
    for key in rest {
        value = value.as_table()?.get(*key)?;
    }
    Some(value)
}

/// The level a lint table gives `unsafe_code`, in either the short or the `{ level }` form.
fn unsafe_level(value: Option<&toml::Value>) -> Option<String> {
    match value? {
        toml::Value::String(level) => Some(level.clone()),
        toml::Value::Table(table) => table.get("level")?.as_str().map(str::to_string),
        _ => None,
    }
}

/// What one manifest does about unsafe code.
fn verdict(root: &Path, relative: &str) -> Result<(), String> {
    let manifest = parse(root, relative);
    if let Some(level) = unsafe_level(lookup(
        &manifest,
        &["workspace", "lints", "rust", "unsafe_code"],
    )) {
        if level != "forbid" {
            return Err(format!(
                "[workspace.lints.rust] unsafe_code is {level:?}, not \"forbid\""
            ));
        }
    } else if relative == "Cargo.toml" {
        return Err(
            "the root workspace has no [workspace.lints.rust] unsafe_code = \"forbid\"".into(),
        );
    }
    if !manifest.contains_key("package") {
        // A virtual workspace: its forbid was checked above.
        return if relative == "Cargo.toml" {
            Ok(())
        } else {
            Err("no [package]".into())
        };
    }

    if let Some((_, _reason)) = DENY_INSTEAD_OF_FORBID
        .iter()
        .find(|(path, _)| *path == relative)
    {
        if unsafe_level(lookup(&manifest, &["lints", "rust", "unsafe_code"])).as_deref()
            == Some("deny")
        {
            return Ok(());
        }
        let lib = root.join(relative).with_file_name("src").join("lib.rs");
        let source = std::fs::read_to_string(&lib).unwrap_or_default();
        return if source.contains("#![deny(unsafe_code)]") {
            Ok(())
        } else {
            Err(
                "a named exception must still deny unsafe code, in [lints.rust] or src/lib.rs"
                    .into(),
            )
        };
    }

    let inherits =
        lookup(&manifest, &["lints", "workspace"]).and_then(toml::Value::as_bool) == Some(true);
    let workspace_forbids = if manifest.contains_key("workspace") {
        unsafe_level(lookup(
            &manifest,
            &["workspace", "lints", "rust", "unsafe_code"],
        ))
        .as_deref()
            == Some("forbid")
    } else {
        unsafe_level(lookup(
            &parse(root, "Cargo.toml"),
            &["workspace", "lints", "rust", "unsafe_code"],
        ))
        .as_deref()
            == Some("forbid")
    };
    if inherits && workspace_forbids {
        Ok(())
    } else {
        Err("needs [lints] workspace = true under a workspace that forbids unsafe_code".into())
    }
}

#[test]
fn every_crate_forbids_unsafe_code_through_its_manifest() {
    let root = workspace_root();
    let manifests = tracked_manifests(&root);
    assert!(
        manifests.len() > 70,
        "the audit sees only {} manifests",
        manifests.len()
    );

    let failures: Vec<String> = manifests
        .iter()
        .filter_map(|relative| {
            verdict(&root, relative)
                .err()
                .map(|why| format!("{relative}: {why}"))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "unsafe code is not forbidden by the build:\n{}",
        failures.join("\n")
    );

    for (path, _) in DENY_INSTEAD_OF_FORBID {
        assert!(
            manifests.iter().any(|m| m == path),
            "stale exception: {path} is not a tracked manifest"
        );
    }
}
