//! The image's web stage builds the app from a partial copy of the repository, so every path
//! dependency the app has outside its own folder must be copied into that stage, together with
//! the root manifest those crates inherit from. A new path dependency that the Dockerfile does
//! not copy builds everywhere except in the image.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

/// The app's path dependencies, as paths relative to the repository root.
fn app_path_dependencies(root: &Path) -> Vec<String> {
    let app = root.join("apps/totem-ui");
    let manifest = fs::read_to_string(app.join("Cargo.toml")).expect("app manifest");
    let manifest: toml::Value = toml::from_str(&manifest).expect("app manifest is TOML");
    let mut found = Vec::new();
    let mut tables = vec![manifest.get("dependencies")];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        tables.extend(targets.values().map(|target| target.get("dependencies")));
    }
    for table in tables.into_iter().flatten() {
        let Some(table) = table.as_table() else {
            continue;
        };
        for dependency in table.values() {
            let Some(path) = dependency.get("path").and_then(toml::Value::as_str) else {
                continue;
            };
            let absolute = app.join(path).canonicalize().expect("path dependency exists");
            let relative = absolute
                .strip_prefix(root)
                .expect("path dependency is inside the repository")
                .to_string_lossy()
                .replace('\\', "/");
            if !relative.starts_with("apps/totem-ui") {
                found.push(relative);
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The lines of the Dockerfile's web stage.
fn web_stage(dockerfile: &str) -> Vec<&str> {
    dockerfile
        .lines()
        .skip_while(|line| !(line.starts_with("FROM ") && line.ends_with(" AS web")))
        .skip(1)
        .take_while(|line| !line.starts_with("FROM "))
        .collect()
}

#[test]
fn the_web_stage_copies_every_path_dependency_of_the_app() {
    let root = repo_root();
    let dockerfile = fs::read_to_string(root.join("Dockerfile")).expect("Dockerfile");
    let stage = web_stage(&dockerfile);
    assert!(!stage.is_empty(), "the Dockerfile should have a stage named web");
    let copies = |source: &str| {
        stage.iter().any(|line| {
            line.starts_with("COPY ") && line.split_whitespace().any(|word| word == source)
        })
    };

    let dependencies = app_path_dependencies(&root);
    let mut missing: Vec<String> = dependencies
        .iter()
        .filter(|dependency| !copies(dependency))
        .cloned()
        .collect();
    let inherits = dependencies.iter().any(|dependency| {
        fs::read_to_string(root.join(dependency).join("Cargo.toml"))
            .is_ok_and(|manifest| manifest.contains("workspace = true"))
    });
    if inherits && !copies("Cargo.toml") {
        missing.push("Cargo.toml".to_string());
    }
    assert!(
        missing.is_empty(),
        "the Dockerfile's web stage must COPY these, or the image build fails: {missing:?}"
    );
}
