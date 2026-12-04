//! The boundary every integration shares, applied to every `crates/totem-adapter-*` folder on
//! disk, so a new integration is covered the moment it exists.
//!
//! - Its normal dependencies reach Totem only through the platform crates in
//!   [`PLATFORM`]: never the core directly, the hub, the server, the CLI, the client, the
//!   registry or the WebAssembly host.
//! - It depends on another integration only when it declares that it stacks on it, in
//!   `[package.metadata.totem] stacks-on`, and every declared entry is a real dependency.
//! - It is a workspace member and takes the workspace lints, so `unsafe` does not compile.
//! - Where `src/lib.rs` gates its shell behind `#[cfg(feature = "host")]`, every module it
//!   does not gate is pure: no file, socket, process, environment, thread, clock or async
//!   runtime outside comments and `#[cfg(test)]` code.
//!
//! The per-crate `tests/boundary_rules.rs` files go further for their own crate (exact
//! import allowlists, named pure functions, fuzzing); this file is the floor for all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Totem crates an integration may depend on, and why.
const PLATFORM: &[(&str, &str)] = &[
    (
        "totem-adapter-sdk",
        "the public adapter API; it re-exports the core types",
    ),
    (
        "totem-adapter-vault",
        "the secret broker the SDK's interpreter is built on",
    ),
    (
        "totem-media-proxy",
        "carries camera streams out of band, beside the bus",
    ),
];

/// Integrations that are themselves platform, with the Totem crates each may use instead.
const PLATFORM_ITSELF: &[(&str, &[&str], &str)] = &[
    (
        "totem-adapter-sdk",
        &["totem-core", "totem-adapter-vault"],
        "the SDK wraps the core and brokers secrets through the vault",
    ),
    (
        "totem-adapter-vault",
        &["totem-core"],
        "the SDK depends on the vault, so the vault cannot depend on the SDK",
    ),
];

/// Tokens that are I/O, a clock, a thread or a runtime: none may appear in a pure module.
const EFFECTS: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "std::env",
    "std::thread",
    "tokio",
    "reqwest",
    "hyper",
    "axum",
    "SystemTime::now",
    "Instant::now",
    "Utc::now",
    "Local::now",
    "TcpStream",
    "UdpSocket",
    "File::open",
    "File::create",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("workspace root")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

fn integration_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root.join("crates"))
        .expect("crates/ lists")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.join("Cargo.toml").is_file()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("totem-adapter-"))
        })
        .collect();
    dirs.sort();
    dirs
}

fn crate_name(dir: &Path) -> String {
    dir.file_name()
        .and_then(|name| name.to_str())
        .expect("utf-8 crate folder")
        .to_string()
}

/// Names of the normal dependencies: `[dependencies]`, `[build-dependencies]` and every
/// `[target.*.dependencies]`.
fn normal_dependencies(manifest: &toml::Table) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut add = |table: Option<&toml::Value>| {
        if let Some(table) = table.and_then(toml::Value::as_table) {
            names.extend(table.keys().cloned());
        }
    };
    add(manifest.get("dependencies"));
    add(manifest.get("build-dependencies"));
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            add(target.get("dependencies"));
            add(target.get("build-dependencies"));
        }
    }
    names
}

fn stacks_on(manifest: &toml::Table) -> BTreeSet<String> {
    manifest
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("totem"))
        .and_then(|totem| totem.get("stacks-on"))
        .and_then(toml::Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn manifest_of(dir: &Path) -> toml::Table {
    read(&dir.join("Cargo.toml"))
        .parse()
        .expect("Cargo.toml is TOML")
}

/// Rule violations in one integration's dependencies.
fn dependency_violations(
    name: &str,
    manifest: &toml::Table,
    integrations: &BTreeSet<String>,
) -> Vec<String> {
    let mut found = Vec::new();
    let deps = normal_dependencies(manifest);
    let declared = stacks_on(manifest);
    let own_platform = PLATFORM_ITSELF
        .iter()
        .find(|(crate_name, _, _)| *crate_name == name);

    for dep in deps.iter().filter(|dep| dep.starts_with("totem-")) {
        let allowed = match own_platform {
            Some((_, allowed, _)) => allowed.contains(&dep.as_str()),
            None if integrations.contains(dep) && !PLATFORM.iter().any(|(p, _)| p == dep) => {
                declared.contains(dep)
            }
            None => PLATFORM.iter().any(|(platform, _)| platform == dep),
        };
        if !allowed {
            let why = if integrations.contains(dep) {
                "another integration, not declared in [package.metadata.totem] stacks-on"
            } else {
                "not part of the public adapter platform"
            };
            found.push(format!("{name} depends on {dep}: {why}"));
        }
    }
    for entry in &declared {
        if !deps.contains(entry) {
            found.push(format!(
                "{name} declares stacks-on {entry} but does not depend on it"
            ));
        }
    }
    found
}

/// Removes comments and string-free `#[cfg(test)]` items, keeping line numbers.
fn production_lines(source: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut in_block_comment = false;
    let mut skip_depth: Option<i64> = None;
    let mut depth: i64 = 0;
    let mut pending_test_cfg = false;
    for (index, raw) in source.lines().enumerate() {
        let mut line = raw.to_string();
        if in_block_comment {
            match line.find("*/") {
                Some(end) => {
                    line = line[end + 2..].to_string();
                    in_block_comment = false;
                }
                None => continue,
            }
        }
        if let Some(start) = line.find("/*") {
            if !line[start..].contains("*/") {
                in_block_comment = true;
            }
            line.truncate(start);
        }
        if let Some(start) = line.find("//") {
            line.truncate(start);
        }
        let trimmed = line.trim();
        let opens = line.matches('{').count() as i64;
        let closes = line.matches('}').count() as i64;
        if skip_depth.is_none() && trimmed.starts_with("#[cfg(test)]") {
            pending_test_cfg = true;
            continue;
        }
        if pending_test_cfg && skip_depth.is_none() {
            if opens > 0 {
                skip_depth = Some(depth);
                pending_test_cfg = false;
            } else if trimmed.ends_with(';') {
                pending_test_cfg = false;
                continue;
            }
        }
        depth += opens - closes;
        if let Some(base) = skip_depth {
            if depth <= base {
                skip_depth = None;
            }
            continue;
        }
        lines.push((index + 1, line));
    }
    lines
}

/// Modules `src/lib.rs` declares, split into (ungated, host-gated).
fn modules(lib: &str) -> (Vec<String>, Vec<String>) {
    let mut ungated = Vec::new();
    let mut gated = Vec::new();
    let mut gate_pending = false;
    for line in lib.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#[cfg(") {
            gate_pending = trimmed.contains("feature = \"host\"");
            continue;
        }
        if trimmed.starts_with("#[") || trimmed.starts_with("///") || trimmed.is_empty() {
            continue;
        }
        let declared = trimmed
            .strip_prefix("pub mod ")
            .or_else(|| trimmed.strip_prefix("mod "))
            .or_else(|| trimmed.strip_prefix("pub(crate) mod "))
            .and_then(|rest| rest.strip_suffix(';'));
        if let Some(module) = declared {
            if gate_pending {
                gated.push(module.to_string())
            } else {
                ungated.push(module.to_string())
            }
        }
        gate_pending = false;
    }
    (ungated, gated)
}

fn rust_files_of_module(src: &Path, module: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let file = src.join(format!("{module}.rs"));
    if file.is_file() {
        files.push(file);
    }
    let mut stack = vec![src.join(module)];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }
    files
}

fn pure_module_violations(root: &Path, dir: &Path) -> Vec<String> {
    let src = dir.join("src");
    let lib = read(&src.join("lib.rs"));
    let (ungated, gated) = modules(&lib);
    if gated.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for module in ungated {
        for file in rust_files_of_module(&src, &module) {
            let relative = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .display()
                .to_string();
            for (number, line) in production_lines(&read(&file)) {
                for effect in EFFECTS {
                    if line.contains(effect) {
                        found.push(format!("{relative}:{number}: `{effect}` in a pure module"));
                    }
                }
            }
        }
    }
    found
}

#[test]
fn every_integration_holds_the_shared_boundary() {
    let root = workspace_root();
    let dirs = integration_dirs(&root);
    assert!(
        dirs.len() >= 60,
        "the audit sees only {} integrations",
        dirs.len()
    );
    let integrations: BTreeSet<String> = dirs.iter().map(|dir| crate_name(dir)).collect();
    let workspace: toml::Table = read(&root.join("Cargo.toml"))
        .parse()
        .expect("root Cargo.toml");
    let members: BTreeSet<String> = workspace["workspace"]["members"]
        .as_array()
        .expect("members")
        .iter()
        .filter_map(|member| member.as_str().map(str::to_string))
        .collect();

    let mut failures = Vec::new();
    let mut pure_checked = 0;
    for dir in &dirs {
        let name = crate_name(dir);
        let manifest = manifest_of(dir);
        failures.extend(dependency_violations(&name, &manifest, &integrations));

        if !members.contains(&format!("crates/{name}")) {
            failures.push(format!("{name} is not a workspace member"));
        }
        let lints = manifest
            .get("lints")
            .and_then(|lints| lints.get("workspace"));
        if lints.and_then(toml::Value::as_bool) != Some(true) {
            failures.push(format!(
                "{name} does not take the workspace lints ([lints] workspace = true)"
            ));
        }

        let violations = pure_module_violations(&root, dir);
        if read(&dir.join("src/lib.rs")).contains("feature = \"host\"") {
            pure_checked += 1;
        }
        failures.extend(violations);
    }
    assert!(
        pure_checked >= 20,
        "only {pure_checked} crates split a pure core from a host shell"
    );
    assert!(
        failures.is_empty(),
        "integration boundary broken:\n{}",
        failures.join("\n")
    );
}

/// The first cycle in a dependency graph, as `a -> b -> a`.
fn find_cycle(graph: &BTreeMap<String, BTreeSet<String>>) -> Option<Vec<String>> {
    fn visit(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        trail: &mut Vec<String>,
        done: &mut BTreeSet<String>,
    ) -> Option<Vec<String>> {
        if let Some(start) = trail.iter().position(|seen| seen == node) {
            let mut cycle = trail[start..].to_vec();
            cycle.push(node.to_string());
            return Some(cycle);
        }
        if done.contains(node) {
            return None;
        }
        trail.push(node.to_string());
        for next in graph.get(node).into_iter().flatten() {
            if let Some(cycle) = visit(next, graph, trail, done) {
                return Some(cycle);
            }
        }
        trail.pop();
        done.insert(node.to_string());
        None
    }
    let mut done = BTreeSet::new();
    graph
        .keys()
        .find_map(|node| visit(node, graph, &mut Vec::new(), &mut done))
}

/// Integrations stack; they never depend on each other in a cycle. Cargo refuses a cycle of
/// normal dependencies when it resolves the workspace, so this names the rule in Totem's
/// terms and states it for crates Cargo has not been asked to build together yet.
#[test]
fn integrations_stack_without_a_cycle() {
    let root = workspace_root();
    let dirs = integration_dirs(&root);
    let integrations: BTreeSet<String> = dirs.iter().map(|dir| crate_name(dir)).collect();
    let graph: BTreeMap<String, BTreeSet<String>> = dirs
        .iter()
        .map(|dir| {
            let deps = normal_dependencies(&manifest_of(dir))
                .into_iter()
                .filter(|dep| integrations.contains(dep))
                .collect();
            (crate_name(dir), deps)
        })
        .collect();
    assert!(
        graph.values().any(|deps| !deps.is_empty()),
        "the audit sees no stacking at all"
    );
    if let Some(cycle) = find_cycle(&graph) {
        panic!(
            "integrations depend on each other in a cycle: {}",
            cycle.join(" -> ")
        );
    }

    let edge = |from: &str, to: &str| (from.to_string(), BTreeSet::from([to.to_string()]));
    let looped = BTreeMap::from([edge("a", "b"), edge("b", "c"), edge("c", "a")]);
    assert_eq!(find_cycle(&looped).map(|cycle| cycle.len()), Some(4));
}

#[test]
fn the_pure_scanner_skips_comments_and_test_code_and_sees_the_rest() {
    let source = "use serde::Deserialize;\n// tokio in a comment\n/* std::fs\n in a block */\nfn decode() {}\n#[cfg(test)]\nmod tests {\n    use tokio::time;\n}\nfn later() { let _ = std::fs::read(\"x\"); }\n";
    let lines = production_lines(source);
    let flagged: Vec<usize> = lines
        .iter()
        .filter(|(_, line)| EFFECTS.iter().any(|effect| line.contains(effect)))
        .map(|(number, _)| *number)
        .collect();
    assert_eq!(flagged, vec![10]);

    let (ungated, gated) =
        modules("pub mod codec;\n#[cfg(feature = \"host\")]\npub mod host;\nmod util;\n");
    assert_eq!(ungated, vec!["codec".to_string(), "util".to_string()]);
    assert_eq!(gated, vec!["host".to_string()]);
}
