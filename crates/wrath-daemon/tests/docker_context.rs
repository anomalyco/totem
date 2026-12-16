//! Check the image's two partial source trees without building an image.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Ask Cargo to expand workspace members, inherited dependencies, target
/// tables and renamed packages. No registry resolution or network required.
fn packages(dir: &Path) -> BTreeMap<PathBuf, Vec<PathBuf>> {
    let output = Command::new(env!("CARGO"))
        .current_dir(dir)
        .args([
            "metadata",
            "--format-version=1",
            "--no-deps",
            "--locked",
            "--offline",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| {
            let manifest = Path::new(package["manifest_path"].as_str().unwrap());
            let dependencies = package["dependencies"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|dep| dep["path"].as_str().map(PathBuf::from))
                .collect();
            (manifest.parent().unwrap().to_path_buf(), dependencies)
        })
        .collect()
}

fn copy_sources(dockerfile: &str, stage: &str) -> Vec<PathBuf> {
    let mut active = false;
    let mut sources = Vec::new();
    for line in dockerfile.replace("\\\n", " ").lines() {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("FROM") => active = words.last() == Some(stage),
            Some("COPY") if active => {
                let mut paths: Vec<_> = words.collect();
                if paths.iter().any(|s| s.starts_with("--from=")) {
                    continue;
                }
                paths.pop(); // The destination is never a context source.
                sources.extend(
                    paths
                        .into_iter()
                        .filter(|s| !s.starts_with("--"))
                        .map(|s| PathBuf::from(s.trim_start_matches("./").trim_start_matches('/'))),
                );
            }
            _ => {}
        }
    }
    assert!(!sources.is_empty(), "no COPY sources for stage {stage}");
    sources
}

/// Match path components, including a matched directory's descendants.
/// A later exception takes precedence over an earlier exclusion.
fn ignore_rules(ignore: &str) -> Vec<(Regex, bool)> {
    ignore
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let pattern = line.trim_start_matches('!').trim_matches('/');
            let start = if pattern.contains('/') || line.starts_with('/') {
                "^"
            } else {
                "(?:^|/)"
            };
            let mut glob = String::from(start);
            let mut chars = pattern.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '*' if chars.next_if_eq(&'*').is_some() => {
                        glob.push_str(if chars.next_if_eq(&'/').is_some() {
                            "(?:.*/)?"
                        } else {
                            ".*"
                        });
                    }
                    '*' => glob.push_str("[^/]*"),
                    '?' => glob.push_str("[^/]"),
                    _ => glob.push_str(&regex::escape(&c.to_string())),
                }
            }
            glob.push_str("(?:/|$)");
            (Regex::new(&glob).unwrap(), !line.starts_with('!'))
        })
        .collect()
}

fn ignored(rules: &[(Regex, bool)], path: &Path) -> bool {
    let path = path.to_string_lossy().replace('\\', "/");
    rules
        .iter()
        .rev()
        .find(|(pattern, _)| pattern.is_match(&path))
        .is_some_and(|(_, exclude)| *exclude)
}

fn rust_sources(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            if !matches!(
                entry.file_name().to_str(),
                Some("target" | "tests" | ".git" | "dist")
            ) {
                rust_sources(&path, files);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

/// Tokenize only files containing include macros. Treat comments and strings
/// as units so example code and braces in them cannot change item boundaries.
fn includes(source: &str, manifest: &Path) -> Vec<String> {
    let token = Regex::new(
        r###"(?s)//[^\n]*|/\*.*?\*/|r##".*?"##|r#".*?"#|r".*?"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'|\w+|\S"###,
    )
    .unwrap();
    let tokens: Vec<_> = token
        .find_iter(source)
        .map(|m| m.as_str())
        .filter(|s| !s.starts_with("//") && !s.starts_with("/*"))
        .collect();
    let mut rest = tokens.as_slice();
    let mut found = Vec::new();
    while !rest.is_empty() {
        if rest.starts_with(&["#", "[", "cfg", "(", "test", ")", "]"])
            || rest.starts_with(&["#", "[", "test", "]"])
        {
            let mut depth = 0;
            while let Some((&word, tail)) = rest.split_first() {
                rest = tail;
                match word {
                    "{" => depth += 1,
                    "}" if depth == 1 => break,
                    "}" => depth -= 1,
                    ";" if depth == 0 => break,
                    _ => {}
                }
            }
            continue;
        }
        if let ["include_str" | "include_bytes", "!", "(", args @ ..] = rest {
            match args {
                ["concat", "!", "(", prefix, ",", "$", _, ",", suffix, ..] => {
                    // Bundled packages use concat!("path/", $id, "/file").
                    // Expand the literal calls of the enclosing macro.
                    let name = tokens[..tokens.len() - rest.len()]
                        .windows(3)
                        .rev()
                        .find(|w| w[..2] == ["macro_rules", "!"])
                        .unwrap()[2];
                    let mut count = 0;
                    for call in tokens.windows(5) {
                        if call[..3] == [name, "!", "("] && call[4] == ")" {
                            found.push(format!(
                                "{}{}{}",
                                literal(prefix),
                                literal(call[3]),
                                literal(suffix)
                            ));
                            count += 1;
                        }
                    }
                    assert!(count > 0, "no calls of {name} found");
                }
                ["concat", "!", "(", "env", "!", "(", "\"CARGO_MANIFEST_DIR\"", ")", ",", tail, ..] => {
                    found.push(format!("{}{}", manifest.display(), literal(tail)));
                }
                // Files generated by a build script are not part of the context.
                ["concat", "!", "(", "env", "!", "(", "\"OUT_DIR\"", ..] => {}
                ["concat", "!", "(", parts @ ..] => {
                    let path: String = parts
                        .iter()
                        .take_while(|&&part| part != ")")
                        .filter(|&&part| part != ",")
                        .map(|part| literal(part))
                        .collect();
                    found.push(path);
                }
                [path, ..] => found.push(literal(path)),
                _ => panic!("empty include"),
            }
        }
        rest = &rest[1..];
    }
    found
}

fn literal(token: &str) -> String {
    if token.starts_with('r') {
        return token
            .split_once('"')
            .unwrap()
            .1
            .rsplit_once('"')
            .unwrap()
            .0
            .to_owned();
    }
    serde_json::from_str(token).unwrap_or_else(|_| panic!("expected a literal include path, got {token}"))
}

fn crate_inputs(dir: &Path) -> BTreeSet<PathBuf> {
    let mut files = Vec::new();
    rust_sources(dir, &mut files);
    let mut inputs = BTreeSet::from([dir.join("Cargo.toml")]);
    let test_mod = Regex::new(r"#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+(\w+)\s*;").unwrap();
    let mut tests = BTreeSet::new();
    let mut sources = Vec::new();
    for path in files {
        let source = text(&path);
        if source.contains("#[cfg(test)]") {
            let parent = match path.file_name().unwrap().to_str().unwrap() {
                "lib.rs" | "main.rs" | "mod.rs" => path.parent().unwrap().to_owned(),
                _ => path.with_extension(""),
            };
            for module in test_mod.captures_iter(&source) {
                let base = parent.join(&module[1]);
                tests.insert(base.with_extension("rs"));
                tests.insert(base);
            }
        }
        if source.contains("include_str") || source.contains("include_bytes") {
            sources.push((path.clone(), source));
        }
        inputs.insert(path);
    }
    inputs.retain(|file| !file.ancestors().any(|p| tests.contains(p)));
    for (file, source) in sources {
        if !inputs.contains(&file) {
            continue;
        }
        for asset in includes(&source, dir) {
            let path = file
                .parent()
                .unwrap()
                .join(&asset)
                .canonicalize()
                .unwrap_or_else(|err| panic!("{} includes {asset}: {err}", file.display()));
            inputs.insert(path);
        }
    }
    inputs
}

#[test]
fn both_stages_copy_all_local_crates_and_embedded_files() {
    let root = repo_root();
    let app = root.join("apps/wrath-ui");
    let dockerfile = text(&root.join("Dockerfile"));
    let rules = ignore_rules(&text(&root.join(".dockerignore")));
    let mut graph = BTreeMap::new();
    let mut missing = Vec::new();
    for (stage, workspace) in [("hub", &root), ("web", &app)] {
        let sources = copy_sources(&dockerfile, stage);
        let members = packages(workspace);
        let mut pending: Vec<_> = members.keys().cloned().collect();
        graph.extend(members);
        let mut visited = BTreeSet::new();
        let mut inputs = BTreeSet::from([
            root.join("Cargo.toml"),
            root.join("rust-toolchain.toml"),
            workspace.join("Cargo.lock"),
        ]);
        while let Some(dir) = pending.pop() {
            if !visited.insert(dir.clone()) {
                continue;
            }
            assert!(
                dir.starts_with(&root),
                "dependency outside the image context: {}",
                dir.display()
            );
            if !graph.contains_key(&dir) {
                graph.extend(packages(&dir));
            }
            pending.extend(graph[&dir].iter().cloned());
            inputs.extend(crate_inputs(&dir));
        }
        for input in inputs {
            let path = input
                .strip_prefix(&root)
                .expect("input outside the image context");
            if !sources
                .iter()
                .any(|src| src == Path::new(".") || path.starts_with(src))
            {
                missing.push(format!("{stage}: missing COPY for {}", path.display()));
            } else if ignored(&rules, path) {
                missing.push(format!("{stage}: .dockerignore excludes {}", path.display()));
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn image_uses_the_repository_toolchain() {
    let root = repo_root();
    let toolchain: toml::Value = toml::from_str(&text(&root.join("rust-toolchain.toml"))).unwrap();
    let dockerfile = text(&root.join("Dockerfile"));
    let version = dockerfile
        .lines()
        .find_map(|line| line.trim().strip_prefix("ARG RUST_VERSION="))
        .unwrap();
    assert_eq!(version, toolchain["toolchain"]["channel"].as_str().unwrap());
}

#[test]
fn scan_ignores_examples_and_test_items_but_resumes_after_them() {
    let source = r##"
        /// include_str!("doc.md")
        /* include_bytes!("comment.png") */
        #[cfg(test)]
        mod tests { const TEST: &str = include_str!("tests.txt"); }
        const HTML: &str = include_str!(
            "index.html"
        );
        #[cfg(test)] const FIXTURE: &[u8] = include_bytes!("sample");
        fn load() { let _ = include_bytes!(r#"file.png"#); }
        const SCHEMA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/schema.json"));
        const GENERATED: &str = include_str!(concat!(env!("OUT_DIR"), "/report.json"));
    "##;
    assert_eq!(
        includes(source, Path::new("crate")),
        ["index.html", "file.png", "crate/schema.json"]
    );
}

#[test]
fn a_bundled_integration_needs_its_own_copy_in_the_hub_stage() {
    let source = r#"
        macro_rules! asset {
            ($name:literal) => { include_str!(concat!("integrations/", $name, "/index.js")) }
        }
        const DEMO: &str = asset!("demo");
    "#;
    let paths = includes(source, Path::new("."));
    assert_eq!(paths, ["integrations/demo/index.js"]);
    let dockerfile = "FROM base AS hub\nCOPY crates ./integrations\n\
                      FROM base AS web\nCOPY integrations ./integrations\n";
    let copied = |stage| {
        copy_sources(dockerfile, stage)
            .iter()
            .any(|src| Path::new(&paths[0]).starts_with(src))
    };
    assert!(!copied("hub"));
    assert!(copied("web"));
}

#[test]
fn ignore_patterns_respect_directories_wildcards_and_exceptions() {
    let rules = ignore_rules("private/\n*.pem\n**/target/\n!fixtures/public.pem");
    for path in ["private/file", "fixtures/private.pem", "a/target/debug/app"] {
        assert!(ignored(&rules, Path::new(path)), "{path}");
    }
    for path in ["private2/file", "fixtures/public.pem", "a/targeted"] {
        assert!(!ignored(&rules, Path::new(path)), "{path}");
    }
}

/// Run the real build and packaging scripts with only the Rust and Wasm
/// toolchain stubbed out. Checking filenames in the script misses broken
/// copies, generated assets and files left behind by an older build.
#[cfg(unix)]
#[test]
fn web_build_and_release_ship_the_pwa_assets() {
    let temp = tempfile::tempdir().unwrap();
    let result = Command::new("bash")
        .current_dir(repo_root())
        .env("TMPDIR", temp.path())
        .args([
            "-euc",
            r#"
set -o pipefail
ui=$TMPDIR/ui
bin=$TMPDIR/bin
mkdir -p "$ui" "$bin" "$TMPDIR/assets/web"
cp -R apps/wrath-ui/{assets,web} "$ui/"
printf 'name = "wasm-bindgen"\nversion = "1.0.0"\n' > "$ui/Cargo.lock"
echo font > "$TMPDIR/assets/web/Inter-Regular.ttf"
export PATH="$bin:$PATH" CARGO="$bin/cargo"
cat > "$bin/tool" <<'STUB'
#!/usr/bin/env bash
set -eu
case "${0##*/}:$1" in
    rustup:target) echo wasm32-unknown-unknown ;;
    cargo:build) mkdir -p "$CARGO_TARGET_DIR" ;;
    cargo:metadata) printf '{"packages":[{"name":"rune","manifest_path":"%s/Cargo.toml"}]}' "$TMPDIR" ;;
    wasm-bindgen:--version) echo "wasm-bindgen 1.0.0" ;;
    wasm-bindgen:--target)
        while [[ $1 != --out-dir ]]; do shift; done
        echo script > "$2/app.js"
        echo wasm > "$2/app_bg.wasm"
        ;;
    *) exit 1 ;;
esac
STUB
chmod +x "$bin/tool"
for tool in cargo rustup wasm-bindgen wrathd wrath wrath-mcp; do cp "$bin/tool" "$bin/$tool"; done
"$ui/web/build.sh"
echo stale > "$ui/dist/stale"
package() { scripts/package-release.sh fixture linux-x64 "$bin" "$ui/dist" "$TMPDIR"; }
package
tar -xzf "$TMPDIR/wrath-fixture-linux-x64.tar.gz" -C "$TMPDIR"
released=$TMPDIR/wrath-fixture-linux-x64/share/wrath/ui
for asset in index.html manifest.webmanifest sw.js apple-touch-icon.png icon-192.png favicon.png; do
    test -s "$ui/dist/$asset"
    cmp "$ui/dist/$asset" "$released/$asset"
done
test ! -e "$released/stale"
rm "$ui/dist/sw.js"
if package; then echo "packaged a bundle without its service worker" >&2; exit 1; fi
"#,
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
