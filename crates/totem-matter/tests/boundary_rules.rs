//! Keeps `totem-matter` a pure, sans-IO library.
//!
//! These checks are textual on purpose: they fail with a file and a line, and they hold even
//! for code paths no test exercises. They enforce:
//!
//! 1. the manifest's dependency list is exactly the allowlist (no runtime, socket or I/O
//!    crate can slip in, not even as a build or dev dependency), and the crate inherits the
//!    workspace's `unsafe_code = "forbid"`;
//! 2. `src/lib.rs` forbids unsafe code and denies `unwrap`, `expect`, `panic`, unchecked
//!    indexing and unchecked arithmetic in library code;
//! 3. no source line reaches the network, the filesystem, a clock, threads, a runtime, or
//!    silences those lints;
//! 4. every `use` names an allowed root.

use std::fs;
use std::path::{Path, PathBuf};

/// The only runtime dependencies the core may have: `thiserror`, and vetted RustCrypto
/// crates (MIT OR Apache-2.0) for primitives. No curve, field or cipher arithmetic is written
/// in this crate.
const ALLOWED_DEPENDENCIES: &[&str] = &[
    "aes",
    "ccm",
    "cms",
    "der",
    "ecdsa",
    "hkdf",
    "hmac",
    "p256",
    "pbkdf2",
    "rand_core",
    "sha2",
    "thiserror",
    "x509-cert",
    "zeroize",
];

/// Dependencies whose default features reach for OS entropy (`getrandom`) or `std`; the
/// core takes randomness only through an injected `rand_core::CryptoRng`.
const MUST_DISABLE_DEFAULT_FEATURES: &[&str] =
    &["ccm", "cms", "p256", "pbkdf2", "sha2", "x509-cert", "ecdsa"];

/// Crates that would turn the core into something with I/O or a runtime. Checked anywhere in
/// the manifest, so a dev, build or target-specific dependency cannot bring them in either.
const FORBIDDEN_CRATES: &[&str] = &[
    "tokio",
    "async-std",
    "async-io",
    "smol",
    "mio",
    "socket2",
    "futures",
    "embassy",
    "hyper",
    "reqwest",
    "mdns-sd",
    "libc",
    "nix",
    "getrandom",
];

/// Source text that means I/O, a clock, threads, a runtime, or a way around the lints.
const FORBIDDEN_SOURCE: &[&str] = &[
    "std::net",
    "std::fs",
    "std::io",
    "std::process",
    "std::env",
    "std::thread",
    "std::sync",
    "std::time",
    "SystemTime",
    "Instant::now",
    "UdpSocket",
    "TcpStream",
    "tokio",
    "async fn",
    ".await",
    "unsafe",
    "static mut",
    "thread_local!",
    "println!",
    "eprintln!",
    "dbg!",
    "panic!",
    "unreachable!",
    "todo!",
    "unimplemented!",
    ".unwrap()",
    ".expect(",
    "allow(clippy",
    "allow(unsafe",
    "allow(unused",
];

/// Roots a `use` may start with.
const ALLOWED_USE_ROOTS: &[&str] = &[
    "core::",
    "std::collections::",
    "crate::",
    "super::",
    "self::",
    "thiserror",
    "aes::",
    "ccm::",
    "cms::",
    "der::",
    "hkdf::",
    "hmac::",
    "p256::",
    "rand_core::",
    "sha2::",
    "x509_cert::",
    "zeroize::",
];

/// Lints `src/lib.rs` must deny outside tests.
const DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn manifest() -> toml_lite::Table {
    toml_lite::parse(&fs::read_to_string(crate_root().join("Cargo.toml")).unwrap())
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Source lines with comments removed, as (file, line number, text).
fn code_lines() -> Vec<(String, usize, String)> {
    let mut files = Vec::new();
    rust_files(&crate_root().join("src"), &mut files);
    files.sort();
    assert!(files.len() >= 10, "found only {} source files", files.len());
    let mut lines = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        let name = file
            .strip_prefix(crate_root())
            .unwrap()
            .display()
            .to_string();
        for (i, line) in text.lines().enumerate() {
            let code = match line.find("//") {
                Some(at) => &line[..at],
                None => line,
            };
            if !code.trim().is_empty() {
                lines.push((name.clone(), i + 1, code.to_string()));
            }
        }
    }
    lines
}

#[test]
fn dependencies_are_exactly_the_allowlist() {
    let manifest = manifest();
    let deps = manifest.section_keys("dependencies");
    assert_eq!(
        deps,
        ALLOWED_DEPENDENCIES
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        "totem-matter's [dependencies] changed; a pure core needs a reason for every crate"
    );
    for section in manifest.section_names() {
        assert!(
            !section.contains("build-dependencies"),
            "a build script dependency ([{section}]) runs code at build time"
        );
        assert!(
            !section.starts_with("target."),
            "target-specific sections ([{section}]) are not allowed in the pure core"
        );
    }
    assert!(
        !crate_root().join("build.rs").exists(),
        "the pure core has no build script"
    );
}

#[test]
fn crypto_dependencies_do_not_pull_os_entropy() {
    let text = fs::read_to_string(crate_root().join("Cargo.toml")).unwrap();
    for name in MUST_DISABLE_DEFAULT_FEATURES {
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{name} =")))
            .unwrap_or_else(|| panic!("{name} is not a dependency"));
        assert!(
            line.contains("default-features = false"),
            "{name} must disable default features (they enable getrandom or std): {line}"
        );
        assert!(
            !line.contains("getrandom") && !line.contains("\"std\""),
            "{name} must not enable getrandom or std: {line}"
        );
    }
}

#[test]
fn no_io_or_runtime_crate_is_named_anywhere_in_the_manifest() {
    let text = fs::read_to_string(crate_root().join("Cargo.toml")).unwrap();
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let key = line
            .split(['=', ' ', '.'])
            .next()
            .unwrap_or("")
            .trim_matches(|c| c == '[' || c == ']' || c == '"');
        for forbidden in FORBIDDEN_CRATES {
            assert!(
                !(key == *forbidden || key.starts_with(&format!("{forbidden}-"))),
                "Cargo.toml names {forbidden}: {line}"
            );
        }
    }
}

#[test]
fn the_crate_inherits_the_workspace_unsafe_forbid() {
    let manifest = manifest();
    assert_eq!(
        manifest.get("lints", "workspace").as_deref(),
        Some("true"),
        "totem-matter must take [lints] workspace = true"
    );
}

#[test]
fn lib_rs_forbids_unsafe_and_denies_panicking_constructs() {
    let lib = fs::read_to_string(crate_root().join("src/lib.rs")).unwrap();
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must forbid unsafe code"
    );
    let deny_start = lib
        .find("deny(")
        .expect("src/lib.rs must carry a crate-level deny(...) list");
    let deny_block = &lib[deny_start..];
    let deny_block = &deny_block[..deny_block.find(')').unwrap()];
    for lint in DENIED_LINTS {
        assert!(deny_block.contains(lint), "src/lib.rs does not deny {lint}");
    }
    assert!(
        lib.contains("#![cfg_attr(\n    not(test),\n    deny("),
        "the deny list applies to library code (everything but unit tests)"
    );
}

#[test]
fn no_source_line_reaches_io_clocks_threads_or_escapes_the_lints() {
    let mut violations = Vec::new();
    for (file, line, code) in code_lines() {
        // The crate-level lint attribute itself mentions the lints it denies.
        if file.ends_with("lib.rs") && code.trim_start().starts_with("clippy::") {
            continue;
        }
        for symbol in FORBIDDEN_SOURCE {
            // `forbid(unsafe_code)` is the one allowed mention of unsafe.
            if *symbol == "unsafe" && code.contains("forbid(unsafe_code)") {
                continue;
            }
            if code.contains(symbol) {
                violations.push(format!("{file}:{line}: `{symbol}` in `{}`", code.trim()));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "purity violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn every_use_names_an_allowed_root() {
    let mut violations = Vec::new();
    for (file, line, code) in code_lines() {
        let trimmed = code.trim_start();
        let Some(path) = trimmed
            .strip_prefix("pub use ")
            .or_else(|| trimmed.strip_prefix("pub(crate) use "))
            .or_else(|| trimmed.strip_prefix("use "))
        else {
            continue;
        };
        if !ALLOWED_USE_ROOTS.iter().any(|root| path.starts_with(root)) {
            violations.push(format!("{file}:{line}: use {path}"));
        }
    }
    assert!(
        violations.is_empty(),
        "imports outside the allowlist:\n{}",
        violations.join("\n")
    );
}

#[test]
fn the_workspace_builds_this_crate_and_keeps_the_sidecar_adapter() {
    let root = crate_root().join("../..");
    let workspace = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(workspace.contains("\"crates/totem-matter\""));
    assert!(workspace.contains("\"crates/totem-adapter-matter\""));
}

/// The few TOML shapes this test reads, without adding a TOML dependency to the crate.
mod toml_lite {
    pub struct Table {
        sections: Vec<(String, Vec<(String, String)>)>,
    }

    pub fn parse(text: &str) -> Table {
        let mut sections: Vec<(String, Vec<(String, String)>)> = vec![(String::new(), vec![])];
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                sections.push((
                    line.trim_matches(|c| c == '[' || c == ']').to_string(),
                    vec![],
                ));
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim().split('.').next().unwrap().trim().to_string();
                sections
                    .last_mut()
                    .unwrap()
                    .1
                    .push((key, value.trim().to_string()));
            }
        }
        Table { sections }
    }

    impl Table {
        pub fn section_names(&self) -> Vec<String> {
            self.sections.iter().map(|(n, _)| n.clone()).collect()
        }

        pub fn section_keys(&self, name: &str) -> Vec<String> {
            let mut keys: Vec<String> = self
                .sections
                .iter()
                .filter(|(n, _)| n == name)
                .flat_map(|(_, kv)| kv.iter().map(|(k, _)| k.clone()))
                .collect();
            keys.sort();
            keys
        }

        pub fn get(&self, section: &str, key: &str) -> Option<String> {
            self.sections
                .iter()
                .filter(|(n, _)| n == section)
                .flat_map(|(_, kv)| kv.iter())
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        }
    }
}
