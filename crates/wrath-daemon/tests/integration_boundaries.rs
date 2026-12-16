//! The boundary every integration shares, applied to every `crates/wrath-adapter-*` folder on
//! disk, so a new integration is covered the moment it exists, with no file of its own.
//!
//! Every integration:
//!
//! - reaches Wrath only through the platform crates in [`PLATFORM`]: never the core directly,
//!   the hub, the server, the CLI, the client, the registry or the WebAssembly host;
//! - depends on another integration only when it declares that it stacks on it, in
//!   `[package.metadata.wrath] stacks-on`, and every declared entry is a real dependency;
//! - is a workspace member and takes the workspace lints, so `unsafe` does not compile;
//! - keeps out of its production code a module loaded from another path (`#[path]`,
//!   `include!`), global mutable state (`static mut`, `thread_local!`) and an IPv4 address
//!   that is routable on the internet.
//!
//! An integration whose `src/lib.rs` gates a shell behind `#[cfg(feature = "host")]` is split,
//! and the half compiled without that feature is its pure core. For a split integration:
//!
//! - the manifest turns `host` on by default, takes the SDK with `default-features = false`,
//!   lets `host` enable every optional dependency, and makes optional every dependency the
//!   pure core does not name, so only what the pure core needs builds without `host`;
//! - the pure core (every module `lib.rs` does not gate, and `lib.rs` itself) holds no effect
//!   ([`EFFECTS`]), reaches the SDK only through its pure algebra and payload types (the names
//!   `wrath-adapter-sdk` re-exports from `pure` and `schemas`, except `TypedSchema`), uses no
//!   core type, holds no raw vault handle (`secret://`), and names no host-only dependency and
//!   no host-gated module.
//!
//! Comments and `#[cfg(test)]` code are not production code. Per-crate tests stay only for
//! what is particular to one crate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Wrath crates an integration may depend on, and why.
const PLATFORM: &[(&str, &str)] = &[
    (
        "wrath-adapter-sdk",
        "the public adapter API; it re-exports the core types",
    ),
    (
        "wrath-adapter-vault",
        "the secret broker the SDK's interpreter is built on",
    ),
    (
        "wrath-media-proxy",
        "carries camera streams out of band, beside the bus",
    ),
];

/// Each native integration shell may depend on its own sans-IO protocol core crate, and no other.
const OWNED_PROTOCOL_CORE: &[(&str, &str)] = &[
    ("wrath-adapter-matter", "wrath-matter"),
    ("wrath-adapter-zigbee", "wrath-zigbee"),
];

/// Integrations that are themselves platform, with the Wrath crates each may use instead.
const PLATFORM_ITSELF: &[(&str, &[&str], &str)] = &[
    (
        "wrath-adapter-sdk",
        &["wrath-core", "wrath-adapter-vault", "wrath-protocol", "wrath-traits"],
        "the SDK wraps the core, brokers vault secrets and shares the trait catalog, color codec and room layout",
    ),
    (
        "wrath-adapter-vault",
        &["wrath-core"],
        "the SDK depends on the vault, so the vault cannot depend on the SDK",
    ),
];

/// Names that give code a clock, I/O, a lock, a task, a random source, global state, output
/// or unordered iteration: none may appear in a pure core. Matched as whole names.
const EFFECTS: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "std::env",
    "std::thread",
    "std::io",
    "std::time",
    "std::sync",
    "std::cell",
    "std::os",
    "std::path",
    "core::cell",
    "core::sync",
    "tokio",
    "reqwest",
    "hyper",
    "axum",
    "tower",
    "parking_lot",
    "tracing",
    "log::",
    "rand",
    "getrandom",
    "futures",
    "futures_util",
    "async_trait",
    "rumqttc",
    "tungstenite",
    "tokio_tungstenite",
    "socket2",
    "mio",
    "ureq",
    "async",
    "await",
    "Mutex",
    "RwLock",
    "RefCell",
    "Cell",
    "OnceCell",
    "OnceLock",
    "LazyLock",
    "Arc",
    "static mut",
    "thread_local!",
    "SystemTime",
    "Instant",
    "Utc::now",
    "Local::now",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "HashMap",
    "HashSet",
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
];

/// Production-code names no integration may hold, and why.
const NEVER_IN_PRODUCTION: &[(&str, &str)] = &[
    (
        "#[path",
        "loads a module from another path, out of sight of these checks",
    ),
    (
        "include!",
        "pastes in source from another path, out of sight of these checks",
    ),
    ("static mut", "global mutable state"),
    ("thread_local!", "global mutable state"),
];

/// The vault's one module a pure core may name: the secret value type.
const VAULT_PURE_MODULES: &[&str] = &["secret"];

/// Pure-core files that may name core value types, and why. Schema registration is never one.
const CORE_VALUES_IN_PURE_CORE: &[(&str, &str)] = &[(
    "crates/wrath-adapter-alarm/src/config.rs",
    "the pure reducer validates and compares Thing paths and principals, which are core values",
)];

/// IPv4 literals that are not internet addresses but match the pattern anyway, and why.
const NOT_ADDRESSES: &[(&str, &str, &str)] = &[(
    "crates/wrath-adapter-homekit/src/setup_uri.rs",
    "4.2.1.2",
    "a section number of the HomeKit Accessory Protocol specification",
)];

fn workspace_root() -> PathBuf {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
    manifest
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
                    .is_some_and(|name| name.starts_with("wrath-adapter-"))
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

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn manifest_of(dir: &Path) -> toml::Table {
    read(&dir.join("Cargo.toml"))
        .parse()
        .expect("Cargo.toml is TOML")
}

/// The tables that declare normal dependencies: `[dependencies]` and every
/// `[target.*.dependencies]`.
fn dependency_tables(manifest: &toml::Table) -> Vec<&toml::Table> {
    let mut tables = Vec::new();
    if let Some(table) = manifest.get("dependencies").and_then(toml::Value::as_table) {
        tables.push(table);
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            if let Some(table) = target.get("dependencies").and_then(toml::Value::as_table) {
                tables.push(table);
            }
        }
    }
    tables
}

/// Names of the normal and build dependencies.
fn normal_dependencies(manifest: &toml::Table) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = dependency_tables(manifest)
        .into_iter()
        .flat_map(|table| table.keys().cloned())
        .collect();
    let mut add = |table: Option<&toml::Value>| {
        if let Some(table) = table.and_then(toml::Value::as_table) {
            names.extend(table.keys().cloned());
        }
    };
    add(manifest.get("build-dependencies"));
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            add(target.get("build-dependencies"));
        }
    }
    names
}

fn stacks_on(manifest: &toml::Table) -> BTreeSet<String> {
    manifest
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("wrath"))
        .and_then(|wrath| wrath.get("stacks-on"))
        .and_then(toml::Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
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

    for dep in deps.iter().filter(|dep| dep.starts_with("wrath-")) {
        let allowed = match own_platform {
            Some((_, allowed, _)) => allowed.contains(&dep.as_str()),
            None if integrations.contains(dep) && !PLATFORM.iter().any(|(p, _)| p == dep) => {
                declared.contains(dep)
            }
            None => {
                PLATFORM.iter().any(|(platform, _)| platform == dep)
                    || OWNED_PROTOCOL_CORE
                        .iter()
                        .any(|(adapter, core)| *adapter == name && *core == dep)
            }
        };
        if !allowed {
            let why = if integrations.contains(dep) {
                "another integration, not declared in [package.metadata.wrath] stacks-on"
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

/// One line of a Rust file with its comments removed. `text` keeps string and character
/// literals; `code` empties them, so a name inside a string is not code.
#[derive(Debug, Clone)]
struct Line {
    number: usize,
    code: String,
    text: String,
}

/// Splits a Rust file into [`Line`]s.
fn lex(source: &str) -> Vec<Line> {
    #[derive(PartialEq)]
    enum State {
        Code,
        LineComment,
        BlockComment(usize),
        Str,
        RawStr(usize),
        Char,
    }
    let chars: Vec<char> = source.chars().collect();
    let mut lines = vec![Line {
        number: 1,
        code: String::new(),
        text: String::new(),
    }];
    let mut state = State::Code;
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        let next = chars.get(index + 1).copied();
        let line = lines.last_mut().expect("a current line");
        if c == '\n' {
            if state == State::LineComment {
                state = State::Code;
            }
            let number = line.number + 1;
            lines.push(Line {
                number,
                code: String::new(),
                text: String::new(),
            });
            index += 1;
            continue;
        }
        match state {
            State::Code => {
                let mut previous = line.text.chars().rev();
                let last = previous.next();
                let before_last = previous.next();
                let previous_is_name = last.is_some_and(is_name_char)
                    && !(last == Some('b') && !before_last.is_some_and(is_name_char));
                if c == '/' && next == Some('/') {
                    state = State::LineComment;
                } else if c == '/' && next == Some('*') {
                    state = State::BlockComment(1);
                    index += 1;
                } else if c == '"' {
                    line.code.push('"');
                    line.text.push('"');
                    state = State::Str;
                } else if c == 'r'
                    && !previous_is_name
                    && matches!(next, Some('"') | Some('#'))
                    && {
                        let hashes = chars[index + 1..].iter().take_while(|&&h| h == '#').count();
                        chars.get(index + 1 + hashes) == Some(&'"')
                    }
                {
                    let hashes = chars[index + 1..].iter().take_while(|&&h| h == '#').count();
                    line.code.push('"');
                    line.text.push('"');
                    state = State::RawStr(hashes);
                    index += hashes + 1;
                } else if c == '\'' {
                    let is_char = match next {
                        Some('\\') => true,
                        Some(_) => chars.get(index + 2) == Some(&'\''),
                        None => false,
                    };
                    line.code.push('\'');
                    line.text.push('\'');
                    if is_char {
                        state = State::Char;
                    }
                } else {
                    line.code.push(c);
                    line.text.push(c);
                }
            }
            State::LineComment => {}
            State::BlockComment(depth) => {
                if c == '*' && next == Some('/') {
                    state = if depth == 1 {
                        State::Code
                    } else {
                        State::BlockComment(depth - 1)
                    };
                    index += 1;
                } else if c == '/' && next == Some('*') {
                    state = State::BlockComment(depth + 1);
                    index += 1;
                }
            }
            State::Str | State::Char => {
                let end = if state == State::Str { '"' } else { '\'' };
                if c == '\\' {
                    line.text.push(c);
                    if let Some(escaped) = next.filter(|&n| n != '\n') {
                        line.text.push(escaped);
                        index += 1;
                    }
                } else if c == end {
                    line.code.push(c);
                    line.text.push(c);
                    state = State::Code;
                } else {
                    line.text.push(c);
                }
            }
            State::RawStr(hashes) => {
                let closes = c == '"'
                    && chars[index + 1..]
                        .iter()
                        .take(hashes)
                        .filter(|&&h| h == '#')
                        .count()
                        == hashes;
                if closes {
                    line.code.push('"');
                    line.text.push('"');
                    state = State::Code;
                    index += hashes;
                } else {
                    line.text.push(c);
                }
            }
        }
        index += 1;
    }
    lines
}

fn is_test_gate(attribute: &str) -> bool {
    attribute.starts_with("#[cfg(test)]") || attribute.starts_with("#[cfg(all(test")
}

fn is_host_gate(attribute: &str) -> bool {
    attribute.starts_with("#[cfg(")
        && attribute.contains("feature = \"host\"")
        && !attribute.contains("not(")
}

/// The lines left once every item behind an attribute `gated` accepts is dropped.
fn without_gated(lines: &[Line], gated: impl Fn(&str) -> bool) -> Vec<Line> {
    let mut kept = Vec::new();
    let mut depth: i64 = 0;
    let mut pending: Option<i64> = None;
    let mut skipping: Option<i64> = None;
    for line in lines {
        let opens = line.code.matches('{').count() as i64;
        let closes = line.code.matches('}').count() as i64;
        let trimmed = line.text.trim();
        if pending.is_none() && skipping.is_none() && gated(trimmed) {
            pending = Some(depth);
        }
        depth += opens - closes;
        if let Some(base) = pending {
            if opens > 0 {
                pending = None;
                if depth > base {
                    skipping = Some(base);
                }
            } else if line.code.trim_end().ends_with(';') {
                pending = None;
            }
            continue;
        }
        if let Some(base) = skipping {
            if depth <= base {
                skipping = None;
            }
            continue;
        }
        kept.push(line.clone());
    }
    kept
}

fn production(lines: &[Line]) -> Vec<Line> {
    without_gated(lines, is_test_gate)
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Byte offsets where `name` occurs as a whole name in `code`.
fn occurrences(code: &str, name: &str) -> Vec<usize> {
    let starts_with_name = name.chars().next().is_some_and(is_name_char);
    let ends_with_name = name.chars().next_back().is_some_and(is_name_char);
    code.match_indices(name)
        .filter(|(at, _)| {
            let before = code[..*at].chars().next_back();
            let after = code[at + name.len()..].chars().next();
            !(starts_with_name && before.is_some_and(is_name_char))
                && !(ends_with_name && after.is_some_and(is_name_char))
        })
        .map(|(at, _)| at)
        .collect()
}

fn contains_name(code: &str, name: &str) -> bool {
    !occurrences(code, name).is_empty()
}

/// The names one `use` tree or path imports right after `prefix::`: `a` for `prefix::a::b`,
/// `a` and `b` for `prefix::{a::c, b}`, `*` for a glob.
fn first_segments(after: &str) -> Vec<String> {
    let after = after.trim_start();
    if let Some(group) = after.strip_prefix('{') {
        let mut names = Vec::new();
        let mut depth = 0;
        let mut item = String::new();
        for c in group.chars() {
            match c {
                '{' => {
                    depth += 1;
                    item.push(c);
                }
                '}' if depth == 0 => break,
                '}' => {
                    depth -= 1;
                    item.push(c);
                }
                ',' if depth == 0 => {
                    names.push(std::mem::take(&mut item));
                }
                _ => item.push(c),
            }
        }
        names.push(item);
        return names
            .iter()
            .map(|item| leading_name(item.trim()))
            .filter(|name| !name.is_empty())
            .collect();
    }
    vec![leading_name(after)]
}

fn leading_name(text: &str) -> String {
    if text.starts_with('*') {
        return "*".to_string();
    }
    text.chars().take_while(|&c| is_name_char(c)).collect()
}

/// The names `pub use <module>::{...}` re-exports from `src/lib.rs` of a crate.
fn reexported_from(lib: &str, module: &str) -> BTreeSet<String> {
    let code: String = lex(lib)
        .into_iter()
        .map(|line| line.code)
        .collect::<Vec<_>>()
        .join("\n");
    let marker = format!("pub use {module}::");
    code.match_indices(&marker)
        .flat_map(|(at, _)| first_segments(&code[at + marker.len()..]))
        .collect()
}

/// What the SDK lets a pure core name: its pure algebra and the payload types of its schemas.
fn sdk_pure_names(root: &Path) -> BTreeSet<String> {
    let lib = read(&root.join("crates/wrath-adapter-sdk/src/lib.rs"));
    let mut names = reexported_from(&lib, "pure");
    names.extend(reexported_from(&lib, "schemas"));
    names.remove("TypedSchema");
    names.insert("pure".to_string());
    assert!(
        names.contains("PollAdapter") && names.contains("TemperatureReading"),
        "the SDK no longer re-exports its pure algebra and payload types from src/lib.rs"
    );
    names
}

/// How `src/lib.rs` declares each module: compiled always, only with `host`, or only in tests.
#[derive(Debug, Default, PartialEq)]
struct Modules {
    always: Vec<String>,
    host: Vec<String>,
}

fn modules(lib: &str) -> Modules {
    let text: Vec<String> = lex(lib).into_iter().map(|line| line.text).collect();
    let text = text.join("\n");
    let mut found = Modules::default();
    let mut attributes: Vec<String> = Vec::new();
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let trimmed = rest.trim_start();
        if let Some(attribute) = trimmed.strip_prefix("#[") {
            let end = attribute.find(']').map_or(attribute.len(), |end| end + 1);
            let words: Vec<&str> = attribute[..end].split_whitespace().collect();
            attributes.push(format!("#[{}", words.join(" ")));
            rest = &attribute[end..];
            continue;
        }
        let line_end = trimmed.find('\n').unwrap_or(trimmed.len());
        let line = trimmed[..line_end].trim();
        let declared = line
            .strip_prefix("pub ")
            .or_else(|| line.strip_prefix("pub(crate) "))
            .unwrap_or(line)
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'));
        if let Some(module) = declared {
            if attributes.iter().any(|gate| is_host_gate(gate)) {
                found.host.push(module.trim().to_string());
            } else if !attributes.iter().any(|gate| is_test_gate(gate)) {
                found.always.push(module.trim().to_string());
            }
        }
        if !line.is_empty() {
            attributes.clear();
        }
        rest = &trimmed[line_end..];
        if rest.starts_with('\n') {
            rest = &rest[1..];
        }
    }
    found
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
    files.sort();
    files
}

fn all_rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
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
    files.sort();
    files
}

/// The production code of a split integration's pure core, file by file.
fn pure_core(dir: &Path, modules: &Modules) -> Vec<(PathBuf, Vec<Line>)> {
    let src = dir.join("src");
    let lib = src.join("lib.rs");
    let mut files = vec![(
        lib.clone(),
        without_gated(&lex(&read(&lib)), |attribute| {
            is_test_gate(attribute) || is_host_gate(attribute)
        }),
    )];
    for module in &modules.always {
        for file in rust_files_of_module(&src, module) {
            let lines = without_gated(&lex(&read(&file)), |attribute| {
                is_test_gate(attribute) || is_host_gate(attribute)
            });
            files.push((file, lines));
        }
    }
    files
}

/// Everything one pure core must not name, as `(name, why)`.
struct PureRules {
    sdk_pure: BTreeSet<String>,
    optional: BTreeSet<String>,
    host_modules: Vec<String>,
}

fn pure_violations(file: &str, lines: &[Line], rules: &PureRules) -> Vec<String> {
    let mut found = Vec::new();
    for line in lines {
        if line.text.contains("secret://") {
            let entry = format!(
                "{file}:{}: `secret://` in the pure core: vault handles belong to the host shell",
                line.number
            );
            if !found.contains(&entry) {
                found.push(entry);
            }
        }
    }
    let joined: String = lines
        .iter()
        .map(|line| line.code.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let line_of = |offset: usize| {
        let index = joined[..offset].matches('\n').count();
        lines.get(index).map_or(0, |line| line.number)
    };
    let mut report = |offset: usize, what: &str, why: &str| {
        let entry = format!(
            "{file}:{}: `{what}` in the pure core: {why}",
            line_of(offset)
        );
        if !found.contains(&entry) {
            found.push(entry);
        }
    };
    for effect in EFFECTS {
        for at in occurrences(&joined, effect) {
            report(at, effect, "an effect belongs in the host shell");
        }
    }
    let core_values = CORE_VALUES_IN_PURE_CORE
        .iter()
        .any(|(path, _)| *path == file);
    for name in ["wrath_core", "TypedSchema"] {
        if core_values && name == "wrath_core" {
            continue;
        }
        for at in occurrences(&joined, name) {
            report(
                at,
                name,
                "core types and schema registration belong in the host shell",
            );
        }
    }
    let sdk = "wrath_adapter_sdk::";
    for at in occurrences(&joined, sdk) {
        for name in first_segments(&joined[at + sdk.len()..]) {
            if rules.sdk_pure.contains(&name) || (core_values && name == "wrath_core") {
                continue;
            }
            let why = if name == "schemas" || name == "wrath_core" {
                "core types and schema registration belong in the host shell"
            } else {
                "not part of the SDK's pure algebra or payload types"
            };
            report(at, &format!("{sdk}{name}"), why);
        }
    }
    let vault = "wrath_adapter_vault::";
    for at in occurrences(&joined, vault) {
        for name in first_segments(&joined[at + vault.len()..]) {
            if !VAULT_PURE_MODULES.contains(&name.as_str()) {
                report(
                    at,
                    &format!("{vault}{name}"),
                    "the vault broker is host-only",
                );
            }
        }
    }
    for dependency in &rules.optional {
        for pattern in [format!("{dependency}::"), format!("use {dependency}")] {
            for at in occurrences(&joined, &pattern) {
                report(
                    at,
                    dependency,
                    "an optional dependency, not compiled without the host feature",
                );
            }
        }
    }
    for module in &rules.host_modules {
        for pattern in [format!("crate::{module}"), format!("super::{module}")] {
            for at in occurrences(&joined, &pattern) {
                report(at, &pattern, "a module compiled only with the host feature");
            }
        }
    }
    found
}

/// Rule violations in a split integration's manifest.
fn layout_violations(name: &str, manifest: &toml::Table, pure_code: &str) -> Vec<String> {
    let mut found = Vec::new();
    let features = manifest.get("features").and_then(toml::Value::as_table);
    let list = |feature: &str| -> Vec<String> {
        features
            .and_then(|features| features.get(feature))
            .and_then(toml::Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| entry.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    if !list("default").iter().any(|feature| feature == "host") {
        found.push(format!(
            "{name}: [features] default must include \"host\"; the hub builds the shell"
        ));
    }
    let host = list("host");
    for table in dependency_tables(manifest) {
        for (dependency, spec) in table {
            let optional = spec
                .get("optional")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let ident = dependency.replace('-', "_");
            if dependency == "wrath-adapter-sdk"
                && spec.get("default-features").and_then(toml::Value::as_bool) != Some(false)
            {
                found.push(format!(
                    "{name}: wrath-adapter-sdk needs default-features = false, so the \
                     interpreter builds only with the host feature"
                ));
            }
            if optional {
                let enabled = host.iter().any(|entry| {
                    entry == &format!("dep:{dependency}")
                        || entry == dependency
                        || entry.starts_with(&format!("{dependency}/"))
                        || entry.starts_with(&format!("{dependency}?/"))
                });
                if !enabled {
                    found.push(format!(
                        "{name}: optional dependency {dependency} is not enabled by the host feature"
                    ));
                }
            } else if !contains_name(pure_code, &format!("{ident}::"))
                && !contains_name(pure_code, &format!("use {ident}"))
                && !contains_name(pure_code, &format!("extern crate {ident}"))
            {
                found.push(format!(
                    "{name}: dependency {dependency} is compiled without the host feature but \
                     the pure core never names it; make it optional and enable it from host \
                     (or drop it if nothing uses it)"
                ));
            }
        }
    }
    found
}

/// Dotted-quad IPv4 literals on a line, skipping longer dotted tokens such as versions.
fn dotted_quads(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let is_context = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-');
    let mut found = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        if !bytes[start].is_ascii_digit() || (start > 0 && is_context(bytes[start - 1])) {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
            end += 1;
        }
        let mut stop = end;
        while stop > start && bytes[stop - 1] == b'.' {
            stop -= 1;
        }
        let candidate = &line[start..stop];
        let parts: Vec<&str> = candidate.split('.').collect();
        let whole = end >= bytes.len() || !is_context(bytes[end]);
        if whole
            && parts.len() == 4
            && parts.iter().all(|part| {
                !part.is_empty() && part.len() <= 3 && part.parse::<u16>().is_ok_and(|n| n <= 255)
            })
        {
            found.push(candidate.to_string());
        }
        start = end.max(start + 1);
    }
    found
}

/// Whether an IPv4 address is one that names no host on the internet: this network,
/// private, shared, loopback, link-local, protocol assignments, documentation, benchmarking,
/// multicast, reserved or broadcast.
fn is_not_internet(literal: &str) -> bool {
    let octets: Vec<u16> = literal
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    let [a, b, c, _] = octets[..] else {
        return false;
    };
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

/// Rule violations every integration's production code is held to.
fn production_violations(root: &Path, dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for file in all_rust_files(&dir.join("src")) {
        let name = relative(root, &file);
        for line in production(&lex(&read(&file))) {
            if contains_name(&line.code, "wrath_protocol") {
                let shared_schema = file.ends_with("wrath-adapter-sdk/src/schemas.rs")
                    && matches!(
                        line.code.replace(char::is_whitespace, "").as_str(),
                        "pubusewrath_protocol::color::{parse_color_str,rgb_to_hs,ParsedColor};"
                            | "pubusewrath_protocol::rooms::layout;"
                    );
                if !shared_schema {
                    found.push(format!("{name}:{}: only the shared color codec and room layout belong in SDK schemas", line.number));
                }
            }
            for (token, why) in NEVER_IN_PRODUCTION {
                if contains_name(&line.code, token) {
                    found.push(format!("{name}:{}: `{token}`: {why}", line.number));
                }
            }
            for literal in dotted_quads(&line.text) {
                let named = NOT_ADDRESSES
                    .iter()
                    .any(|(path, quad, _)| *path == name && *quad == literal);
                if !is_not_internet(&literal) && !named {
                    found.push(format!(
                        "{name}:{}: IPv4 address {literal} is on the internet; use a \
                         documentation address (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)",
                        line.number
                    ));
                }
            }
        }
    }
    found
}

/// Every rule above, for one integration.
fn integration_violations(
    root: &Path,
    dir: &Path,
    integrations: &BTreeSet<String>,
    members: &BTreeSet<String>,
    sdk_pure: &BTreeSet<String>,
) -> (Vec<String>, bool) {
    let name = crate_name(dir);
    let manifest = manifest_of(dir);
    let mut failures = dependency_violations(&name, &manifest, integrations);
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

    let modules = modules(&read(&dir.join("src/lib.rs")));
    let split = !modules.host.is_empty();
    failures.extend(production_violations(root, dir));
    if !split {
        return (failures, false);
    }
    let optional: BTreeSet<String> = dependency_tables(&manifest)
        .into_iter()
        .flat_map(|table| table.iter())
        .filter(|(_, spec)| {
            spec.get("optional")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false)
        })
        .map(|(dependency, _)| dependency.replace('-', "_"))
        .collect();
    let rules = PureRules {
        sdk_pure: sdk_pure.clone(),
        optional,
        host_modules: modules.host.clone(),
    };
    let core = pure_core(dir, &modules);
    let mut pure_code = String::new();
    for (file, lines) in &core {
        failures.extend(pure_violations(&relative(root, file), lines, &rules));
        for line in lines {
            pure_code.push_str(&line.code);
            pure_code.push('\n');
        }
    }
    failures.extend(layout_violations(&name, &manifest, &pure_code));
    (failures, true)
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
    let sdk_pure = sdk_pure_names(&root);

    let mut failures = Vec::new();
    let mut split = 0;
    for dir in &dirs {
        let (found, is_split) =
            integration_violations(&root, dir, &integrations, &members, &sdk_pure);
        split += usize::from(is_split);
        failures.extend(found);
    }
    assert!(
        // The four split LAN adapters now run as scripts outside the Rust workspace.
        split >= 24,
        "only {split} crates split a pure core from a host shell"
    );
    for (path, _) in CORE_VALUES_IN_PURE_CORE {
        assert!(
            read(&root.join(path)).contains("wrath_core"),
            "{path} no longer names a core type: drop it from CORE_VALUES_IN_PURE_CORE"
        );
    }
    for (path, literal, _) in NOT_ADDRESSES {
        assert!(
            read(&root.join(path)).contains(literal),
            "{path} no longer holds {literal}: drop it from NOT_ADDRESSES"
        );
    }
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
/// normal dependencies when it resolves the workspace, so this names the rule in Wrath's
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
fn the_lexer_drops_comments_and_test_code_and_empties_strings() {
    let source = concat!(
        "use serde::Deserialize;\n",
        "// tokio in a comment\n",
        "/* std::fs\n in a block */\n",
        "fn decode() -> &'static str { \"tokio { and an Arc\" }\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    use tokio::time;\n",
        "}\n",
        "fn later() { let _ = std::fs::read(r#\"x\"#); let c = '{'; }\n",
    );
    let lines = production(&lex(source));
    let flagged: Vec<usize> = lines
        .iter()
        .filter(|line| {
            EFFECTS
                .iter()
                .any(|effect| contains_name(&line.code, effect))
        })
        .map(|line| line.number)
        .collect();
    assert_eq!(flagged, vec![10]);
    let decode = lines
        .iter()
        .find(|line| line.number == 5)
        .expect("line 5 is production code");
    assert!(decode.text.contains("tokio { and an Arc"));
    assert!(!decode.code.contains("tokio"));
    assert!(contains_name("let x: Arc<u8>;", "Arc"));
    assert!(!contains_name("InstantReplay", "Instant"));
    assert!(!contains_name("awaiting_ack", "await"));

    let lib = concat!(
        "pub mod codec;\n",
        "#[cfg(feature = \"host\")]\n",
        "#[cfg_attr(docsrs, doc(cfg(feature = \"host\")))]\n",
        "pub mod host;\n",
        "#[cfg(test)]\n",
        "mod fixtures;\n",
        "#[cfg_attr(\n    not(test),\n    deny(clippy::unwrap_used)\n)]\n",
        "mod util;\n",
        "#[cfg(feature = \"host\")]\n",
        "pub use host::{\n    Config,\n    build,\n};\n",
        "pub use codec::Codec;\n",
    );
    let found = modules(lib);
    assert_eq!(found.always, vec!["codec".to_string(), "util".to_string()]);
    assert_eq!(found.host, vec!["host".to_string()]);
    let pure: Vec<String> = without_gated(&lex(lib), |attribute| {
        is_test_gate(attribute) || is_host_gate(attribute)
    })
    .into_iter()
    .map(|line| line.code.trim().to_string())
    .filter(|line| !line.is_empty())
    .collect();
    assert!(pure.contains(&"pub use codec::Codec;".to_string()));
    assert!(!pure
        .iter()
        .any(|line| line.contains("Config") || line.contains("host")));
}

#[test]
fn the_pure_rules_see_what_they_forbid() {
    let rules = PureRules {
        sdk_pure: BTreeSet::from(["pure".to_string(), "ClockTick".to_string()]),
        optional: BTreeSet::from(["wrath_adapter_vault".to_string(), "url".to_string()]),
        host_modules: vec!["host".to_string()],
    };
    let source = concat!(
        "use wrath_adapter_sdk::pure::{PollAdapter, ThingDelta};\n",
        "use wrath_adapter_sdk::{ClockTick, wrath_core::Schema};\n",
        "use wrath_adapter_sdk::schemas;\n",
        "use crate::host::Config;\n",
        "fn f() { let _ = url::Url::parse(\"x\"); let _ = std::time::Instant::now(); }\n",
        "use wrath_adapter_vault::secret::SecretString;\n",
        "use wrath_adapter_vault::EgressBroker;\n",
    );
    let mut found: Vec<(usize, String)> = pure_violations("codec.rs", &lex(source), &rules)
        .iter()
        .map(|entry| {
            let (place, rest) = entry.split_once(": `").expect("file:line: `name`");
            let line = place.rsplit(':').next().and_then(|n| n.parse().ok());
            let name = rest.split('`').next().unwrap_or_default();
            (line.expect("a line number"), name.to_string())
        })
        .collect();
    found.sort();
    let expected: Vec<(usize, String)> = [
        (2, "wrath_adapter_sdk::wrath_core"),
        (2, "wrath_core"),
        (3, "wrath_adapter_sdk::schemas"),
        (4, "crate::host"),
        (5, "Instant"),
        (5, "std::time"),
        (5, "url"),
        (6, "wrath_adapter_vault"),
        (7, "wrath_adapter_vault"),
        (7, "wrath_adapter_vault::EgressBroker"),
    ]
    .into_iter()
    .map(|(line, name)| (line, name.to_string()))
    .collect();
    assert_eq!(found, expected);
    assert_eq!(
        dotted_quads("v1.2.3.4 10.0.0.1, 8.8.8.8/32 1.2.3.4.5"),
        vec!["10.0.0.1".to_string(), "8.8.8.8".to_string()]
    );
    assert!(!is_not_internet("8.8.8.8"));
    assert!(is_not_internet("203.0.113.7") && is_not_internet("100.100.100.200"));
}
