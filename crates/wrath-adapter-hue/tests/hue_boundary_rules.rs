//! Boundary audits for the Hue adapter's pure functional core and imperative shell.
//!
//! `src/pure_codec.rs` is the security and reasoning boundary: it turns untrusted bridge
//! documents into Wrath paths, schemas, facts and outbound CLIP v2 payloads. It must therefore
//! be a function from values to values and nothing else. `src/adapter.rs` is the only place
//! effects happen, and it must not hold a second copy of the Hue model.
//!
//! These tests are textual (so a future edit cannot quietly reintroduce an effect) plus
//! behavioural (replay, determinism and adversarial inputs).

use std::fs;
use std::path::{Path, PathBuf};

use wrath_adapter_hue::clip::{
    ClipColorTempUpdate, ClipColorTemperature, ClipDevice, ClipDimming, ClipDimmingUpdate,
    ClipEventContainer, ClipEventItem, ClipLight, ClipLightUpdate, ClipMetadata, ClipMirekSchema,
    ClipOn, ClipResourceRef, ClipRoom,
};
use wrath_adapter_hue::pure_codec::{
    reduce, HueEffect, HueFact, HueInput, HueReducer, HueResourceType, HueSchema, HueState,
};
use wrath_adapter_sdk::schemas::{BrightnessState, ColorTempState, SwitchState};

/// The complete set of `use` roots permitted in `src/pure_codec.rs` production code.
const PURE_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "self",
    "crate::clip",
    "crate::color",
    "crate::readings",
    "serde",
    "serde_json",
    "std::collections",
    "wrath_adapter_sdk",
];

/// Tokens forbidden on **every** line of `src/pure_codec.rs`, comments and doc comments
/// included, so a comment can never quietly advertise an effect the code is not allowed to
/// have.
const PURE_FORBIDDEN: &[&str] = &[
    "tokio",
    "reqwest",
    "parking_lot",
    "tracing",
    "chrono",
    "Utc::now",
    "std::fs",
    "std::net",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "std::cell",
    "Mutex",
    "RwLock",
    "RefCell",
    "Cell<",
    "Cell::",
    "OnceLock",
    "OnceCell",
    "LazyLock",
    "Atomic",
    "static mut",
    "thread_local!",
    "async",
    "await",
    "unsafe",
    "HashMap",
    "HashSet",
    "RandomState",
    "wrath_core",
    "SchemaName",
    "Arc<",
    "Arc::",
    "rand::",
    "uuid::",
    "url::",
    "Instant",
    "SystemTime",
    "sleep",
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
    "include!",
    "#[path",
    "std::path",
    "std::os",
    "std::backtrace",
    "std::panic",
    "assert_ne!(",
    "unwrap_err(",
    "expect_err(",
    "todo!",
    "unimplemented!",
    "unreachable!",
    "AdapterApp",
    "AdapterRuntime",
    "HttpClient",
    "ThingHandle",
    "HandlerResponse",
    "RequestContext",
    "mount_thing",
    "emit_typed",
    "schemas::switch",
    "schemas::brightness",
    "schemas::color_temp",
];

/// Tokens that would let `src/pure_codec.rs` production code abort the process.
const PURE_PANIC_FORBIDDEN: &[&str] = &[
    "unwrap(",
    "expect(",
    "panic!",
    "unreachable!",
    "todo!",
    "unimplemented!",
    "assert!(",
    "assert_eq!(",
    ".unwrap_or_else(|| panic",
];

/// Tokens that would mean `src/adapter.rs` re-derives the Hue model or encodes a CLIP v2
/// payload itself instead of delegating to the pure core.
const SHELL_FORBIDDEN: &[&str] = &[
    "Mutex",
    "RwLock",
    "ClipLightUpdate::switch",
    "ClipLightUpdate::brightness",
    "ClipLightUpdate::color_temp",
    "ClipLightUpdate::alert_breathe",
    "ClipDeviceIdentifyUpdate::identify",
    "slugify_segment",
    "short_id_suffix",
    "extract_state_facts",
    "color_temp_to_mirek",
    "level_to_hue_brightness",
    "hue_brightness_to_level",
    "mirek_to_kelvin",
    "HueRegistry",
    "MountedLight",
    "MountedRoom",
    "ControlPlan",
    "LightTarget",
    "resolve_control_plan",
    "ClipEventContainer",
];

/// Tokens that would mean `src/adapter.rs` keeps a second copy of the projection, a parallel
/// path index, or its own payload encoding. Checked structurally alongside the positive
/// requirements that it builds and drives the pure reducer.
const SHELL_STRUCTURALLY_FORBIDDEN: &[&str] = &[
    "json!",
    "BTreeMap",
    "HashMap",
    "rtype",
    ".metadata",
    "serde_json",
    "handles",
];

/// The complete set of `use` roots permitted in `src/clip.rs` production code.
const CLIP_ALLOWED_USE_ROOTS: &[&str] = &["serde", "wrath_adapter_sdk"];

/// Tokens forbidden in the production region of `src/clip.rs`.
///
/// `clip.rs` is pure wire types and unit conversions: no I/O, no async, no clock, no locks and
/// no nondeterminism. It is deliberately *not* held to the no-panic audit, because it
/// legitimately slices a string.
const CLIP_FORBIDDEN: &[&str] = &[
    "tokio",
    "reqwest",
    "parking_lot",
    "tracing",
    "chrono",
    "Utc::now",
    "std::fs",
    "std::net",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::time",
    "std::sync",
    "std::cell",
    "Mutex",
    "RwLock",
    "RefCell",
    "Cell<",
    "Cell::",
    "OnceLock",
    "OnceCell",
    "LazyLock",
    "Atomic",
    "static mut",
    "thread_local!",
    "async",
    "await",
    "unsafe",
    "HashMap",
    "HashSet",
    "RandomState",
    "Arc<",
    "Arc::",
    "rand::",
    "uuid::",
    "url::",
    "Instant",
    "SystemTime",
    "sleep",
    "println!",
    "eprintln!",
    "print!",
    "eprint!",
    "dbg!",
    "include!",
    "#[path",
];

/// The only `wrath_adapter_sdk` items `src/pure_codec.rs` may name in a `use` line.
const PURE_SDK_IMPORTS: &[&str] = &[
    "BrightnessState",
    "ColorTempState",
    "IdentifyDuration",
    "IdentifyRequest",
    "SceneState",
    "SdkError",
    "SwitchState",
];

/// The functions the pure core's production region must actually define.
const PURE_REQUIRED_FUNCTIONS: &[&str] = &[
    "fn reduce",
    "fn apply",
    "fn plan_switch",
    "fn plan_brightness",
    "fn plan_color_temp",
    "fn plan_identify",
];

/// The clippy lints `src/lib.rs` must deny on the `pure_codec` module declaration.
const PURE_DENIED_LINTS: &[&str] = &[
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
];

/// The other pure modules the core may lean on: colour science and sensor readings.
///
/// They are held to the same rules as the core's production code (no effects, no panics,
/// panic-freedom lints denied on their module declarations) and may import only from
/// [`SUPPORT_ALLOWED_USE_ROOTS`].
const PURE_SUPPORT_MODULES: &[&str] = &["src/color.rs", "src/readings.rs"];

/// The complete set of `use` roots permitted in [`PURE_SUPPORT_MODULES`] production code.
const SUPPORT_ALLOWED_USE_ROOTS: &[&str] = &[
    "super",
    "crate::clip",
    "crate::color",
    "serde",
    "wrath_adapter_sdk::traits",
];

/// Personal absolute path prefixes that must never appear in this public repository.
///
/// Built from fragments so this audit file does not itself contain the literal it forbids.
const PERSONAL_PATH_PREFIXES: &[&str] = &[concat!("/", "Users", "/"), concat!("/", "home", "/")];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = crate_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

/// Every line of `source`, comments and blank lines included.
fn all_lines(source: &str) -> Vec<(usize, &str)> {
    source.lines().enumerate().collect()
}

/// The production region: everything before the first `#[cfg(test)]` line.
fn production_region(source: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    for (index, line) in source.lines().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        out.push((index + 1, line));
    }
    out
}

/// Production-region lines that carry code (comments and blank lines removed).
fn production_code_lines(source: &str) -> Vec<(usize, &str)> {
    production_region(source)
        .into_iter()
        .filter(|(_, line)| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("//")
        })
        .collect()
}

fn assert_absent(source_name: &str, lines: &[(usize, &str)], forbidden: &[&str]) {
    for (number, line) in lines {
        for needle in forbidden {
            assert!(
                !line.contains(needle),
                "{source_name}:{number} must not contain {needle:?}:\n    {}",
                line.trim()
            );
        }
    }
}

fn use_statements(source: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, raw) in production_region(source) {
        let line_no = index;
        let trimmed = raw.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some((start_line, buf)) = current.as_mut() {
            buf.push(' ');
            buf.push_str(trimmed);
            if trimmed.contains(';') {
                out.push((*start_line, buf.clone()));
                current = None;
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("pub use ")
            .or_else(|| trimmed.strip_prefix("use "))
        {
            if rest.contains(';') {
                out.push((line_no, rest.to_string()));
            } else {
                current = Some((line_no, rest.to_string()));
            }
        }
    }
    out
}

fn root_allowed(path: &str, allowed: &[&str]) -> bool {
    let path = path.trim().trim_end_matches(';').trim();
    allowed.iter().any(|root| {
        path == *root
            || path.starts_with(&format!("{root}::"))
            || path.starts_with(&format!("{root} "))
    })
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

/// Bytes that make a dotted-quad candidate part of a longer token (so `1.2.3.4.5` and
/// `v1.2.3.4` are not mistaken for an address).
fn is_context_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Parses a dotted-quad IPv4 literal starting at `start`, returning it with its length.
fn parse_quad_at(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if start > 0 && is_context_byte(bytes[start - 1]) {
        return None;
    }

    let mut cursor = start;
    for position in 0..4 {
        let group_start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        let digits = cursor - group_start;
        if digits == 0 || digits > 3 {
            return None;
        }
        let group = std::str::from_utf8(&bytes[group_start..cursor]).ok()?;
        if group.parse::<u16>().ok()? > 255 {
            return None;
        }
        if position < 3 {
            if cursor >= bytes.len() || bytes[cursor] != b'.' {
                return None;
            }
            cursor += 1;
        }
    }

    if cursor < bytes.len() && is_context_byte(bytes[cursor]) {
        return None;
    }
    let text = std::str::from_utf8(&bytes[start..cursor]).ok()?.to_string();
    Some((text, cursor - start))
}

/// Every dotted-quad IPv4 literal on one line.
fn dotted_quads(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut found = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        match parse_quad_at(bytes, index) {
            Some((text, len)) => {
                found.push(text);
                index += len;
            }
            None => index += 1,
        }
    }
    found
}

#[test]
fn pure_codec_has_no_io_async_clock_or_locks() {
    let source = read("src/pure_codec.rs");
    assert_absent("src/pure_codec.rs", &all_lines(&source), PURE_FORBIDDEN);
}

#[test]
fn pure_codec_imports_only_from_the_allowlist() {
    let source = read("src/pure_codec.rs");
    let imports = use_statements(&source);
    assert!(
        !imports.is_empty(),
        "the pure core must declare its imports explicitly"
    );
    for (line, stmt) in imports {
        assert!(
            root_allowed(&stmt, PURE_ALLOWED_USE_ROOTS),
            "src/pure_codec.rs:{line} imports `{stmt}`, which is outside the pure allowlist \
             {PURE_ALLOWED_USE_ROOTS:?}"
        );
    }
}

#[test]
fn pure_codec_production_code_cannot_panic() {
    let source = read("src/pure_codec.rs");
    let lines = production_code_lines(&source);
    assert!(!lines.is_empty(), "the pure core must have production code");
    assert_absent("src/pure_codec.rs", &lines, PURE_PANIC_FORBIDDEN);
}

#[test]
fn pure_codec_names_only_value_types_from_the_sdk() {
    let source = read("src/pure_codec.rs");
    let mut seen = 0usize;
    for (line, stmt) in use_statements(&source) {
        let trimmed = stmt.trim().trim_end_matches(';').trim();
        let Some(rest) = trimmed.strip_prefix("wrath_adapter_sdk") else {
            continue;
        };
        seen += 1;
        assert!(
            rest.starts_with("::"),
            "src/pure_codec.rs:{line} must not blanket-import the SDK root: `{stmt}`"
        );
        let inner = rest
            .trim_start_matches("::")
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .trim();
        let mut names: Vec<&str> = inner
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names, PURE_SDK_IMPORTS,
            "src/pure_codec.rs:{line} may only name {PURE_SDK_IMPORTS:?}: `{stmt}`"
        );
    }
    assert!(
        seen > 0,
        "the pure core must import its state types from the SDK"
    );
}

#[test]
fn pure_codec_keeps_one_trailing_test_module_and_defines_its_algebra() {
    let source = read("src/pure_codec.rs");
    let lines: Vec<&str> = source.lines().collect();
    let positions: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim() == "#[cfg(test)]")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "src/pure_codec.rs must declare exactly one #[cfg(test)] module, saw {positions:?}"
    );
    let at = positions[0];
    assert_eq!(
        lines.get(at + 1).map(|line| line.trim()),
        Some("mod tests {"),
        "the #[cfg(test)] line must be immediately followed by `mod tests`"
    );
    assert_eq!(
        lines.last().map(|line| line.trim()),
        Some("}"),
        "the test module must be the last top-level item in src/pure_codec.rs"
    );
    for (offset, line) in lines.iter().enumerate().skip(at + 2) {
        let trimmed = line.trim();
        assert!(
            trimmed.is_empty() || line.starts_with(' ') || trimmed == "}",
            "src/pure_codec.rs:{} is a top-level item after the test module:\n    {}",
            offset + 1,
            trimmed
        );
    }

    let production = production_code_lines(&source)
        .into_iter()
        .map(|(_, line)| line)
        .collect::<Vec<&str>>()
        .join("\n");
    for required in PURE_REQUIRED_FUNCTIONS {
        assert!(
            production.contains(required),
            "src/pure_codec.rs production code must define `{required}`"
        );
    }
}

#[test]
fn clip_production_code_has_no_io_async_clock_or_locks() {
    let source = read("src/clip.rs");
    let lines = production_code_lines(&source);
    assert!(!lines.is_empty(), "src/clip.rs must have production code");
    assert_absent("src/clip.rs", &lines, CLIP_FORBIDDEN);
}

#[test]
fn clip_imports_only_from_the_allowlist() {
    let source = read("src/clip.rs");
    let imports = use_statements(&source);
    assert!(
        !imports.is_empty(),
        "src/clip.rs must declare its imports explicitly"
    );
    for (line, stmt) in imports {
        assert!(
            root_allowed(&stmt, CLIP_ALLOWED_USE_ROOTS),
            "src/clip.rs:{line} imports `{stmt}`, which is outside the clip allowlist \
             {CLIP_ALLOWED_USE_ROOTS:?}"
        );
    }
}

#[test]
fn pure_support_modules_have_no_effects_and_cannot_panic() {
    for module in PURE_SUPPORT_MODULES {
        let source = read(module);
        let lines = production_code_lines(&source);
        assert!(!lines.is_empty(), "{module} must have production code");
        assert_absent(module, &lines, CLIP_FORBIDDEN);
        assert_absent(module, &lines, PURE_PANIC_FORBIDDEN);
        for forbidden in ["wrath_core", "SchemaName", "HttpClient", "ThingHandle"] {
            assert_absent(module, &lines, &[forbidden]);
        }
        for (line, stmt) in use_statements(&source) {
            assert!(
                root_allowed(&stmt, SUPPORT_ALLOWED_USE_ROOTS),
                "{module}:{line} imports `{stmt}`, outside {SUPPORT_ALLOWED_USE_ROOTS:?}"
            );
        }
    }
}

#[test]
fn lib_rs_denies_panicking_lints_on_the_pure_support_modules() {
    let source = read("src/lib.rs");
    let flattened = source.split_whitespace().collect::<Vec<&str>>().join(" ");
    for module in ["color", "readings"] {
        let declaration = format!("pub mod {module};");
        let at = flattened
            .find(&declaration)
            .unwrap_or_else(|| panic!("src/lib.rs must declare {declaration}"));
        let window = &flattened[at.saturating_sub(400)..at];
        let start = window
            .rfind("#[cfg_attr(")
            .unwrap_or_else(|| panic!("{declaration} must carry a #[cfg_attr(...)]"));
        let attribute = &window[start..];
        assert!(attribute.contains("not(test)"), "{attribute}");
        for lint in PURE_DENIED_LINTS {
            assert!(
                attribute.contains(lint),
                "src/lib.rs must deny {lint} on {declaration}: {attribute}"
            );
        }
    }
}

#[test]
fn shell_registers_only_standard_sdk_schemas() {
    for module in ["src/adapter.rs", "src/payloads.rs"] {
        let source = read(module);
        assert_absent(module, &production_code_lines(&source), &["Schema::new", "json!"]);
    }
}

#[test]
fn pure_codec_is_substantial() {
    let source = read("src/pure_codec.rs");
    let lines = production_code_lines(&source);
    assert!(
        lines.len() > 700,
        "the pure core audit must see real code, saw only {} production lines",
        lines.len()
    );
}

#[test]
fn shell_holds_no_parallel_model() {
    let source = read("src/adapter.rs");
    assert_absent("src/adapter.rs", &all_lines(&source), SHELL_FORBIDDEN);
    assert_absent(
        "src/adapter.rs",
        &all_lines(&source),
        SHELL_STRUCTURALLY_FORBIDDEN,
    );
    assert!(
        source.contains("pure_codec"),
        "src/adapter.rs must delegate to the pure core"
    );
    // Structural, not a denylist of old names: the shell must build the reducer and drive it.
    assert!(
        source.contains("HueReducer::new"),
        "src/adapter.rs must construct the pure reducer with HueReducer::new"
    );
    assert!(
        source.contains(".reduce("),
        "src/adapter.rs must drive the pure reducer with .reduce("
    );
}

#[test]
fn lib_rs_denies_panicking_lints_on_the_pure_module() {
    let source = read("src/lib.rs");
    let flattened = source.split_whitespace().collect::<Vec<&str>>().join(" ");
    let at = flattened
        .find("pub mod pure_codec;")
        .expect("src/lib.rs must declare the pure_codec module");
    let window_start = at.saturating_sub(400);
    let attribute = &flattened[window_start..at];
    let attribute_start = attribute
        .rfind("#[cfg_attr(")
        .expect("src/lib.rs must carry a #[cfg_attr(...)] on the pure_codec module declaration");
    let attribute = &attribute[attribute_start..];
    assert!(
        attribute.contains("not(test)"),
        "the pure_codec lint attribute must be gated on not(test): {attribute}"
    );
    assert!(
        attribute.contains("deny("),
        "the pure_codec lint attribute must deny the panic-freedom lints: {attribute}"
    );
    for lint in PURE_DENIED_LINTS {
        assert!(
            attribute.contains(lint),
            "src/lib.rs must deny {lint} on the pure_codec module declaration: {attribute}"
        );
    }
}

#[test]
fn no_personal_absolute_path_in_the_crate() {
    for relative_dir in ["src", "tests"] {
        for (label, source) in rust_sources_in(relative_dir) {
            for (number, line) in source.lines().enumerate() {
                for needle in PERSONAL_PATH_PREFIXES {
                    assert!(
                        !line.contains(needle),
                        "{label}:{} leaks a personal absolute path:\n    {}",
                        number + 1,
                        line.trim()
                    );
                }
            }
        }
    }
}

#[test]
fn pure_codec_hard_codes_no_ipv4_literal() {
    let source = read("src/pure_codec.rs");
    let mut offenders: Vec<(usize, String, String)> = Vec::new();
    for (number, line) in all_lines(&source) {
        for literal in dotted_quads(line) {
            offenders.push((number, literal, line.trim().to_string()));
        }
    }
    assert!(
        offenders.is_empty(),
        "src/pure_codec.rs must hard-code no IPv4 literal, found {offenders:?}"
    );
}

// ---------------------------------------------------------------------------
// Behavioural audits
// ---------------------------------------------------------------------------

fn cref(rid: &str, rtype: &str) -> ClipResourceRef {
    ClipResourceRef {
        rid: rid.to_string(),
        rtype: rtype.to_string(),
    }
}

fn meta(name: &str) -> ClipMetadata {
    ClipMetadata {
        name: name.to_string(),
        archetype: None,
        ..Default::default()
    }
}

fn device(id: &str, name: &str, lights: &[&str]) -> ClipDevice {
    ClipDevice {
        id: id.to_string(),
        metadata: meta(name),
        services: lights.iter().map(|rid| cref(rid, "light")).collect(),
    }
}

fn room(id: &str, name: &str, children: &[&str], grouped: Option<&str>) -> ClipRoom {
    ClipRoom {
        id: id.to_string(),
        metadata: meta(name),
        children: children.iter().map(|rid| cref(rid, "device")).collect(),
        services: grouped
            .map(|rid| vec![cref(rid, "grouped_light")])
            .unwrap_or_default(),
    }
}

fn mirek_state(
    mirek: Option<u32>,
    valid: Option<bool>,
    bounds: Option<(u32, u32)>,
) -> ClipColorTemperature {
    ClipColorTemperature {
        mirek,
        mirek_valid: valid,
        mirek_schema: bounds.map(|(mirek_minimum, mirek_maximum)| ClipMirekSchema {
            mirek_minimum,
            mirek_maximum,
        }),
    }
}

fn light(
    id: &str,
    name: &str,
    owner: Option<&str>,
    dimming: Option<f64>,
    color_temperature: Option<ClipColorTemperature>,
) -> ClipLight {
    ClipLight {
        id: id.to_string(),
        owner: owner.map(|rid| cref(rid, "device")),
        metadata: meta(name),
        on: Some(ClipOn { on: true }),
        dimming: dimming.map(|brightness| ClipDimming {
            brightness,
            min_dim_level: None,
        }),
        color_temperature,
        ..Default::default()
    }
}

fn item(id: &str, rtype: &str) -> ClipEventItem {
    ClipEventItem {
        id: id.to_string(),
        rtype: rtype.to_string(),
        owner: None,
        metadata: None,
        children: Vec::new(),
        services: Vec::new(),
        on: None,
        dimming: None,
        color_temperature: None,
        ..Default::default()
    }
}

fn container(event_type: &str, data: Vec<ClipEventItem>) -> ClipEventContainer {
    ClipEventContainer {
        id: Some("evt".to_string()),
        event_type: event_type.to_string(),
        data,
    }
}

fn topology() -> (Vec<ClipDevice>, Vec<ClipRoom>, Vec<ClipLight>) {
    let devices = vec![
        device("dev-alpha-desk", "Desk Device", &["light-desk"]),
        device("dev-alpha-floor", "Floor Device", &["light-floor"]),
        // Two devices in different rooms both claim `light-shared`, which carries no owner, so
        // the room it lands in is decided purely by device iteration order.
        device("dev-alpha-shared", "Shared Device A", &["light-shared"]),
        device(
            "dev-beta-hall",
            "Hall Device",
            &["light-hall", "light-nook", "light-sill"],
        ),
        device("dev-beta-shared", "Shared Device B", &["light-shared"]),
        device("dev-solo", "Solo Device", &["light-solo"]),
    ];
    let rooms = vec![
        room(
            "room-alpha",
            "Zone Alpha",
            &["dev-alpha-desk", "dev-alpha-floor", "dev-alpha-shared"],
            Some("gl-alpha"),
        ),
        // The fan-out room: three member lights, no grouped_light service.
        room(
            "room-beta",
            "Zone Beta",
            &["dev-beta-hall", "dev-beta-shared"],
            None,
        ),
    ];
    let lights = vec![
        light(
            "light-desk",
            "Desk Lamp",
            Some("dev-alpha-desk"),
            Some(80.0),
            Some(mirek_state(Some(333), Some(true), Some((153, 500)))),
        ),
        light(
            "light-floor",
            "Floor Lamp",
            Some("dev-alpha-floor"),
            Some(25.0),
            None,
        ),
        light(
            "light-hall",
            "Hall Bulb",
            Some("dev-beta-hall"),
            Some(50.0),
            None,
        ),
        light(
            "light-nook",
            "Nook Bulb",
            Some("dev-beta-hall"),
            Some(35.0),
            None,
        ),
        light("light-sill", "Sill Bulb", Some("dev-beta-hall"), None, None),
        light("light-shared", "Shared Lamp", None, Some(15.0), None),
        light(
            "light-solo",
            "Standalone Lamp",
            Some("dev-solo"),
            None,
            None,
        ),
        // Deliberate name collision with the unassigned light above.
        light("light-dup", "Standalone Lamp", None, Some(10.0), None),
    ];
    (devices, rooms, lights)
}

/// One fixed script covering discovery, every SSE frame kind and every request kind.
fn script() -> Vec<HueInput> {
    let (devices, rooms, lights) = topology();

    let mut update_light = item("light-desk", "light");
    update_light.on = Some(ClipOn { on: false });
    update_light.dimming = Some(ClipDimming {
        brightness: 42.5,
        min_dim_level: None,
    });
    update_light.color_temperature = Some(mirek_state(Some(250), Some(true), None));

    let mut update_grouped = item("gl-alpha", "grouped_light");
    update_grouped.on = Some(ClipOn { on: false });
    update_grouped.dimming = Some(ClipDimming {
        brightness: 10.0,
        min_dim_level: None,
    });

    let mut add_accent = item("light-accent", "light");
    add_accent.owner = Some(cref("dev-beta-hall", "device"));
    add_accent.metadata = Some(meta("Accent Lamp"));
    add_accent.on = Some(ClipOn { on: true });
    add_accent.dimming = Some(ClipDimming {
        brightness: 60.0,
        min_dim_level: None,
    });

    let mut dup_add = item("light-desk", "light");
    dup_add.owner = Some(cref("dev-alpha-desk", "device"));
    dup_add.metadata = Some(meta("Desk Lamp"));
    dup_add.on = Some(ClipOn { on: false });

    let mut add_room = item("room-gamma", "room");
    add_room.metadata = Some(meta("Zone Gamma"));
    add_room.services = vec![cref("gl-gamma", "grouped_light")];

    let mut add_device = item("dev-gamma", "device");
    add_device.metadata = Some(meta("Gamma Device"));
    add_device.services = vec![cref("light-gamma", "light")];

    vec![
        HueInput::Discovered {
            devices,
            rooms,
            lights,
        },
        HueInput::SseFrame {
            containers: vec![
                container("update", vec![update_light, update_grouped]),
                container("add", vec![add_device, add_room, add_accent, dup_add]),
                container(
                    "delete",
                    vec![
                        item("light-accent", "light"),
                        item("light-unknown", "light"),
                    ],
                ),
                container("update", vec![item("light-unknown", "light")]),
                container("update", vec![item("gl-nothing", "grouped_light")]),
                container("nonsense", vec![item("light-desk", "light")]),
                container("update", vec![]),
            ],
        },
        HueInput::SwitchRequest {
            path: "/hue/rooms/zone-alpha".to_string(),
            on: false,
        },
        HueInput::SwitchRequest {
            path: "/hue/rooms/zone-beta".to_string(),
            on: false,
        },
        HueInput::SwitchRequest {
            path: "/hue/rooms/nowhere".to_string(),
            on: true,
        },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-beta".to_string(),
            level: 0.5,
        },
        HueInput::BrightnessRequest {
            path: "/hue/lights/standalone-lamp".to_string(),
            level: 0.5,
        },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-beta".to_string(),
            level: f64::NAN,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha".to_string(),
            kelvin: 4000,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-beta".to_string(),
            kelvin: 4000,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 3000,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 0,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 4000,
            mireds: Some(0),
        },
    ]
}

fn run_script() -> Vec<Vec<HueEffect>> {
    let mut reducer = HueReducer::new("/hue");
    script()
        .into_iter()
        .map(|input| reducer.reduce(input))
        .collect()
}

/// The exact effect sequence every step of [`script`] must produce, as a literal.
///
/// This is a golden trace: any change to path allocation, effect order, schema selection
/// or payload encoding shows up here as a diff rather than as a silently accepted
/// self-comparison.
fn golden_trace() -> Vec<Vec<HueEffect>> {
    vec![
        vec![
            HueEffect::MountThing {
                path: "/hue/rooms/zone-alpha".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::ColorTemp,
                    HueSchema::Name,
                ],
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-beta".to_string(),
                schemas: vec![HueSchema::Switch, HueSchema::Brightness, HueSchema::Name],
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::ColorTemp,
                    HueSchema::Name,
                    HueSchema::Availability,
                    HueSchema::Identify,
                ],
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-alpha/floor-lamp".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::Name,
                    HueSchema::Availability,
                    HueSchema::Identify,
                ],
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-beta/hall-bulb".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::Name,
                    HueSchema::Availability,
                    HueSchema::Identify,
                ],
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-beta/nook-bulb".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::Name,
                    HueSchema::Availability,
                    HueSchema::Identify,
                ],
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-beta/sill-bulb".to_string(),
                schemas: vec![HueSchema::Switch, HueSchema::Name, HueSchema::Availability, HueSchema::Identify],
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-alpha/shared-lamp".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::Name,
                    HueSchema::Availability,
                    HueSchema::Identify,
                ],
            },
            HueEffect::MountThing {
                path: "/hue/lights/standalone-lamp".to_string(),
                schemas: vec![HueSchema::Switch, HueSchema::Name, HueSchema::Availability, HueSchema::Identify],
            },
            HueEffect::MountThing {
                path: "/hue/lights/standalone-lamp-ghtdup".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::Name,
                    HueSchema::Availability,
                    HueSchema::Identify,
                ],
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha".to_string(),
                fact: HueFact::Name("Zone Alpha".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta".to_string(),
                fact: HueFact::Name("Zone Beta".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::Name("Desk Lamp".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.8 }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::ColorTemp(ColorTempState {
                    kelvin: 3003,
                    mireds: Some(333),
                }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/floor-lamp".to_string(),
                fact: HueFact::Name("Floor Lamp".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/floor-lamp".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/floor-lamp".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.25 }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/hall-bulb".to_string(),
                fact: HueFact::Name("Hall Bulb".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/hall-bulb".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/hall-bulb".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.5 }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/nook-bulb".to_string(),
                fact: HueFact::Name("Nook Bulb".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/nook-bulb".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/nook-bulb".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.35 }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/sill-bulb".to_string(),
                fact: HueFact::Name("Sill Bulb".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/sill-bulb".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/shared-lamp".to_string(),
                fact: HueFact::Name("Shared Lamp".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/shared-lamp".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/shared-lamp".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.15 }),
            },
            HueEffect::EmitFact {
                path: "/hue/lights/standalone-lamp".to_string(),
                fact: HueFact::Name("Standalone Lamp".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/lights/standalone-lamp".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/lights/standalone-lamp-ghtdup".to_string(),
                fact: HueFact::Name("Standalone Lamp".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/lights/standalone-lamp-ghtdup".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/lights/standalone-lamp-ghtdup".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.1 }),
            },
        ],
        vec![
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::Switch(SwitchState { on: false }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.425 }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::ColorTemp(ColorTempState {
                    kelvin: 4000,
                    mireds: Some(250),
                }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha".to_string(),
                fact: HueFact::Switch(SwitchState { on: false }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.1 }),
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-gamma".to_string(),
                schemas: vec![HueSchema::Switch, HueSchema::Brightness, HueSchema::Name],
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-gamma".to_string(),
                fact: HueFact::Name("Zone Gamma".to_string()),
            },
            HueEffect::MountThing {
                path: "/hue/rooms/zone-beta/accent-lamp".to_string(),
                schemas: vec![
                    HueSchema::Switch,
                    HueSchema::Brightness,
                    HueSchema::Name,
                    HueSchema::Availability,
                    HueSchema::Identify,
                ],
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/accent-lamp".to_string(),
                fact: HueFact::Name("Accent Lamp".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/accent-lamp".to_string(),
                fact: HueFact::Switch(SwitchState { on: true }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-beta/accent-lamp".to_string(),
                fact: HueFact::Brightness(BrightnessState { level: 0.6 }),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::Name("Desk Lamp".to_string()),
            },
            HueEffect::EmitFact {
                path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
                fact: HueFact::Switch(SwitchState { on: false }),
            },
        ],
        vec![
            HueEffect::PutClip {
                resource_type: HueResourceType::GroupedLight,
                resource_id: "gl-alpha".to_string(),
                update: ClipLightUpdate {
                    on: Some(ClipOn { on: false }),
                    dimming: None,
                    color_temperature: None,
                    ..Default::default()
                },
            },
            HueEffect::Confirmed {
                fact: HueFact::Switch(SwitchState { on: false }),
            },
        ],
        vec![
            HueEffect::PutClip {
                resource_type: HueResourceType::Light,
                resource_id: "light-hall".to_string(),
                update: ClipLightUpdate {
                    on: Some(ClipOn { on: false }),
                    dimming: None,
                    color_temperature: None,
                    ..Default::default()
                },
            },
            HueEffect::PutClip {
                resource_type: HueResourceType::Light,
                resource_id: "light-nook".to_string(),
                update: ClipLightUpdate {
                    on: Some(ClipOn { on: false }),
                    dimming: None,
                    color_temperature: None,
                    ..Default::default()
                },
            },
            HueEffect::PutClip {
                resource_type: HueResourceType::Light,
                resource_id: "light-sill".to_string(),
                update: ClipLightUpdate {
                    on: Some(ClipOn { on: false }),
                    dimming: None,
                    color_temperature: None,
                    ..Default::default()
                },
            },
            HueEffect::Confirmed {
                fact: HueFact::Switch(SwitchState { on: false }),
            },
        ],
        vec![HueEffect::Rejected {
            code: "resource_not_found".to_string(),
            message: "no active Hue resource mounted at '/hue/rooms/nowhere'".to_string(),
        }],
        vec![
            HueEffect::PutClip {
                resource_type: HueResourceType::Light,
                resource_id: "light-hall".to_string(),
                update: ClipLightUpdate {
                    on: Some(ClipOn { on: true }),
                    dimming: Some(ClipDimmingUpdate { brightness: 50.0 }),
                    color_temperature: None,
                    ..Default::default()
                },
            },
            HueEffect::PutClip {
                resource_type: HueResourceType::Light,
                resource_id: "light-nook".to_string(),
                update: ClipLightUpdate {
                    on: Some(ClipOn { on: true }),
                    dimming: Some(ClipDimmingUpdate { brightness: 50.0 }),
                    color_temperature: None,
                    ..Default::default()
                },
            },
            HueEffect::Confirmed {
                fact: HueFact::Brightness(BrightnessState { level: 0.5 }),
            },
        ],
        vec![HueEffect::Rejected {
            code: "unsupported_capability".to_string(),
            message: "light at '/hue/lights/standalone-lamp' does not support dimming".to_string(),
        }],
        vec![HueEffect::Rejected {
            code: "invalid_brightness".to_string(),
            message: "brightness level NaN must be finite and within [0.0, 1.0]".to_string(),
        }],
        vec![
            HueEffect::PutClip {
                resource_type: HueResourceType::GroupedLight,
                resource_id: "gl-alpha".to_string(),
                update: ClipLightUpdate {
                    on: None,
                    dimming: None,
                    color_temperature: Some(ClipColorTempUpdate { mirek: 250 }),
                    ..Default::default()
                },
            },
            HueEffect::Confirmed {
                fact: HueFact::ColorTemp(ColorTempState {
                    kelvin: 4000,
                    mireds: Some(250),
                }),
            },
        ],
        vec![HueEffect::Rejected {
            code: "unsupported_capability".to_string(),
            message: "room at '/hue/rooms/zone-beta' has no color-temperature capable lights"
                .to_string(),
        }],
        vec![
            HueEffect::PutClip {
                resource_type: HueResourceType::Light,
                resource_id: "light-desk".to_string(),
                update: ClipLightUpdate {
                    on: None,
                    dimming: None,
                    color_temperature: Some(ClipColorTempUpdate { mirek: 333 }),
                    ..Default::default()
                },
            },
            HueEffect::Confirmed {
                fact: HueFact::ColorTemp(ColorTempState {
                    kelvin: 3003,
                    mireds: Some(333),
                }),
            },
        ],
        vec![HueEffect::Rejected {
            code: "invalid_color_temp".to_string(),
            message: "kelvin 0 must be within [1000, 20000]".to_string(),
        }],
        vec![HueEffect::Rejected {
            code: "invalid_color_temp".to_string(),
            message: "mireds must be greater than 0".to_string(),
        }],
    ]
}

#[test]
fn deterministic_replay() {
    // The replayed script must match the golden trace exactly, effect for effect.
    let first = run_script();
    assert_eq!(
        first,
        golden_trace(),
        "replaying the fixed script must reproduce the golden trace"
    );

    // The free algebra must agree with the stateful wrapper at every single step.
    let mut stateful = HueReducer::new("/hue");
    let mut free_state = HueState::new("/hue");
    for input in script() {
        let expected = stateful.reduce(input.clone());
        let (next, actual) = reduce(free_state, input);
        free_state = next;
        assert_eq!(
            expected, actual,
            "the free algebra and the stateful reducer must agree"
        );
    }

    // The script must actually exercise every effect kind, or this audit proves nothing.
    let flat: Vec<&HueEffect> = first.iter().flatten().collect();
    assert!(flat
        .iter()
        .any(|effect| matches!(effect, HueEffect::MountThing { .. })));
    assert!(flat
        .iter()
        .any(|effect| matches!(effect, HueEffect::EmitFact { .. })));
    assert!(flat
        .iter()
        .any(|effect| matches!(effect, HueEffect::PutClip { .. })));
    assert!(flat
        .iter()
        .any(|effect| matches!(effect, HueEffect::Confirmed { .. })));
    assert!(flat
        .iter()
        .any(|effect| matches!(effect, HueEffect::Rejected { .. })));

    // Mounts come first, facts afterwards, for a discovery snapshot.
    let discovery = &first[0];
    let last_mount = discovery
        .iter()
        .rposition(|effect| matches!(effect, HueEffect::MountThing { .. }))
        .expect("discovery must mount something");
    let first_fact = discovery
        .iter()
        .position(|effect| matches!(effect, HueEffect::EmitFact { .. }))
        .expect("discovery must emit initial facts");
    assert!(
        last_mount < first_fact,
        "all mounts must precede all initial facts"
    );

    // The grouped-light room and the fan-out room must both appear in the script.
    assert!(flat.iter().any(|effect| matches!(
        effect,
        HueEffect::PutClip {
            resource_type: HueResourceType::GroupedLight,
            ..
        }
    )));
    assert!(flat.iter().any(|effect| matches!(
        effect,
        HueEffect::PutClip {
            resource_type: HueResourceType::Light,
            ..
        }
    )));
}

#[test]
fn replay_is_stable_across_repeated_fresh_runs() {
    let baseline = run_script();
    for _ in 0..4 {
        assert_eq!(baseline, run_script());
    }
}

fn reject_code(effects: &[HueEffect]) -> Option<&str> {
    match effects.first() {
        Some(HueEffect::Rejected { code, .. }) => Some(code.as_str()),
        _ => None,
    }
}

#[test]
fn adversarial_inputs_never_panic() {
    let mut reducer = HueReducer::new("/hue");
    let (devices, rooms, lights) = topology();
    let discovery = reducer.reduce(HueInput::Discovered {
        devices,
        rooms,
        lights,
    });

    let mut mount_paths: Vec<String> = discovery
        .iter()
        .filter_map(|effect| match effect {
            HueEffect::MountThing { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    let mut put_ids: Vec<String> = Vec::new();

    // Hostile names: empty, whitespace-only, emoji and slash-heavy.
    let hostile_lights = vec![
        light("adv-empty", "", None, None, None),
        light("adv-blank", "   \t  ", None, None, None),
        light("adv-emoji", "\u{1F4A1}\u{1F319}", None, None, None),
        light("adv-slashes", "///a//b///c///", None, None, None),
        light("adv-empty", "duplicate id", None, None, None),
        light("adv-no-owner", "No Owner", None, None, None),
        light(
            "adv-invalid-mirek",
            "Invalid Mirek",
            None,
            None,
            Some(mirek_state(Some(300), Some(false), None)),
        ),
        light(
            "adv-zero-mirek",
            "Zero Mirek",
            None,
            None,
            Some(mirek_state(Some(0), Some(true), None)),
        ),
        light(
            "adv-max-mirek",
            "Max Mirek",
            None,
            None,
            Some(mirek_state(Some(u32::MAX), Some(true), None)),
        ),
        light(
            "adv-inverted-bounds",
            "Inverted Bounds",
            None,
            None,
            Some(mirek_state(Some(300), Some(true), Some((500, 153)))),
        ),
        light(
            "adv-huge-dimming",
            "Huge Dimming",
            None,
            Some(f64::INFINITY),
            None,
        ),
    ];

    let adversarial: Vec<HueInput> = vec![
        HueInput::Discovered {
            devices: vec![device("adv-dev", "Adversarial Device", &["adv-empty"])],
            rooms: vec![
                room("adv-room", "Adversarial Room", &["adv-dev"], None),
                room("adv-room", "Adversarial Room", &["adv-dev"], Some("gl-adv")),
            ],
            lights: hostile_lights,
        },
        HueInput::SseFrame {
            containers: vec![
                container("update", vec![item("adv-empty", "light")]),
                container("update", vec![item("adv-unknown", "unknown_rtype")]),
                container("update", vec![item("gl-unmapped", "grouped_light")]),
                container("add", vec![item("adv-new", "motion")]),
                container("add", vec![]),
                container("delete", vec![item("adv-unknown", "light")]),
                container("delete", vec![item("adv-room", "room")]),
                container("delete", vec![item("adv-unknown", "bridge")]),
                container("unknown-event", vec![item("adv-empty", "light")]),
            ],
        },
        HueInput::SseFrame { containers: vec![] },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            level: f64::NAN,
        },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            level: f64::INFINITY,
        },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            level: f64::NEG_INFINITY,
        },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            level: -1.0,
        },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            level: 2.0,
        },
        HueInput::BrightnessRequest {
            path: "/hue/lights/does-not-exist".to_string(),
            level: 0.5,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 0,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 1,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 999,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 1_000_000,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 4000,
            mireds: Some(0),
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 4000,
            mireds: Some(u32::MAX),
        },
        HueInput::ColorTempRequest {
            path: "/hue/lights/inverted-bounds".to_string(),
            kelvin: 4000,
            mireds: None,
        },
        HueInput::ColorTempRequest {
            path: "/hue/lights/does-not-exist".to_string(),
            kelvin: 4000,
            mireds: None,
        },
        HueInput::SwitchRequest {
            path: "/hue/lights/does-not-exist".to_string(),
            on: true,
        },
    ];

    let mut seen_rejects = 0usize;
    for input in adversarial {
        // A step that deletes a resource (or re-runs discovery) may legitimately mount the same
        // path twice: a re-added id gets its remembered path back, and a repeated discovery
        // re-mounts what it already tracks so a restarted runtime gets its Things back.
        let re_mount_step = match &input {
            HueInput::Discovered { .. } => true,
            HueInput::SseFrame { containers } => containers
                .iter()
                .any(|container| container.event_type == "delete"),
            _ => false,
        };
        let effects = reducer.reduce(input);
        let mut step_mounts: Vec<String> = Vec::new();
        for effect in &effects {
            match effect {
                HueEffect::MountThing { path, .. } => {
                    step_mounts.push(path.clone());
                    mount_paths.push(path.clone());
                }
                HueEffect::PutClip { resource_id, .. } => put_ids.push(resource_id.clone()),
                _ => {}
            }
        }
        if !re_mount_step {
            let mut unique_step = step_mounts.clone();
            unique_step.sort();
            unique_step.dedup();
            assert_eq!(
                unique_step.len(),
                step_mounts.len(),
                "two mounts in one step share a path: {step_mounts:?}"
            );
        }
        if let Some(HueEffect::Rejected { .. }) = effects.first() {
            assert_eq!(
                effects.len(),
                1,
                "a rejection must be the only effect produced"
            );
            seen_rejects += 1;
        }
    }
    assert!(
        seen_rejects >= 8,
        "the adversarial script must exercise rejection paths, saw {seen_rejects}"
    );

    // Hostile-path assertions: every path handed to the shell must be a valid Wrath path
    // inside the owned prefix.
    assert!(
        !mount_paths.is_empty(),
        "the adversarial batch must mount something"
    );
    for path in &mount_paths {
        assert!(
            wrath_core::Path::new(path).is_ok(),
            "adversarial mount path is not a valid Wrath path: {path}"
        );
        assert!(
            path.starts_with("/hue/"),
            "adversarial mount path escapes the owned prefix: {path}"
        );
    }

    // Every resource id the shell would interpolate into a PUT URL path must be inert.
    assert!(
        !put_ids.is_empty(),
        "the adversarial batch must produce at least one accepted PUT"
    );
    for id in &put_ids {
        assert!(
            !id.is_empty(),
            "an accepted PUT carried an empty resource id"
        );
        assert!(
            id.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "an accepted PUT carried an unsafe resource id: {id}"
        );
    }
}

#[test]
fn adversarial_rejects_carry_the_expected_codes() {
    let mut reducer = HueReducer::new("/hue");
    let (devices, rooms, lights) = topology();
    reducer.reduce(HueInput::Discovered {
        devices,
        rooms,
        lights,
    });

    for level in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 2.0] {
        let effects = reducer.reduce(HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            level,
        });
        assert_eq!(reject_code(&effects), Some("invalid_brightness"), "{level}");
        assert_eq!(effects.len(), 1);
    }

    for kelvin in [0u32, 1, 999, 1_000_000] {
        let effects = reducer.reduce(HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin,
            mireds: None,
        });
        assert_eq!(
            reject_code(&effects),
            Some("invalid_color_temp"),
            "{kelvin}"
        );
        assert_eq!(effects.len(), 1);
    }

    let zero_mireds = reducer.reduce(HueInput::ColorTempRequest {
        path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
        kelvin: 4000,
        mireds: Some(0),
    });
    assert_eq!(reject_code(&zero_mireds), Some("invalid_color_temp"));
    assert_eq!(zero_mireds.len(), 1);

    let unknown = reducer.reduce(HueInput::SwitchRequest {
        path: "/hue/rooms/does-not-exist".to_string(),
        on: true,
    });
    assert_eq!(reject_code(&unknown), Some("resource_not_found"));
    assert_eq!(unknown.len(), 1);

    // A light with no colour temperature rejects without touching the bridge.
    let no_ct = reducer.reduce(HueInput::ColorTempRequest {
        path: "/hue/rooms/zone-alpha/floor-lamp".to_string(),
        kelvin: 4000,
        mireds: None,
    });
    assert_eq!(reject_code(&no_ct), Some("unsupported_capability"));
    assert_eq!(no_ct.len(), 1);

    // A fan-out room with no colour-temperature capable member rejects the same way.
    let room_no_ct = reducer.reduce(HueInput::ColorTempRequest {
        path: "/hue/rooms/zone-beta".to_string(),
        kelvin: 4000,
        mireds: None,
    });
    assert_eq!(reject_code(&room_no_ct), Some("unsupported_capability"));
    assert_eq!(room_no_ct.len(), 1);
}

#[test]
fn requests_never_mutate_state() {
    let mut reducer = HueReducer::new("/hue");
    let (devices, rooms, lights) = topology();
    reducer.reduce(HueInput::Discovered {
        devices,
        rooms,
        lights,
    });

    let before = reducer.state().clone();
    let inputs = vec![
        HueInput::SwitchRequest {
            path: "/hue/rooms/zone-alpha".to_string(),
            on: true,
        },
        HueInput::BrightnessRequest {
            path: "/hue/rooms/zone-beta".to_string(),
            level: 0.25,
        },
        HueInput::ColorTempRequest {
            path: "/hue/rooms/zone-alpha/desk-lamp".to_string(),
            kelvin: 4000,
            mireds: None,
        },
        HueInput::SwitchRequest {
            path: "/hue/lights/nope".to_string(),
            on: false,
        },
    ];
    for input in inputs {
        reducer.reduce(input);
    }

    assert_eq!(
        format!("{:?}", before),
        format!("{:?}", reducer.state()),
        "requests must never mutate projection state"
    );
}

#[test]
fn state_accessors_agree_with_the_emitted_mounts() {
    let mut reducer = HueReducer::new("/hue");
    let effects = reducer.reduce(HueInput::Discovered {
        devices: topology().0,
        rooms: topology().1,
        lights: topology().2,
    });

    let mut mounted: Vec<String> = effects
        .iter()
        .filter_map(|effect| match effect {
            HueEffect::MountThing { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    let mut expected = reducer.state().mounted_paths();
    mounted.sort();
    expected.sort();
    assert_eq!(
        mounted, expected,
        "every mount effect must be reflected in the path map"
    );
    assert_eq!(reducer.state().owned_prefix(), "/hue");
    assert_eq!(
        reducer.state().room_path("room-alpha"),
        Some("/hue/rooms/zone-alpha")
    );
    assert!(reducer.state().is_light_mounted("light-desk"));
    assert!(!reducer.state().is_light_mounted("light-nope"));
    assert!(reducer.state().is_room_mounted("room-beta"));

    // The name collision really did get a disambiguated path.
    let collision = reducer
        .state()
        .light_path("light-dup")
        .expect("the colliding light must be mounted");
    assert_ne!(collision, "/hue/lights/standalone-lamp");
    assert!(collision.starts_with("/hue/lights/standalone-lamp-"));
}

#[test]
fn schema_and_fact_shapes_are_stable() {
    let mut reducer = HueReducer::new("/hue");
    let effects = reducer.reduce(HueInput::Discovered {
        devices: topology().0,
        rooms: topology().1,
        lights: topology().2,
    });

    let schemas_for = |path: &str| -> Option<Vec<HueSchema>> {
        effects.iter().find_map(|effect| match effect {
            HueEffect::MountThing { path: p, schemas } if p == path => Some(schemas.clone()),
            _ => None,
        })
    };

    assert_eq!(
        schemas_for("/hue/rooms/zone-alpha"),
        Some(vec![
            HueSchema::Switch,
            HueSchema::Brightness,
            HueSchema::ColorTemp,
            HueSchema::Name
        ])
    );
    assert_eq!(
        schemas_for("/hue/rooms/zone-beta"),
        Some(vec![HueSchema::Switch, HueSchema::Brightness, HueSchema::Name])
    );
    assert_eq!(
        schemas_for("/hue/rooms/zone-alpha/desk-lamp"),
        Some(vec![
            HueSchema::Switch,
            HueSchema::Brightness,
            HueSchema::ColorTemp,
            HueSchema::Name,
            HueSchema::Availability,
            HueSchema::Identify
        ])
    );
    assert_eq!(
        schemas_for("/hue/lights/standalone-lamp"),
        Some(vec![HueSchema::Switch, HueSchema::Name, HueSchema::Availability, HueSchema::Identify])
    );

    // Facts are emitted name, then switch, brightness, and colour temperature, per light.
    let desk_facts: Vec<&HueFact> = effects
        .iter()
        .filter_map(|effect| match effect {
            HueEffect::EmitFact { path, fact } if path == "/hue/rooms/zone-alpha/desk-lamp" => {
                Some(fact)
            }
            _ => None,
        })
        .collect();
    assert_eq!(desk_facts.len(), 4);
    assert!(matches!(desk_facts[0], HueFact::Name(_)));
    assert!(matches!(desk_facts[1], HueFact::Switch(_)));
    assert!(matches!(desk_facts[2], HueFact::Brightness(_)));
    assert!(matches!(desk_facts[3], HueFact::ColorTemp(_)));
}
