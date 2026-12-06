//! The web build draws on the GPU wherever the browser has one (#2). Over plain http on the
//! home network (`http://<hub address>:8787`) a page is not a secure context, so the browser
//! offers no WebGPU (`navigator.gpu` is missing). Rune then falls back to WebGL2, which needs no
//! secure context, but only when its `webgl` feature is on: without it Rune skips WebGL2 and
//! draws every frame on the CPU ("WebGPU adapter unavailable (HTTPS and WebGPU are required)"),
//! which in a browser running wasm without its JIT keeps a core busy and the app laggy.
//!
//! `web/check/plain-http.mjs` checks the same in a real browser; this catches the manifest
//! losing the feature without building for the web.

use std::fs;
use std::path::Path;

fn manifest() -> toml_edit::DocumentMut {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.parse().expect("Cargo.toml parses")
}

/// The features a dependency table (`[dependencies]` or a target's) turns on for `name`.
fn features(deps: Option<&toml_edit::Item>, name: &str) -> Vec<String> {
    deps.and_then(|deps| deps.get(name))
        .and_then(|dep| dep.get("features"))
        .and_then(toml_edit::Item::as_array)
        .map(|list| list.iter().filter_map(|f| f.as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

fn wasm_dependencies(doc: &toml_edit::DocumentMut) -> Option<&toml_edit::Item> {
    doc.get("target")?
        .as_table_like()?
        .iter()
        .find(|(cfg, _)| cfg.replace(' ', "") == "cfg(target_arch=\"wasm32\")")
        .and_then(|(_, table)| table.get("dependencies"))
}

#[test]
fn the_web_build_falls_back_to_webgl2_when_the_browser_has_no_webgpu() {
    let doc = manifest();
    let wasm = wasm_dependencies(&doc).expect("a [target.'cfg(target_arch = \"wasm32\")'.dependencies] table");
    let mut on = features(doc.get("dependencies"), "rune");
    on.extend(features(Some(wasm), "rune"));
    assert!(
        on.iter().any(|f| f == "webgl"),
        "the web build must turn on Rune's `webgl` feature, or a page opened over plain http draws on the CPU; rune features: {on:?}"
    );
}

#[test]
fn the_desktop_app_does_not_take_the_web_only_webgl_feature() {
    // WebGL2 is a browser API: the desktop app keeps Rune's native backends only.
    let doc = manifest();
    let everywhere = features(doc.get("dependencies"), "rune");
    assert!(!everywhere.iter().any(|f| f == "webgl"), "`webgl` belongs to the wasm32 dependencies only: {everywhere:?}");
}

#[test]
fn the_web_rune_is_the_same_rune_as_everywhere_else() {
    // The wasm32 entry only adds a feature: it names the same repository and revision, so
    // Cargo resolves one Rune for every target.
    let doc = manifest();
    let pick = |deps: Option<&toml_edit::Item>| {
        let dep = deps.and_then(|d| d.get("rune")).expect("rune dependency");
        let field = |k: &str| dep.get(k).and_then(toml_edit::Item::as_str).map(str::to_owned);
        (field("git"), field("rev"))
    };
    let doc_wasm = wasm_dependencies(&doc);
    assert_eq!(pick(doc_wasm), pick(doc.get("dependencies")));
}
