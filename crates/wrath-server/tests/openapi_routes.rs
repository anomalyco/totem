//! No hand-written endpoint outside the schema: the routes the hub's API server mounts and
//! the operations in `docs/openapi/v1.json` are the same set, method by method.
//!
//! The mounted set is read from this crate's own source: every `.route("<path>", ...)` call
//! outside `#[cfg(test)]` code, with the method routers chained inside it. Any other way of
//! mounting (`nest`, `nest_service`, `route_service`, `any`) fails the test, so the parser
//! cannot be silently bypassed. A second test fails when a crate outside this one mounts an
//! HTTP route, unless it is one of the listeners named below with the reason it is not part
//! of the hub's API.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Crates that serve HTTP on a listener of their own, and why it is not the hub's API.
const OTHER_LISTENERS: &[(&str, &str)] = &[
    (
        "crates/wrath-media-proxy/src/server.rs",
        "camera bytes on short-lived capability links, kept off the API and the bus by design",
    ),
    (
        "crates/wrath-adapter-federation/src/hub.rs",
        "the hub-to-hub link, a WebSocket between peers",
    ),
    (
        "crates/wrath-adapter-http/src/webhook.rs",
        "inbound webhooks whose routes the owner configures for the http integration",
    ),
    (
        "crates/wrath-adapter-presence/src/webhook.rs",
        "the presence integration's own webhook for phone location apps",
    ),
    (
        "crates/wrath-daemon/src/plugins/local/events.rs",
        "the UPnP event callback Sonos speakers call, a protocol Sonos defines",
    ),
];

const METHODS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("repository root")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The source with comments and `#[cfg(test)]` items blanked out.
fn production_source(source: &str) -> String {
    let mut kept = String::new();
    let mut skip_from_depth: Option<i64> = None;
    let mut depth: i64 = 0;
    let mut test_item_next = false;
    for raw in source.lines() {
        let line = raw.split("//").next().unwrap_or_default();
        let opens = line.matches('{').count() as i64;
        let closes = line.matches('}').count() as i64;
        if skip_from_depth.is_none() && line.trim_start().starts_with("#[cfg(test)]") {
            test_item_next = true;
            kept.push('\n');
            continue;
        }
        if test_item_next && skip_from_depth.is_none() && opens > 0 {
            skip_from_depth = Some(depth);
            test_item_next = false;
        }
        depth += opens - closes;
        if let Some(base) = skip_from_depth {
            if depth <= base {
                skip_from_depth = None;
            }
            kept.push('\n');
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

/// The text between the parenthesis at `open` and its partner, skipping string literals.
fn parenthesised(text: &str, open: usize) -> &str {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if in_string => index += 1,
            b'"' => in_string = !in_string,
            b'(' if !in_string => depth += 1,
            b')' if !in_string => {
                depth -= 1;
                if depth == 0 {
                    return &text[open + 1..index];
                }
            }
            _ => {}
        }
        index += 1;
    }
    panic!("unbalanced parentheses after byte {open}");
}

/// `(METHOD, path)` for every `.route(...)` in `source`.
fn mounted_routes(file: &str, source: &str) -> Vec<(String, String)> {
    let source = production_source(source);
    for form in [".nest(", ".nest_service(", ".route_service("] {
        assert!(
            !source.contains(form),
            "{file} mounts with `{form}`, which this test cannot read; mount with .route(path, method(handler))"
        );
    }
    let mut routes = Vec::new();
    for (start, _) in source.match_indices(".route(") {
        let arguments = parenthesised(&source, start + ".route".len());
        let path = arguments
            .trim_start()
            .strip_prefix('"')
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| {
                panic!("{file}: a route path must be a string literal: {arguments}")
            });
        let mut methods = BTreeSet::new();
        for (at, _) in arguments.match_indices("any(") {
            let before = arguments[..at].chars().last().unwrap_or(' ');
            assert!(
                before.is_alphanumeric() || before == '_',
                "{file}: .route(\"{path}\", any(...)) mounts every method; name the methods"
            );
        }
        for method in METHODS {
            for (at, _) in arguments.match_indices(&format!("{method}(")) {
                let before = arguments[..at].chars().last().unwrap_or(' ');
                if !before.is_alphanumeric() && before != '_' {
                    methods.insert(method.to_ascii_uppercase());
                }
            }
        }
        assert!(
            !methods.is_empty(),
            "{file}: no method router in .route(\"{path}\", ...)"
        );
        routes.extend(methods.into_iter().map(|method| (method, path.to_string())));
    }
    routes
}

fn spec_operations(root: &Path) -> BTreeSet<(String, String)> {
    let text =
        std::fs::read_to_string(root.join("docs/openapi/v1.json")).expect("docs/openapi/v1.json");
    let spec: serde_json::Value = serde_json::from_str(&text).expect("the spec is JSON");
    let mut operations = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().expect("paths") {
        for method in item.as_object().expect("path item").keys() {
            if METHODS.contains(&method.as_str()) {
                operations.insert((method.to_ascii_uppercase(), path.clone()));
            }
        }
    }
    operations
}

#[test]
fn every_mounted_route_is_in_the_openapi_spec_and_every_operation_is_mounted() {
    let root = repo_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates/wrath-server/src"), &mut files);
    let mut mounted = BTreeSet::new();
    for file in &files {
        let source = std::fs::read_to_string(file).expect("server source");
        let name = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .display()
            .to_string();
        mounted.extend(mounted_routes(&name, &source));
    }
    assert!(
        mounted.len() >= 20,
        "the test reads only {} mounted routes",
        mounted.len()
    );

    let documented = spec_operations(&root);
    let undocumented: Vec<_> = mounted.difference(&documented).collect();
    let unmounted: Vec<_> = documented.difference(&mounted).collect();
    assert!(
        undocumented.is_empty() && unmounted.is_empty(),
        "the server and docs/openapi/v1.json disagree.\nmounted, not in the spec: {undocumented:?}\nin the spec, not mounted: {unmounted:?}"
    );
}

// Check references, including renamed imports, before a middleware alias can
// hide a path dispatcher. Only the daemon's authentication layer belongs here.
fn unexpected_middleware(file: &str, source: &str) -> bool {
    if !source.contains("from_fn") {
        return false;
    }
    let compact = source.split_whitespace().collect::<String>();
    let auth = ".layer(axum::middleware::from_fn_with_state(auth_state,authorize_request))";
    let allowed_auth = file == "crates/wrath-daemon/src/runtime.rs" && compact.contains(auth);
    let references = source.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|token| matches!(*token, "from_fn" | "from_fn_with_state"))
        .count();
    let standard = ["std::iter::from_fn(", "std::array::from_fn("]
        .iter().map(|name| compact.matches(name).count()).sum::<usize>();
    references > standard + usize::from(allowed_auth)
}

#[test]
fn middleware_cannot_add_undocumented_routes() {
    let runtime = "crates/wrath-daemon/src/runtime.rs";
    let auth = ".layer(axum::middleware::from_fn_with_state(auth_state,\n authorize_request))";
    assert!(!unexpected_middleware(runtime, auth));
    assert!(!unexpected_middleware(runtime, "std::array::from_fn(|i| i)"));
    assert!(unexpected_middleware("other.rs", auth));
    assert!(unexpected_middleware(runtime, &auth.repeat(2)));
    for dispatch in [
        ".layer(axum::middleware::from_fn\n (route))",
        "use axum::middleware::{from_fn as wrap}; router.layer(wrap(route))",
        "use axum::middleware::from_fn_with_state\n as f; f(state, route)",
        ".layer(from_fn_with_state(\nstate,\nother,\n))",
    ] {
        assert!(unexpected_middleware(runtime, &format!("{auth}{dispatch}")));
    }
}

#[test]
fn only_the_api_server_and_the_named_listeners_mount_http_routes() {
    let root = repo_root();
    let mut files = Vec::new();
    for group in ["crates", "apps", "examples"] {
        let Ok(entries) = std::fs::read_dir(root.join(group)) else {
            continue;
        };
        for entry in entries.flatten() {
            rust_files(&entry.path().join("src"), &mut files);
        }
    }
    let mut unexpected = Vec::new();
    let mut seen_listeners = BTreeSet::new();
    for file in &files {
        let name = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .display()
            .to_string();
        if name.starts_with("crates/wrath-server/") {
            continue;
        }
        let source = production_source(&std::fs::read_to_string(file).expect("source"));
        if unexpected_middleware(&name, &source) {
            unexpected.push(name);
            continue;
        }
        if !source.contains(".route(")
            && !source.contains(".nest(")
            && !source.contains("route_service(")
        {
            continue;
        }
        if OTHER_LISTENERS
            .iter()
            .any(|(listener, _)| *listener == name)
        {
            seen_listeners.insert(name);
        } else {
            unexpected.push(name);
        }
    }
    assert!(
        unexpected.is_empty(),
        "HTTP routes mounted outside the API server; put them in docs/openapi/v1.json through wrath-server, or name the listener and why it is not the API: {unexpected:?}"
    );
    for (listener, _) in OTHER_LISTENERS {
        assert!(
            seen_listeners.contains(*listener),
            "stale exception: {listener} mounts no route"
        );
    }
}

#[test]
fn the_route_reader_sees_chained_methods_and_skips_test_code() {
    let source = r#"
fn routes() -> Router {
    Router::new()
        .route("/v1/a", get(list).post(add))
        .route(
            "/v1/a/{id}",
            axum::routing::patch(change).delete(remove),
        )
}
#[cfg(test)]
mod tests {
    fn fake() { Router::new().route("/v1/hidden", get(x)); }
}
"#;
    let routes = mounted_routes("sample.rs", source);
    assert_eq!(
        routes,
        vec![
            ("GET".to_string(), "/v1/a".to_string()),
            ("POST".to_string(), "/v1/a".to_string()),
            ("DELETE".to_string(), "/v1/a/{id}".to_string()),
            ("PATCH".to_string(), "/v1/a/{id}".to_string()),
        ]
    );
}

#[test]
fn snapshot_is_a_documented_jpeg() {
    let spec: serde_json::Value = serde_json::from_str(include_str!("../../../docs/openapi/v1.json")).unwrap();
    assert!(spec["paths"]["/v1/devices/{id}/snapshot"]["get"]["responses"]["200"]["content"]["image/jpeg"].is_object());
}
