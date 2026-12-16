//! No hand-written endpoint outside the schema: the routes the hub's API server mounts and
//! the operations in `docs/openapi/v1.json` are the same set, method by method.
//!
//! A separate guard checks that other listeners do not introduce new API routes.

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

/// Only Mount translates protocol routes to Axum. Every handler registration
/// must use one of the generated constants. The live router test also catches
/// a mounted subrouter that was accidentally left out of the final merge.
#[test]
fn all_handler_registrations_use_the_registry() {
    let mut files = Vec::new();
    rust_files(&repo_root().join("crates/wrath-server/src"), &mut files);
    let mut mounted = BTreeSet::new();
    let mut adapters = 0;
    for file in files {
        let source = production_source(&std::fs::read_to_string(&file).unwrap());
        let compact = source.split_whitespace().collect::<String>();
        let adapter = "self.route(route.path,axum::routing::on(method,handler))";
        adapters += compact.matches(adapter).count();
        let code = compact.replace(adapter, "");
        for form in [".route(", ".nest(", ".nest_service(", ".route_service("] {
            assert!(!code.contains(form), "{} bypasses Mount with {form}", file.display());
        }
        for call in code.split(".mount(").skip(1) {
            let (constant, _) = call.split_once(',').expect("handler registration");
            let name = constant.strip_prefix("routes::").expect("use a registered route");
            assert!(mounted.insert(name.to_ascii_lowercase()), "duplicate {name}");
        }
    }
    assert_eq!(adapters, 1);
    let expected = wrath_protocol::routes::ALL_ROUTES.iter().map(|r| r.name.to_owned()).collect();
    assert_eq!(mounted, expected);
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
fn snapshot_is_a_documented_jpeg() {
    let spec: serde_json::Value = serde_json::from_str(include_str!("../../../docs/openapi/v1.json")).unwrap();
    assert!(spec["paths"]["/v1/devices/{id}/snapshot"]["get"]["responses"]["200"]["content"]["image/jpeg"].is_object());
}
