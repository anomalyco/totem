//! Serving the web app's static files from the hub, same origin as the API.
//!
//! Static files need no access token (the app asks for one itself); everything under `/v1`
//! stays authenticated and never falls through to here.
//!
//! Request paths are resolved by [`asset_segments`], a pure function that refuses anything
//! that could leave the asset folder (`..`, encoded slashes or backslashes, NUL, dot-files);
//! the resolved file is then canonicalised and must still sit inside the canonical folder, so
//! a symlink cannot lead out either.

use std::path::{Path as FsPath, PathBuf};

use axum::body::Body;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};

/// Where the hub finds the web app's built files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UiAssets {
    /// No web app: `/` explains how to add one.
    #[default]
    None,
    /// Serve the files in this folder; `index.html` is the single-page app's entry point.
    Dir(PathBuf),
}

/// Largest static file served (the web app's `.wasm` is the biggest by far).
pub const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;

const NOT_INSTALLED_PAGE: &str = "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<title>Totem</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 36rem; margin: 4rem auto; padding: 0 1.5rem; color: #111; }
code { font: 14px ui-monospace, monospace; }
</style>
</head>
<body>
<h1>Totem is running</h1>
<p>The web app is not installed on this hub.</p>
<p>To add it, copy the web app's built files to a folder on this machine, set
<code>ui_dir</code> to that folder under <code>[daemon]</code> in <code>totem.toml</code>,
and restart the hub. Run <code>totemd check</code> to see which folder the hub will use.</p>
<p>The hub's API is available under <code>/v1</code>.</p>
</body>
</html>
";

/// Content type for a file name, by extension. Unknown types are served as bytes.
pub fn content_type_for(file_name: &str) -> &'static str {
    let extension = file_name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        _ => "application/octet-stream",
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` escapes in one path segment; `None` for a malformed escape or non-UTF-8.
fn percent_decode(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_value(*bytes.get(i + 1)?)?;
            let lo = hex_value(*bytes.get(i + 2)?)?;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Splits a request path into safe file-name segments under the asset folder.
///
/// `/` and empty paths map to `index.html`. Returns `None` for anything that is not a plain
/// relative file path: a `..` or `.` segment, a segment starting with `.`, an encoded `/` or
/// `\`, a NUL or other control character, or a malformed escape.
pub fn asset_segments(request_path: &str) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for raw in request_path.split('/') {
        if raw.is_empty() {
            continue;
        }
        let decoded = percent_decode(raw)?;
        if decoded.is_empty()
            || decoded.starts_with('.')
            || decoded.contains(['/', '\\', ':'])
            || decoded.chars().any(char::is_control)
        {
            return None;
        }
        segments.push(decoded);
    }
    if segments.is_empty() {
        segments.push("index.html".to_owned());
    }
    Some(segments)
}

/// Whether a missing path should fall back to `index.html` (a single-page app route) rather
/// than 404: only paths whose last segment has no file extension.
pub fn is_app_route(segments: &[String]) -> bool {
    segments.last().is_none_or(|last| !last.contains('.'))
}

fn plain_response(status: StatusCode, content_type: &'static str, body: Body) -> Response {
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn not_installed(status: StatusCode) -> Response {
    plain_response(
        status,
        "text/html; charset=utf-8",
        Body::from(NOT_INSTALLED_PAGE),
    )
}

fn not_found() -> Response {
    plain_response(
        StatusCode::NOT_FOUND,
        "text/plain; charset=utf-8",
        Body::from("Not found.\n"),
    )
}

/// Reads `segments` under `root` if it resolves to a regular file inside `root`.
async fn read_inside(root: &FsPath, segments: &[String]) -> Option<(Vec<u8>, String)> {
    let canonical_root = tokio::fs::canonicalize(root).await.ok()?;
    let mut candidate = canonical_root.clone();
    for segment in segments {
        candidate.push(segment);
    }
    let resolved = tokio::fs::canonicalize(&candidate).await.ok()?;
    if !resolved.starts_with(&canonical_root) {
        return None;
    }
    let metadata = tokio::fs::metadata(&resolved).await.ok()?;
    if !metadata.is_file() || metadata.len() > MAX_ASSET_BYTES {
        return None;
    }
    let bytes = tokio::fs::read(&resolved).await.ok()?;
    let name = resolved
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Some((bytes, name))
}

/// Answers a non-`/v1` request: a static file, the app's `index.html`, or the
/// "not installed" page.
pub async fn serve(assets: &UiAssets, method: &Method, request_path: &str) -> Response {
    let head_only = method == Method::HEAD;
    let mut response = serve_inner(assets, request_path).await;
    if head_only {
        *response.body_mut() = Body::empty();
    }
    response
}

async fn serve_inner(assets: &UiAssets, request_path: &str) -> Response {
    let Some(segments) = asset_segments(request_path) else {
        return not_found();
    };
    let root = match assets {
        UiAssets::None => {
            let is_root = segments == ["index.html"];
            return not_installed(if is_root || is_app_route(&segments) {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            });
        }
        UiAssets::Dir(root) => root,
    };
    if let Some((bytes, name)) = read_inside(root, &segments).await {
        return plain_response(StatusCode::OK, content_type_for(&name), Body::from(bytes));
    }
    if is_app_route(&segments) {
        if let Some((bytes, _)) = read_inside(root, &["index.html".to_owned()]).await {
            return plain_response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                Body::from(bytes),
            );
        }
        // A folder was configured but holds no app: say so instead of an empty 404.
        return not_installed(StatusCode::OK);
    }
    not_found()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_types_cover_the_web_build() {
        assert_eq!(content_type_for("app_bg.wasm"), "application/wasm");
        assert_eq!(content_type_for("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type_for("app.JS"), "text/javascript; charset=utf-8");
        assert_eq!(content_type_for("style.css"), "text/css; charset=utf-8");
        assert_eq!(content_type_for("icon.svg"), "image/svg+xml");
        assert_eq!(content_type_for("LICENSE"), "application/octet-stream");
    }

    #[test]
    fn traversal_and_hidden_paths_are_refused() {
        for hostile in [
            "/../etc/passwd",
            "/assets/../../secret",
            "/%2e%2e/secret",
            "/%2E%2E%2Fsecret",
            "/assets%2f..%2f..%2fsecret",
            "/..%5c..%5csecret",
            "/a/./b",
            "/.env",
            "/assets/.hidden",
            "/a%00b",
            "/bad%zz",
            "/C:%5Cwindows",
        ] {
            assert_eq!(asset_segments(hostile), None, "{hostile}");
        }
    }

    #[test]
    fn plain_paths_resolve_to_segments() {
        assert_eq!(asset_segments("/"), Some(vec!["index.html".to_owned()]));
        assert_eq!(asset_segments(""), Some(vec!["index.html".to_owned()]));
        assert_eq!(
            asset_segments("/assets//app%20bg.wasm"),
            Some(vec!["assets".to_owned(), "app bg.wasm".to_owned()])
        );
        assert!(is_app_route(&["devices".to_owned(), "kitchen".to_owned()]));
        assert!(!is_app_route(&["missing.js".to_owned()]));
    }
}
