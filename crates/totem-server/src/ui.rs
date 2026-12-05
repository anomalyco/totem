//! Serving the web app's static files from the hub, same origin as the API.
//!
//! Static files need no access token (the app asks for one itself); everything under `/v1`
//! stays authenticated and never falls through to here.
//!
//! Request paths are resolved by [`asset_segments`], a pure function that refuses anything
//! that could leave the asset folder (`..`, encoded slashes or backslashes, NUL, dot-files);
//! the resolved file is then canonicalised and must still sit inside the canonical folder, so
//! a symlink cannot lead out either.
//!
//! Files are sent compressed when the browser accepts it: a prebuilt `<file>.br` or
//! `<file>.gz` next to the file wins, otherwise text and wasm are gzipped once and kept in
//! memory. Every file carries an ETag and is revalidated before reuse (`no-cache`), so a new
//! build is never served stale; only file names that carry a content hash are cached for a
//! year. The choices are pure functions ([`negotiate`], [`cache_control_for`],
//! [`etag_matches`]) with unit tests.
//!
//! Every answer from here carries the web app's content security policy ([`page_policy`]):
//! the app's own scripts and its wasm may run, inline scripts only by the hash of their exact
//! text, and nothing may load from anywhere but the hub or frame the app. A `HEAD` answer
//! carries the `Content-Length` its `GET` would.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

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

/// How a response body is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Identity,
    Gzip,
    Brotli,
}

impl Encoding {
    fn header(self) -> Option<&'static str> {
        match self {
            Self::Identity => None,
            Self::Gzip => Some("gzip"),
            Self::Brotli => Some("br"),
        }
    }

    fn etag_suffix(self) -> &'static str {
        match self {
            Self::Identity => "",
            Self::Gzip => "-gz",
            Self::Brotli => "-br",
        }
    }
}

/// The best encoding in `available` that `accept_encoding` allows, by the client's q-values
/// (ties prefer brotli, then gzip, then none). Identity is always acceptable unless refused.
pub fn negotiate(accept_encoding: &str, available: &[Encoding]) -> Encoding {
    let quality = |name: &str| -> Option<f32> {
        let mut star = None;
        for item in accept_encoding.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let q = parts
                .filter_map(|p| p.trim().strip_prefix("q="))
                .find_map(|q| q.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            if coding == name {
                return Some(q);
            }
            if coding == "*" {
                star = Some(q);
            }
        }
        star
    };
    let mut best = Encoding::Identity;
    let mut best_q = quality("identity").unwrap_or(1.0);
    for encoding in [Encoding::Brotli, Encoding::Gzip] {
        if !available.contains(&encoding) {
            continue;
        }
        let q = quality(encoding.header().unwrap_or_default()).unwrap_or(0.0);
        // A tie with the plain file goes to the compressed form; between two compressed
        // forms the first (brotli) keeps it.
        let wins = if best == Encoding::Identity { q >= best_q } else { q > best_q };
        if q > 0.0 && wins {
            best = encoding;
            best_q = q;
        }
    }
    best
}

/// Whether a file of this type is worth compressing (images and fonts already are).
pub fn is_compressible(content_type: &str) -> bool {
    content_type.starts_with("text/")
        || content_type.starts_with("application/wasm")
        || content_type.starts_with("application/json")
        || content_type.starts_with("application/manifest+json")
        || content_type.starts_with("application/xml")
        || content_type.starts_with("image/svg+xml")
}

/// Smallest file compressed on the fly.
const MIN_COMPRESS_BYTES: usize = 1024;

/// Whether a file name carries a content hash (`app-3f9a1c2b7d.js`), so it can never change.
fn has_content_hash(file_name: &str) -> bool {
    file_name
        .split(['-', '.', '_'])
        .any(|part| part.len() >= 8 && part.chars().all(|c| c.is_ascii_hexdigit()))
}

/// `Cache-Control` for a served file: `index.html` and every unhashed file are revalidated
/// each time (cheap with the ETag), hashed files are kept for a year.
pub fn cache_control_for(file_name: &str) -> &'static str {
    if file_name.eq_ignore_ascii_case("index.html") || !has_content_hash(file_name) {
        "no-cache"
    } else {
        "public, max-age=31536000, immutable"
    }
}

/// Whether an `If-None-Match` header value names `etag` (weak or strong, or `*`).
pub fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let bare = |tag: &str| tag.trim().trim_start_matches("W/").to_owned();
    let wanted = bare(etag);
    if_none_match
        .split(',')
        .map(bare)
        .any(|tag| tag == "*" || tag == wanted)
}

/// One file's validator and, once made, its gzip form, kept until the file changes.
#[derive(Clone)]
struct Cached {
    modified: Option<SystemTime>,
    len: u64,
    digest: String,
    gzip: Option<Bytes>,
}

/// Upper bound on the bytes the in-memory gzip cache holds before it starts over.
const MAX_GZIP_CACHE_BYTES: usize = 128 * 1024 * 1024;

fn cache() -> &'static Mutex<HashMap<PathBuf, Cached>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_lock() -> std::sync::MutexGuard<'static, HashMap<PathBuf, Cached>> {
    cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn digest_of(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    hash.iter().take(12).map(|b| format!("{b:02x}")).collect()
}

fn gzip(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity(bytes.len() / 3),
        flate2::Compression::default(),
    );
    encoder.write_all(bytes).ok()?;
    encoder.finish().ok()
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

/// Top-level names that monitoring tools probe for a health or metrics endpoint. The hub's own
/// is `/v1/health`; these answer 404, so a probe never reads the web page as a healthy hub.
const PROBE_NAMES: [&str; 5] = ["health", "healthz", "livez", "readyz", "metrics"];

/// Whether a missing path should fall back to `index.html` (a single-page app route) rather
/// than 404: only paths whose last segment has no file extension, and never a probe's name.
pub fn is_app_route(segments: &[String]) -> bool {
    if let [only] = segments {
        if PROBE_NAMES.contains(&only.to_ascii_lowercase().as_str()) {
            return false;
        }
    }
    segments.last().is_none_or(|last| !last.contains('.'))
}

/// The policy for the web app's files: everything from the hub itself, the wasm bundle
/// compiled, inline scripts only when their hash is listed, no framing, no plugins.
pub fn page_policy(inline_script_hashes: &[String]) -> String {
    let mut script_src = String::from("'self' 'wasm-unsafe-eval'");
    for hash in inline_script_hashes {
        script_src.push_str(&format!(" 'sha256-{hash}'"));
    }
    format!(
        "default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; \
         connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'"
    )
}

/// The base64 SHA-256 of each inline `<script>` in `html` (those without `src`), hashed the
/// way a browser does: the element's text with line endings made `\n`.
pub fn inline_script_hashes(html: &[u8]) -> Vec<String> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(html);
    let lower = text.to_ascii_lowercase();
    let mut hashes = Vec::new();
    let mut from = 0;
    while let Some(start) = lower[from..].find("<script").map(|at| at + from) {
        let Some(open_end) = lower[start..].find('>').map(|at| at + start) else {
            break;
        };
        let Some(close) = lower[open_end..].find("</script").map(|at| at + open_end) else {
            break;
        };
        let open_tag = &lower[start..open_end];
        let has_src = open_tag
            .split(|c: char| c.is_ascii_whitespace())
            .any(|attribute| attribute == "src" || attribute.starts_with("src="));
        if !has_src {
            let body = text[open_end + 1..close].replace("\r\n", "\n").replace('\r', "\n");
            hashes.push(
                base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes())),
            );
        }
        from = close;
    }
    hashes
}

fn set_policy(response: &mut Response, policy: &str) {
    if let Ok(value) = HeaderValue::from_str(policy) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, value);
    }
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
    set_policy(&mut response, &page_policy(&[]));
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

/// A file read from the asset folder.
struct Asset {
    bytes: Vec<u8>,
    name: String,
    path: PathBuf,
    modified: Option<SystemTime>,
}

/// Reads `segments` under `root` if it resolves to a regular file inside `root`.
async fn read_inside(root: &FsPath, segments: &[String]) -> Option<Asset> {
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
    Some(Asset {
        bytes,
        name,
        modified: metadata.modified().ok(),
        path: resolved,
    })
}

/// A prebuilt compressed copy next to `asset` (`<name><suffix>`), when it is at least as new.
async fn sibling(root: &FsPath, segments: &[String], suffix: &str, asset: &Asset) -> Option<Vec<u8>> {
    let mut with_suffix = segments.to_vec();
    let last = with_suffix.last_mut()?;
    last.push_str(suffix);
    let found = read_inside(root, &with_suffix).await?;
    match (found.modified, asset.modified) {
        (Some(compressed), Some(original)) if compressed < original => None,
        _ => Some(found.bytes),
    }
}

/// The asset's digest and gzip form, from the cache while the file is unchanged.
async fn cached(asset: &Asset, want_gzip: bool) -> Cached {
    let len = asset.bytes.len() as u64;
    let hit = cache_lock()
        .get(&asset.path)
        .filter(|c| c.modified == asset.modified && c.len == len)
        .cloned();
    let mut entry = match hit {
        Some(entry) => entry,
        None => Cached {
            modified: asset.modified,
            len,
            digest: digest_of(&asset.bytes),
            gzip: None,
        },
    };
    if want_gzip && entry.gzip.is_none() {
        let bytes = asset.bytes.clone();
        entry.gzip = tokio::task::spawn_blocking(move || gzip(&bytes))
            .await
            .ok()
            .flatten()
            .map(Bytes::from);
    }
    let mut map = cache_lock();
    let held: usize = map
        .values()
        .filter_map(|c| c.gzip.as_ref().map(|g| g.len()))
        .sum();
    if held > MAX_GZIP_CACHE_BYTES {
        map.clear();
    }
    map.insert(asset.path.clone(), entry.clone());
    entry
}

/// Answers with `asset`: compressed when accepted, `304` when the client's copy is current.
async fn file_response(
    root: &FsPath,
    segments: &[String],
    asset: Asset,
    content_type: &'static str,
    headers: &HeaderMap,
) -> Response {
    let accept = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let compressible = is_compressible(content_type);
    let (mut brotli, mut gzipped) = (None, None);
    let mut available = Vec::new();
    if compressible && !accept.is_empty() {
        brotli = sibling(root, segments, ".br", &asset).await;
        gzipped = sibling(root, segments, ".gz", &asset).await;
        if brotli.is_some() {
            available.push(Encoding::Brotli);
        }
        if gzipped.is_some() || asset.bytes.len() >= MIN_COMPRESS_BYTES {
            available.push(Encoding::Gzip);
        }
    }
    let policy = if content_type.starts_with("text/html") {
        page_policy(&inline_script_hashes(&asset.bytes))
    } else {
        page_policy(&[])
    };
    let chosen = negotiate(accept, &available);
    let entry = cached(&asset, chosen == Encoding::Gzip && gzipped.is_none()).await;
    // Whatever cannot be produced (a failed on-the-fly gzip) falls back to the plain file.
    let (encoding, body) = match (chosen, brotli, gzipped, &entry.gzip) {
        (Encoding::Brotli, Some(prebuilt), _, _) => (Encoding::Brotli, Bytes::from(prebuilt)),
        (Encoding::Gzip, _, Some(prebuilt), _) => (Encoding::Gzip, Bytes::from(prebuilt)),
        (Encoding::Gzip, _, None, Some(made)) => (Encoding::Gzip, made.clone()),
        _ => (Encoding::Identity, Bytes::from(asset.bytes)),
    };
    let etag = format!("\"{}{}\"", entry.digest, encoding.etag_suffix());
    let not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|value| etag_matches(value, &etag));
    let mut response = if not_modified {
        plain_response(StatusCode::NOT_MODIFIED, content_type, Body::empty())
    } else {
        plain_response(StatusCode::OK, content_type, Body::from(body))
    };
    set_policy(&mut response, &policy);
    let out = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&etag) {
        out.insert(header::ETAG, value);
    }
    out.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control_for(&asset.name)),
    );
    if compressible {
        out.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
    if let Some(coding) = encoding.header() {
        out.insert(header::CONTENT_ENCODING, HeaderValue::from_static(coding));
    }
    response
}

/// Answers a non-`/v1` request: a static file, the app's `index.html`, or the
/// "not installed" page.
///
/// A `HEAD` request gets the same answer as `GET`, body included: the router sets
/// `Content-Length` from the body and then drops it, so the length is the one `GET` sends.
pub async fn serve(
    assets: &UiAssets,
    _method: &Method,
    request_path: &str,
    headers: &HeaderMap,
) -> Response {
    serve_inner(assets, request_path, headers).await
}

async fn serve_inner(assets: &UiAssets, request_path: &str, headers: &HeaderMap) -> Response {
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
    if let Some(asset) = read_inside(root, &segments).await {
        let content_type = content_type_for(&asset.name);
        return file_response(root, &segments, asset, content_type, headers).await;
    }
    if is_app_route(&segments) {
        let index = ["index.html".to_owned()];
        if let Some(asset) = read_inside(root, &index).await {
            let content_type = "text/html; charset=utf-8";
            return file_response(root, &index, asset, content_type, headers).await;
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
    fn a_health_or_metrics_probe_is_not_answered_with_the_web_page() {
        for probe in ["health", "metrics", "healthz", "readyz", "livez", "Health"] {
            assert!(!is_app_route(&[probe.to_owned()]), "{probe}");
        }
        assert!(is_app_route(&["rooms".to_owned()]));
        assert!(is_app_route(&["settings".to_owned(), "health".to_owned()]));
    }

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

    #[test]
    fn encoding_follows_the_clients_preference() {
        let both = [Encoding::Brotli, Encoding::Gzip];
        assert_eq!(negotiate("gzip, deflate, br", &both), Encoding::Brotli);
        assert_eq!(negotiate("gzip, deflate, br", &[Encoding::Gzip]), Encoding::Gzip);
        assert_eq!(negotiate("br;q=0.5, gzip", &both), Encoding::Gzip);
        assert_eq!(negotiate("gzip;q=0", &[Encoding::Gzip]), Encoding::Identity);
        assert_eq!(negotiate("", &both), Encoding::Identity);
        assert_eq!(negotiate("*", &[Encoding::Gzip]), Encoding::Gzip);
        assert_eq!(negotiate("identity", &both), Encoding::Identity);
        assert_eq!(negotiate("gzip", &[]), Encoding::Identity);
    }

    #[test]
    fn index_is_always_revalidated_and_only_hashed_files_are_kept() {
        assert_eq!(cache_control_for("index.html"), "no-cache");
        assert_eq!(cache_control_for("app_bg.wasm"), "no-cache");
        assert_eq!(cache_control_for("app.js"), "no-cache");
        assert_eq!(
            cache_control_for("app-3f9a1c2b7d.js"),
            "public, max-age=31536000, immutable"
        );
        assert!(is_compressible("application/wasm"));
        assert!(is_compressible("text/html; charset=utf-8"));
        assert!(!is_compressible("image/png"));
        assert!(!is_compressible("font/woff2"));
    }

    #[test]
    fn inline_scripts_are_hashed_and_scripts_with_a_source_are_not() {
        use base64::Engine as _;
        let html = b"<script>a()</script>\r\n<SCRIPT type=\"module\">\r\nb()\r\n</SCRIPT>\n<script src=\"app.js\"></script><script type=module src=x.js></script>";
        let hash = |text: &str| {
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(text.as_bytes()))
        };
        assert_eq!(inline_script_hashes(html), vec![hash("a()"), hash("\nb()\n")]);
        let policy = page_policy(&inline_script_hashes(html));
        assert!(policy.contains(&format!("'sha256-{}'", hash("a()"))));
        assert!(policy.contains("frame-ancestors 'none'"));
        assert!(!policy.contains("'unsafe-eval'"));
    }

    /// The web app's own page: its first script takes a sign-in link's token out of the address
    /// bar, so it must run; the policy the hub serves the page with lists every inline script
    /// on it by the hash of its exact text.
    #[test]
    fn the_web_apps_page_runs_every_inline_script_under_its_policy() {
        use base64::Engine as _;
        let page = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../apps/totem-ui/web/index.html"
        ))
        .expect("the web app's page");
        let policy = page_policy(&inline_script_hashes(page.as_bytes()));
        let script_src = policy
            .split(';')
            .find(|part| part.trim().starts_with("script-src"))
            .expect("script-src");
        assert!(!script_src.contains("'unsafe-inline'"), "{policy}");
        let mut inline = 0;
        for piece in page.split("<script").skip(1) {
            let (open, rest) = piece.split_once('>').expect("a whole tag");
            if open.contains("src=") {
                continue;
            }
            let (text, _) = rest.split_once("</script>").expect("a closed script");
            let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(text));
            assert!(script_src.contains(&format!("'sha256-{hash}'")), "{policy}");
            if inline == 0 {
                assert!(
                    text.contains("token=") && text.contains("history.replaceState"),
                    "the page's first script takes the sign-in token out of the address bar"
                );
            }
            inline += 1;
        }
        assert_eq!(inline_script_hashes(page.as_bytes()).len(), inline);
        assert!(inline >= 1);
    }

    #[test]
    fn etags_match_weak_strong_and_any() {
        assert!(etag_matches("\"abc\"", "\"abc\""));
        assert!(etag_matches("W/\"abc\", \"def\"", "\"abc\""));
        assert!(etag_matches("*", "\"abc\""));
        assert!(!etag_matches("\"abc-gz\"", "\"abc\""));
    }
}
