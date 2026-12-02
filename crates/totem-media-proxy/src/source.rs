//! Registered camera and media sources, plus SSRF-safe HLS segment resolution.
//!
//! A [`MediaSource`] is the only thing the proxy will ever connect to: an upstream URL was
//! validated against the egress policy when it was registered, and it is validated again
//! immediately before each connection. Clients never see it; they only see a `source_id`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use axum::http::header::{HeaderName, HeaderValue};
use axum::http::HeaderMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::EgressPolicy;
use totem_core::{Path, SafetyClass, Schema, SchemaName, ThingId};
use url::Url;

use crate::error::{MediaProxyError, MediaProxyResult};

/// Canonical versioned schema name describing media availability for one Thing.
pub const MEDIA_STREAM_SCHEMA: &str = "media.stream@1";

/// Maximum accepted length of a `source_id`.
pub const MAX_SOURCE_ID_LEN: usize = 64;

/// Maximum accepted length of an HLS segment name.
pub const MAX_HLS_SEGMENT_LEN: usize = 128;

/// Extensions an HLS segment request may name.
pub const ALLOWED_HLS_EXTENSIONS: [&str; 5] = ["m3u8", "ts", "m4s", "mp4", "vtt"];

/// Returns the parsed [`SchemaName`] for `media.stream@1`.
pub fn media_stream_schema_name() -> SchemaName {
    SchemaName::parse(MEDIA_STREAM_SCHEMA).expect("static media.stream@1 schema is valid")
}

/// Returns the registered [`Schema`] descriptor for `media.stream@1`.
///
/// The schema is `ephemeral`: a live camera feed is never retained and never reaches a
/// `Storage` or `Agent` subscriber, which is exactly the Invariant #10 posture. Availability
/// events carry a description of the stream, never frames.
pub fn media_stream_schema() -> Schema {
    Schema::new(
        media_stream_schema_name(),
        json!({
            "type": "object",
            "required": ["source_id", "kind", "available", "observed_at"],
            "properties": {
                "source_id": { "type": "string", "maxLength": 64 },
                "kind": { "type": "string", "enum": ["mjpeg", "hls", "http_chunked"] },
                "available": { "type": "boolean" },
                "observed_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Live media stream availability for a camera Thing; frames never travel on the bus",
    )
}

/// Wire shape of a registered upstream stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaStreamKind {
    /// `multipart/x-mixed-replace` JPEG frames, streamed forever.
    Mjpeg,
    /// HLS playlists plus media segments served individually.
    Hls,
    /// Any other long-lived chunked HTTP body (for example a raw MJPEG camera endpoint).
    HttpChunked,
}

impl MediaStreamKind {
    /// Returns `true` for [`MediaStreamKind::Hls`].
    pub fn is_hls(self) -> bool {
        matches!(self, Self::Hls)
    }

    /// Canonical `snake_case` spelling used in events and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mjpeg => "mjpeg",
            Self::Hls => "hls",
            Self::HttpChunked => "http_chunked",
        }
    }
}

/// A camera or media stream the proxy is allowed to reach.
///
/// `upstream_headers` carries optional private camera authentication (for example a local
/// bridge token). Those headers are sent only to the upstream origin and are redacted from
/// `Debug`, so they cannot leak through a log line or an error.
#[derive(Clone)]
pub struct MediaSource {
    /// Stable client-visible identifier (`[A-Za-z0-9_-]`, 1 to 64 characters).
    pub source_id: String,
    /// Immutable `ThingId` for the Thing this stream belongs to.
    pub thing_id: ThingId,
    /// Mounted Path of that Thing, used for the live `Receive` Grant check.
    pub path: Path,
    /// Schema describing the stream (`media.stream@1`).
    pub schema: SchemaName,
    /// Validated `http`/`https` upstream URL.
    pub upstream_url: Url,
    /// Expected shape of the upstream body.
    pub kind: MediaStreamKind,
    /// Optional upstream-only auth headers; never echoed in responses or errors.
    pub upstream_headers: HeaderMap,
}

impl fmt::Debug for MediaSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaSource")
            .field("source_id", &self.source_id)
            .field("thing_id", &self.thing_id)
            .field("path", &self.path)
            .field("schema", &self.schema)
            // Path and query are redacted: a local camera URL may embed a private token.
            .field(
                "upstream_origin",
                &self.upstream_url.origin().ascii_serialization(),
            )
            .field("kind", &self.kind)
            .field(
                "upstream_headers",
                &format_args!("[{} header(s) redacted]", self.upstream_headers.len()),
            )
            .finish()
    }
}

impl MediaSource {
    /// Creates a source, rejecting an invalid id, a non-`http(s)` scheme or embedded credentials.
    ///
    /// Egress (private CIDR list, cloud metadata block) is enforced by
    /// [`MediaSourceRegistry::register_source`], which resolves the host.
    pub fn new(
        source_id: impl Into<String>,
        thing_id: ThingId,
        path: Path,
        upstream_url: Url,
        kind: MediaStreamKind,
    ) -> MediaProxyResult<Self> {
        let source = Self {
            source_id: source_id.into(),
            thing_id,
            path,
            schema: media_stream_schema_name(),
            upstream_url,
            kind,
            upstream_headers: HeaderMap::new(),
        };
        source.validate()?;
        Ok(source)
    }

    /// Adds one upstream-only auth header (sent to the camera, never to the client).
    pub fn with_upstream_header(mut self, name: &str, value: &str) -> MediaProxyResult<Self> {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| MediaProxyError::InvalidUpstreamHeader)?;
        let header_value =
            HeaderValue::from_str(value).map_err(|_| MediaProxyError::InvalidUpstreamHeader)?;
        self.upstream_headers.insert(header_name, header_value);
        Ok(self)
    }

    /// Validates the structural rules that do not need DNS or egress checks.
    pub fn validate(&self) -> MediaProxyResult<()> {
        if !is_valid_source_id(&self.source_id) {
            return Err(MediaProxyError::InvalidSourceId);
        }
        if !matches!(self.upstream_url.scheme(), "http" | "https") {
            return Err(MediaProxyError::InvalidUpstreamUrl);
        }
        if self.upstream_url.host_str().is_none() {
            return Err(MediaProxyError::InvalidUpstreamUrl);
        }
        if !self.upstream_url.username().is_empty() || self.upstream_url.password().is_some() {
            return Err(MediaProxyError::EmbeddedCredentials);
        }
        Ok(())
    }
}

/// Returns `true` if `source_id` is 1 to 64 ASCII characters of `[A-Za-z0-9_-]`.
pub fn is_valid_source_id(source_id: &str) -> bool {
    !source_id.is_empty()
        && source_id.len() <= MAX_SOURCE_ID_LEN
        && source_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Validates an HLS segment name against traversal, separator and extension rules.
///
/// Rejected with [`MediaProxyError::InvalidSegment`]:
/// - empty, longer than 128 bytes, or not ASCII
/// - any of `..`, `/`, `\`, `?`, `#`, `%`
/// - a leading `.` (dot-files)
/// - any character outside `[A-Za-z0-9._-]`
/// - an extension outside [`ALLOWED_HLS_EXTENSIONS`]
pub fn validate_hls_segment(segment: &str) -> MediaProxyResult<()> {
    if segment.is_empty() || segment.len() > MAX_HLS_SEGMENT_LEN || !segment.is_ascii() {
        return Err(MediaProxyError::InvalidSegment);
    }
    if segment.starts_with('.') || segment.contains("..") {
        return Err(MediaProxyError::InvalidSegment);
    }
    if segment
        .chars()
        .any(|c| matches!(c, '/' | '\\' | '?' | '#' | '%'))
    {
        return Err(MediaProxyError::InvalidSegment);
    }
    if !segment
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(MediaProxyError::InvalidSegment);
    }
    let Some((_, extension)) = segment.rsplit_once('.') else {
        return Err(MediaProxyError::InvalidSegment);
    };
    if !ALLOWED_HLS_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()) {
        return Err(MediaProxyError::InvalidSegment);
    }
    Ok(())
}

/// Resolves a validated segment against the source's upstream base directory.
///
/// The result must keep exactly the same scheme, host and port as the registered URL, so a
/// playlist can never point the proxy at another origin.
pub fn resolve_hls_segment_url(source: &MediaSource, segment: &str) -> MediaProxyResult<Url> {
    validate_hls_segment(segment)?;

    let mut base = source.upstream_url.clone();
    base.set_query(None);
    base.set_fragment(None);
    if !base.path().ends_with('/') {
        let directory = match base.path().rsplit_once('/') {
            Some((directory, _)) => directory.to_string(),
            None => String::new(),
        };
        base.set_path(&format!("{directory}/"));
    }

    let joined = base
        .join(segment)
        .map_err(|_| MediaProxyError::InvalidSegment)?;
    let same_origin = joined.scheme() == source.upstream_url.scheme()
        && joined.host_str() == source.upstream_url.host_str()
        && joined.port_or_known_default() == source.upstream_url.port_or_known_default();
    if !same_origin {
        return Err(MediaProxyError::InvalidSegment);
    }
    Ok(joined)
}

/// Thread-safe set of registered [`MediaSource`]s, each validated against the egress policy.
pub struct MediaSourceRegistry {
    sources: RwLock<HashMap<String, MediaSource>>,
    egress: Arc<EgressPolicy>,
}

impl MediaSourceRegistry {
    /// Creates an empty registry that enforces `egress` on every registration.
    pub fn new(egress: Arc<EgressPolicy>) -> Self {
        Self {
            sources: RwLock::new(HashMap::new()),
            egress,
        }
    }

    /// Returns the egress policy enforced by this registry.
    pub fn egress(&self) -> &Arc<EgressPolicy> {
        &self.egress
    }

    /// Validates a source against the egress policy and registers it.
    ///
    /// The host is resolved here so a source that points at a cloud metadata address, a
    /// public address outside a `LocalOnly` list, or any other denied destination is rejected
    /// before it can ever be connected to.
    pub async fn register_source(&self, source: MediaSource) -> MediaProxyResult<()> {
        source.validate()?;
        self.egress
            .validate_url(source.upstream_url.as_str())
            .await
            .map_err(|_| MediaProxyError::EgressDenied)?;

        let mut guard = self.sources.write();
        if guard.contains_key(&source.source_id) {
            return Err(MediaProxyError::SourceAlreadyRegistered);
        }
        guard.insert(source.source_id.clone(), source);
        Ok(())
    }

    /// Removes a source, returning it if it was registered.
    pub fn unregister_source(&self, source_id: &str) -> Option<MediaSource> {
        self.sources.write().remove(source_id)
    }

    /// Returns a clone of the registered source, if any.
    pub fn get(&self, source_id: &str) -> Option<MediaSource> {
        self.sources.read().get(source_id).cloned()
    }

    /// Returns `true` while a source with the same id is registered under exactly the same
    /// `(thing_id, path, schema)` triple as `expected`.
    ///
    /// A live stream calls this on every chunk and on every re-authorization tick, so
    /// unregistering a source (or replacing it with a different Thing, Path or Schema)
    /// tears every in-flight stream down immediately. Unlike [`Self::get`] it does not
    /// clone the entry, so it is cheap enough for a per-chunk check.
    pub fn registration_unchanged(&self, expected: &MediaSource) -> bool {
        self.sources
            .read()
            .get(&expected.source_id)
            .is_some_and(|current| {
                current.thing_id == expected.thing_id
                    && current.path == expected.path
                    && current.schema == expected.schema
            })
    }

    /// Lists registered sources in stable `source_id` order.
    pub fn list(&self) -> Vec<MediaSource> {
        let guard = self.sources.read();
        let mut sources: Vec<MediaSource> = guard.values().cloned().collect();
        drop(guard);
        sources.sort_by(|a, b| a.source_id.cmp(&b.source_id));
        sources
    }

    /// Number of registered sources.
    pub fn len(&self) -> usize {
        self.sources.read().len()
    }

    /// Returns `true` when no source is registered.
    pub fn is_empty(&self) -> bool {
        self.sources.read().is_empty()
    }
}

impl fmt::Debug for MediaSourceRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaSourceRegistry")
            .field("sources", &self.list())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_source(url: &str) -> MediaSource {
        MediaSource::new(
            "front_door",
            ThingId::mint(),
            Path::new("/cameras/front_door").expect("path valid"),
            Url::parse(url).expect("url valid"),
            MediaStreamKind::Hls,
        )
        .expect("source valid")
    }

    #[test]
    fn segment_names_accept_plain_media_files() {
        assert!(validate_hls_segment("seg001.ts").is_ok());
        assert!(validate_hls_segment("index.m3u8").is_ok());
        assert!(validate_hls_segment("chunk_2-m4s.m4s").is_ok());
        assert!(validate_hls_segment("captions.vtt").is_ok());
    }

    #[test]
    fn segment_names_reject_traversal_and_hidden_files() {
        for bad in [
            "",
            ".env",
            "../secret.ts",
            "..%2Fsecret.ts",
            "a/b.ts",
            "a\\b.ts",
            "seg.ts?token=1",
            "seg.ts#frag",
            "seg002%2ets",
            "seg.ts/",
            "AGENTS.md",
        ] {
            assert!(
                validate_hls_segment(bad).is_err(),
                "segment '{bad}' must be rejected"
            );
        }
        let long = format!("{}.ts", "a".repeat(MAX_HLS_SEGMENT_LEN));
        assert!(validate_hls_segment(&long).is_err());
    }

    #[test]
    fn segment_resolution_stays_on_the_registered_origin() {
        let source = sample_source("http://127.0.0.1:8090/media/playlist.m3u8");
        let url = resolve_hls_segment_url(&source, "seg001.ts").expect("segment resolves");
        assert_eq!(url.as_str(), "http://127.0.0.1:8090/media/seg001.ts");
        assert!(resolve_hls_segment_url(&source, "../escape.ts").is_err());
    }

    #[test]
    fn source_validation_rejects_credentials_and_foreign_schemes() {
        let source = sample_source("http://127.0.0.1:8090/a.mjpg");
        assert_eq!(source.schema, media_stream_schema_name());

        let with_credentials = MediaSource::new(
            "front_door",
            ThingId::mint(),
            Path::new("/cameras/front_door").expect("path valid"),
            Url::parse("http://user:secret@127.0.0.1:8090/a.mjpg").expect("url valid"),
            MediaStreamKind::Mjpeg,
        );
        assert_eq!(
            with_credentials.err(),
            Some(MediaProxyError::EmbeddedCredentials)
        );

        let bad_scheme = MediaSource::new(
            "front_door",
            ThingId::mint(),
            Path::new("/cameras/front_door").expect("path valid"),
            Url::parse("rtsp://127.0.0.1:8554/live").expect("url valid"),
            MediaStreamKind::Mjpeg,
        );
        assert_eq!(bad_scheme.err(), Some(MediaProxyError::InvalidUpstreamUrl));

        let bad_id = MediaSource::new(
            "front door/../x",
            ThingId::mint(),
            Path::new("/cameras/front_door").expect("path valid"),
            Url::parse("http://127.0.0.1:8090/a.mjpg").expect("url valid"),
            MediaStreamKind::Mjpeg,
        );
        assert_eq!(bad_id.err(), Some(MediaProxyError::InvalidSourceId));
    }

    #[test]
    fn debug_redacts_upstream_headers_and_url_details() {
        let source = sample_source("http://127.0.0.1:8090/media/playlist.m3u8?token=private")
            .with_upstream_header("x-camera-key", "top-secret")
            .expect("header valid");
        let rendered = format!("{source:?}");
        assert!(!rendered.contains("top-secret"));
        assert!(!rendered.contains("private"));
        assert!(rendered.contains("redacted"));
    }
}
