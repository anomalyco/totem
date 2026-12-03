//! Origin-locked URL construction and host-owned auth header injection.
//!
//! An adapter never holds a base URL, a credential or a socket. It returns an
//! [`HttpSpec`](crate::pure::HttpSpec) describing a request relative to its own prefix.
//! This module is the one place where that description becomes a concrete URL, and every
//! step is checked against the origin the host accepted at construction time:
//!
//! - the spec is validated before anything else is read from it;
//! - the relative path is appended to the base path, never replacing it;
//! - scheme, host and port are asserted unchanged after building;
//! - query pairs are encoded, not concatenated;
//! - authentication is attached by the host *after* the adapter's own headers were checked,
//!   and a host header that would collide with an adapter header is rejected.
//!
//! The result is a plain [`EgressRequest`] for [`EgressBroker`](totem_adapter_vault::EgressBroker),
//! which independently re-validates the manifest, egress rule, DNS-pinned address and secret
//! placeholders before any bytes leave the process.

use crate::pure::{HttpSpec, SchemaTag};
use totem_adapter_vault::EgressRequest;
use url::Url;

use super::bindings::{AuthInjection, HostBindings};
use super::error::RuntimeError;

/// A base URL parsed once, at interpreter construction, and reused for every request.
#[derive(Debug, Clone)]
pub(crate) struct BaseUrl {
    url: Url,
}

impl BaseUrl {
    /// Parses and validates a host-owned base URL.
    ///
    /// Requires an `http` or `https` URL with a host, no embedded credentials, no query and
    /// no fragment. Those are the parts a relative spec must never be able to influence.
    pub(crate) fn parse(raw: &str) -> Result<Self, RuntimeError> {
        let url = Url::parse(raw).map_err(|err| {
            RuntimeError::invalid_binding(format!("base_url '{raw}' is not a valid URL: {err}"))
        })?;

        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(RuntimeError::invalid_binding(format!(
                    "base_url scheme '{other}' is not http or https"
                )));
            }
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err(RuntimeError::invalid_binding(
                "base_url must include a host".to_string(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(RuntimeError::invalid_binding(
                "base_url must not embed a username or password".to_string(),
            ));
        }
        if url.query().is_some() {
            return Err(RuntimeError::invalid_binding(
                "base_url must not include a query string".to_string(),
            ));
        }
        if url.fragment().is_some() {
            return Err(RuntimeError::invalid_binding(
                "base_url must not include a fragment".to_string(),
            ));
        }

        Ok(Self { url })
    }

    /// Builds the absolute URL for `spec`, preserving the base origin and path prefix.
    pub(crate) fn build_url(&self, spec: &HttpSpec) -> Result<String, RuntimeError> {
        let base = &self.url;
        let base_path = base.path();

        // Append the relative path to the base path. `spec.relative_path` starts with a
        // single `/` after validation; trimming the base's trailing slash prevents `//`.
        let joined_path = if spec.relative_path == "/" {
            base_path.to_string()
        } else {
            format!("{}{}", base_path.trim_end_matches('/'), spec.relative_path)
        };

        if joined_path.contains(['%', ';']) {
            return Err(RuntimeError::spec_violation(
                "relative_path must not contain '%' or ';'".to_string(),
            ));
        }
        if joined_path
            .split('/')
            .any(|segment| segment == "." || segment.starts_with(".."))
        {
            return Err(RuntimeError::spec_violation(
                "relative_path resolves to a '.' or '..' traversal segment".to_string(),
            ));
        }
        if joined_path.contains("//") {
            return Err(RuntimeError::spec_violation(
                "relative_path would produce an empty path segment".to_string(),
            ));
        }

        let mut built = base.clone();
        built.set_path(&joined_path);

        // Replace any query entirely: a spec's query is the only query on the wire.
        built.set_query(None);
        if !spec.query.is_empty() {
            let mut pairs = built.query_pairs_mut();
            for (key, value) in &spec.query {
                pairs.append_pair(key, value);
            }
        }

        // --- Origin lock -------------------------------------------------------------
        if built.scheme() != base.scheme()
            || built.host_str() != base.host_str()
            || built.port_or_known_default() != base.port_or_known_default()
        {
            return Err(RuntimeError::spec_violation(format!(
                "built URL origin '{}://{}' does not match base origin '{}://{}'",
                built.scheme(),
                built.host_str().unwrap_or_default(),
                base.scheme(),
                base.host_str().unwrap_or_default(),
            )));
        }
        if !built.username().is_empty() || built.password().is_some() {
            return Err(RuntimeError::spec_violation(
                "built URL must not carry userinfo".to_string(),
            ));
        }
        if built.fragment().is_some() {
            return Err(RuntimeError::spec_violation(
                "built URL must not carry a fragment".to_string(),
            ));
        }

        // The built path must stay inside the base path prefix, not merely under the host.
        if base_path != "/" {
            let prefix = base_path.trim_end_matches('/');
            let path = built.path();
            if path != prefix && !path.starts_with(&format!("{prefix}/")) {
                return Err(RuntimeError::spec_violation(format!(
                    "built path '{path}' escaped base path prefix '{prefix}'"
                )));
            }
        }

        Ok(built.to_string())
    }
}

/// Builds the complete host-side egress request for `bindings` and `spec`.
pub(crate) fn build_egress_request(
    base: &BaseUrl,
    bindings: &HostBindings,
    spec: &HttpSpec,
) -> Result<EgressRequest, RuntimeError> {
    // 1. The adapter's own description is validated before any field is trusted.
    spec.validate().map_err(|err| {
        RuntimeError::spec_violation(format!("adapter HTTP spec rejected: {err}"))
    })?;

    // 2. Origin-locked URL.
    let url = base.build_url(spec)?;

    // 3. Adapter headers first, then the host-owned auth headers.
    let mut headers = spec.headers.clone();
    for (name, value) in auth_headers(&bindings.auth, &bindings.additional_auth, &headers)? {
        headers.push((name, value));
    }

    let timeout_ms = u64::try_from(bindings.request_timeout.as_millis()).unwrap_or(u64::MAX);

    Ok(EgressRequest {
        method: spec.method.as_str().to_string(),
        url,
        headers,
        body: spec.body.clone(),
        timeout_ms: Some(timeout_ms.max(1)),
    })
}

/// Validates an [`AuthInjection`] at construction time.
///
/// A malformed header name or control character in the prefix should fail before the adapter
/// ever starts, not on the first command.
pub(crate) fn validate_auth_injection(auth: &AuthInjection) -> Result<(), RuntimeError> {
    match auth {
        AuthInjection::None | AuthInjection::BearerSecret { .. } => Ok(()),
        AuthInjection::HeaderSecret {
            header_name,
            prefix,
            ..
        } => {
            validate_auth_header_name(header_name)?;
            if let Some(prefix) = prefix {
                if prefix.contains(['\r', '\n', '\0']) {
                    return Err(RuntimeError::invalid_binding(
                        "auth header prefix contains a control character".to_string(),
                    ));
                }
            }
            Ok(())
        }
    }
}

/// Validates every credential injection a set of bindings declares, and refuses two injections
/// that would write the same header.
pub(crate) fn validate_bindings_auth(bindings: &HostBindings) -> Result<(), RuntimeError> {
    validate_auth_injection(&bindings.auth)?;
    for extra in &bindings.additional_auth {
        validate_auth_injection(extra)?;
    }
    // Reject a duplicate header name before any request exists, reusing the same rule the
    // request builder applies.
    let mut seen: Vec<String> = Vec::new();
    for injection in std::iter::once(&bindings.auth).chain(bindings.additional_auth.iter()) {
        let Some((name, _)) = auth_header(injection, &[])? else {
            continue;
        };
        let folded = name.to_ascii_lowercase().replace('_', "-");
        if seen.contains(&folded) {
            return Err(RuntimeError::invalid_binding(format!(
                "two host-owned auth injections both write header '{name}'"
            )));
        }
        seen.push(folded);
    }
    Ok(())
}

/// The single header the host attaches on the adapter's behalf.
fn auth_header(
    auth: &AuthInjection,
    adapter_headers: &[(String, String)],
) -> Result<Option<(String, String)>, RuntimeError> {
    match auth {
        AuthInjection::None => Ok(None),
        AuthInjection::BearerSecret { secret_handle } => Ok(Some((
            "Authorization".to_string(),
            format!("Bearer {secret_handle}"),
        ))),
        AuthInjection::HeaderSecret {
            header_name,
            secret_handle,
            prefix,
        } => {
            validate_auth_header_name(header_name)?;

            let folded_host = header_name.to_ascii_lowercase().replace('_', "-");
            let collision = adapter_headers
                .iter()
                .any(|(name, _)| name.trim().to_ascii_lowercase().replace('_', "-") == folded_host);
            if collision {
                return Err(RuntimeError::spec_violation(format!(
                    "adapter must not set host-owned auth header '{header_name}'"
                )));
            }

            let prefix = prefix.as_deref().unwrap_or_default();
            if prefix.contains(['\r', '\n', '\0']) {
                return Err(RuntimeError::invalid_binding(
                    "auth header prefix contains a control character".to_string(),
                ));
            }

            Ok(Some((
                header_name.clone(),
                format!("{prefix}{secret_handle}"),
            )))
        }
    }
}

/// Every header the host attaches on the adapter's behalf, in declaration order.
///
/// Two injections may never write the same header name: a second credential that silently
/// replaced the first would make the request's authority depend on declaration order.
fn auth_headers(
    primary: &AuthInjection,
    additional: &[AuthInjection],
    adapter_headers: &[(String, String)],
) -> Result<Vec<(String, String)>, RuntimeError> {
    let mut out: Vec<(String, String)> = Vec::new();
    for injection in std::iter::once(primary).chain(additional.iter()) {
        let Some((name, value)) = auth_header(injection, adapter_headers)? else {
            continue;
        };
        let folded = name.to_ascii_lowercase().replace('_', "-");
        if out
            .iter()
            .any(|(existing, _)| existing.to_ascii_lowercase().replace('_', "-") == folded)
        {
            return Err(RuntimeError::invalid_binding(format!(
                "two host-owned auth injections both write header '{name}'"
            )));
        }
        out.push((name, value));
    }
    Ok(out)
}

/// Headers that describe the transport itself and therefore belong strictly to the host.
const FORBIDDEN_AUTH_HEADERS: &[&str] = &[
    "host",
    "accept-encoding",
    "range",
    "if-range",
    "te",
    "transfer-encoding",
    "content-length",
    "connection",
    "upgrade",
];

/// Validates a host-owned header name as an RFC 7230 token and rejects transport headers.
fn validate_auth_header_name(name: &str) -> Result<(), RuntimeError> {
    if name.is_empty() {
        return Err(RuntimeError::invalid_binding(
            "auth header name must not be empty".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
    {
        return Err(RuntimeError::invalid_binding(format!(
            "auth header name '{name}' is not a valid HTTP token"
        )));
    }
    if FORBIDDEN_AUTH_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(RuntimeError::invalid_binding(format!(
            "auth header name '{name}' is a host transport header"
        )));
    }
    Ok(())
}

/// Returns the [`totem_core::SchemaName`] for an algebra [`SchemaTag`].
///
/// The two grammars coincide, so this conversion is total; the error path only exists to
/// keep a corrupt tag from panicking.
pub(crate) fn schema_name_from_tag(
    tag: &SchemaTag,
) -> Result<totem_core::SchemaName, RuntimeError> {
    totem_core::SchemaName::parse(tag.as_str()).map_err(RuntimeError::Core)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::pure::{HttpSpec, SchemaTag, ThingKey};
    use serde_json::json;
    use totem_core::{EgressRule, Schema, SchemaName};

    use super::*;

    fn bindings(base_url: &str) -> HostBindings {
        HostBindings::new(
            "test-adapter",
            "/test",
            base_url,
            EgressRule::HostPattern {
                hosts: vec!["api.example.com".to_string()],
            },
        )
        .expect("valid bindings")
    }

    fn base(base_url: &str) -> BaseUrl {
        BaseUrl::parse(base_url).expect("valid base")
    }

    #[test]
    fn appends_relative_path_without_dropping_the_base_prefix() {
        let base = base("https://api.example.com/api/v1");
        let spec = HttpSpec::get("/items");

        let request =
            build_egress_request(&base, &bindings("https://api.example.com/api/v1"), &spec)
                .expect("build");
        assert_eq!(request.url, "https://api.example.com/api/v1/items");
        assert_eq!(request.method, "GET");
        assert!(request.body.is_none());
    }

    #[test]
    fn keeps_a_versioned_base_prefix_for_a_device_style_path() {
        // A vendor base URL often already carries `/v1`; the adapter's relative path must be
        // appended to it, never replace it (which would silently drop the version segment).
        for (base_url, expected) in [
            ("https://host.example/v1", "https://host.example/v1/devices"),
            ("https://host.example/v1/", "https://host.example/v1/devices"),
        ] {
            let request = build_egress_request(
                &base(base_url),
                &bindings(base_url),
                &HttpSpec::get("/devices"),
            )
            .expect("build");
            assert_eq!(request.url, expected);
        }
    }

    #[test]
    fn encodes_query_pairs_instead_of_concatenating_them() {
        let base = base("https://api.example.com/");
        let spec = HttpSpec::get("/items")
            .with_query("page", "2")
            .with_query("q", "a b&c");

        let request = build_egress_request(&base, &bindings("https://api.example.com/"), &spec)
            .expect("build");
        assert_eq!(
            request.url,
            "https://api.example.com/items?page=2&q=a+b%26c"
        );
    }

    #[test]
    fn rejects_an_absolute_or_protocol_relative_target() {
        for path in ["https://evil.example/x", "//evil.example/x", "/a/../b"] {
            let spec = HttpSpec::get(path);
            let err = build_egress_request(
                &base("https://api.example.com"),
                &bindings("https://api.example.com"),
                &spec,
            )
            .expect_err("must reject");
            assert!(
                matches!(err, RuntimeError::HttpSpecViolation { .. }),
                "unexpected error for {path}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_adapter_supplied_authorization_headers() {
        let spec = HttpSpec::get("/items").with_header("Authorization", "Bearer stolen");
        let err = build_egress_request(
            &base("https://api.example.com"),
            &bindings("https://api.example.com"),
            &spec,
        )
        .expect_err("must reject");
        assert!(matches!(err, RuntimeError::HttpSpecViolation { .. }));
    }

    #[test]
    fn bearer_auth_is_attached_by_the_host_as_an_opaque_handle() {
        let bounds = bindings("https://api.example.com").with_auth(AuthInjection::BearerSecret {
            secret_handle: "secret://aladdin_oauth".to_string(),
        });
        let request = build_egress_request(
            &base("https://api.example.com"),
            &bounds,
            &HttpSpec::get("/items"),
        )
        .expect("build");

        assert_eq!(
            request.headers,
            vec![(
                "Authorization".to_string(),
                "Bearer secret://aladdin_oauth".to_string()
            )]
        );
    }

    #[test]
    fn header_secret_rejects_collision_with_an_adapter_header() {
        let bounds = bindings("https://api.example.com").with_auth(AuthInjection::HeaderSecret {
            header_name: "X-Custom-Secret".to_string(),
            secret_handle: "secret://vendor_oauth".to_string(),
            prefix: None,
        });
        for colliding in ["x-custom-secret", "X-Custom-Secret", "X_Custom_Secret"] {
            let spec = HttpSpec::get("/items").with_header(colliding, "adapter-supplied");
            let err = build_egress_request(&base("https://api.example.com"), &bounds, &spec)
                .expect_err("collision must be rejected");
            assert!(
                matches!(err, RuntimeError::HttpSpecViolation { .. }),
                "expected HttpSpecViolation for {colliding}, got {err:?}"
            );
        }
    }

    #[test]
    fn header_secret_applies_a_prefix_after_validation() {
        let bounds = bindings("https://api.example.com").with_auth(AuthInjection::HeaderSecret {
            header_name: "X-Api-Key".to_string(),
            secret_handle: "secret://vendor_oauth".to_string(),
            prefix: Some("Key ".to_string()),
        });
        let request = build_egress_request(
            &base("https://api.example.com"),
            &bounds,
            &HttpSpec::get("/items"),
        )
        .expect("build");
        assert_eq!(
            request.headers,
            vec![(
                "X-Api-Key".to_string(),
                "Key secret://vendor_oauth".to_string()
            )]
        );
    }

    #[test]
    fn rejects_base_urls_with_credentials_query_or_fragment() {
        for raw in [
            "https://user:pass@api.example.com",
            "https://api.example.com/?x=1",
            "https://api.example.com/#frag",
            "ftp://api.example.com",
            "not a url",
        ] {
            assert!(
                BaseUrl::parse(raw).is_err(),
                "expected '{raw}' to be rejected"
            );
        }
    }

    #[test]
    fn percent_encoded_and_matrix_traversal_are_rejected() {
        let base = base("https://api.example.com/api/accounts/123");
        let bounds = bindings("https://api.example.com/api/accounts/123");
        for path in [
            "/%2e%2e/admin",
            "/x/..%2f..%2f456/items",
            "/..;/456/items",
            "/%252e%252e/456/items",
        ] {
            let spec = HttpSpec::get(path);
            let err = build_egress_request(&base, &bounds, &spec)
                .expect_err("must not escape the base path");
            assert!(
                matches!(err, RuntimeError::HttpSpecViolation { .. }),
                "expected HttpSpecViolation for {path}, got {err:?}"
            );
        }
    }

    #[test]
    fn schema_tags_convert_to_registered_schema_names() {
        let tag = SchemaTag::new("cover@1").expect("tag");
        assert_eq!(
            schema_name_from_tag(&tag).expect("name"),
            SchemaName::parse("cover@1").expect("name")
        );
    }

    #[test]
    fn bindings_validate_the_prefix_and_defaults() {
        let bounds = bindings("https://api.example.com");
        assert_eq!(bounds.owned_prefix.as_str(), "/test");
        assert_eq!(bounds.request_timeout, Duration::from_secs(10));
        assert!(bounds.poll_on_start);
        assert!(matches!(
            bounds.schedule,
            crate::PollSchedule::ClockBus { .. }
        ));

        let key = ThingKey::new("door-1").expect("key");
        let bounds = bounds.with_initial_thing(key, Vec::new());
        assert_eq!(bounds.initial_things.len(), 1);

        let schema = Schema::new(
            SchemaName::parse("cover@1").expect("schema"),
            json!({ "type": "object" }),
        );
        let bounds = bounds.with_schema(schema);
        assert_eq!(bounds.schemas.len(), 1);
    }

    #[test]
    fn invalid_owned_prefix_is_rejected() {
        let err = HostBindings::new(
            "bad",
            "not-absolute",
            "https://api.example.com",
            EgressRule::None,
        )
        .expect_err("prefix must be absolute");
        let _ = err;
    }
}
