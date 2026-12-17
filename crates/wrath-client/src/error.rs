//! Errors produced by [`crate::WrathClient`].
//!
//! The error surface is deliberately free of secrets: the Bearer capability token is
//! validated at construction time and never embedded in any variant. `reqwest::Error`
//! only carries the request URL (never the `Authorization` header), so
//! [`ClientError::Transport`] cannot leak a token through `Debug` or `Display`.

use thiserror::Error;

/// Errors returned by [`crate::WrathClient`].
#[derive(Debug, Error)]
pub enum ClientError {
    /// The configured base URL is not a valid `http`/`https` origin.
    #[error("invalid base URL: {0}")]
    InvalidBaseUrl(String),

    /// A configuration value (capability token) cannot be used as an HTTP header value.
    #[error("invalid header value: {0}")]
    InvalidHeader(String),

    /// The operation requires a capability token and none was configured.
    ///
    /// Deliberately surface-neutral: this error reaches both CLI stderr and MCP tool
    /// results, so it must not name a CLI flag or environment variable.
    #[error("missing capability token")]
    MissingToken,

    /// The HTTP transport failed (connection, TLS, timeout, body read).
    ///
    /// `reqwest::Error` renders only the request URL, never request headers, so the
    /// Bearer token cannot appear in its `Debug` or `Display` output.
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// An operation exceeded its configured deadline (for example the SSE handshake).
    #[error("timed out: {0}")]
    Timeout(String),

    /// The server answered with a non-success status and an API error envelope.
    #[error("server returned HTTP {status} ({code}): {message}")]
    Api {
        /// HTTP status code returned by the server.
        status: u16,
        /// Stable machine-readable error code from the API envelope.
        code: String,
        /// Human-readable error message from the API envelope.
        message: String,
    },

    /// A response body could not be read within limits or deserialized.
    #[error("failed to decode server response: {0}")]
    Decode(String),

    /// The SSE stream could not be parsed within the configured limits.
    #[error("SSE stream parse error: {0}")]
    Sse(String),

    /// The server revoked the event stream (for example after a grant epoch change).
    #[error("event stream revoked by server: {reason}")]
    StreamRevoked {
        /// Server-supplied revocation reason.
        reason: String,
    },
}

/// What prevented an HTTP exchange, without any request or response data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportCause {
    /// The OS could not route to the host or network.
    HostUnreachable { os_code: Option<i32> },
    /// The OS denied network access (for example, macOS Local Network privacy).
    PermissionDenied { os_code: Option<i32> },
    /// The destination refused the connection.
    ConnectionRefused,
    /// The resolver could not find an address for the host.
    DnsFailed,
    /// The connection or request exceeded its deadline.
    Timeout,
    /// TLS negotiation or certificate validation failed.
    Tls,
    /// No more specific cause was available.
    Other,
}

impl TransportCause {
    /// A shared CLI and assistant diagnostic. Only show the HTTP origin, never
    /// credentials, path, query, headers or the underlying error text.
    pub fn message(self, url: &str) -> String {
        let parsed = url::Url::parse(url)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"));
        let origin = parsed
            .as_ref()
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_else(|| "the configured address".into());
        match self {
            Self::HostUnreachable { os_code } | Self::PermissionDenied { os_code } => {
                let code = os_code.map(|n| format!(" (errno {n})")).unwrap_or_default();
                let lan = match parsed.as_ref().and_then(url::Url::host) {
                    Some(url::Host::Ipv4(ip)) => ip.is_private() || ip.is_link_local(),
                    Some(url::Host::Ipv6(ip)) => match ip.to_canonical() {
                        std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
                        std::net::IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
                    },
                    Some(url::Host::Domain(name)) => {
                        let host = name.trim_end_matches('.');
                        (host != "localhost" && !host.contains('.'))
                            || host.ends_with(".local")
                            || host.ends_with(".lan")
                            || host.ends_with(".home.arpa")
                    }
                    None => false,
                };
                let advice = if lan {
                    "Check LAN or VLAN routing. On macOS, allow the connecting app in System Settings > Privacy & Security > Local Network."
                } else {
                    "Check the hub address and network routing."
                };
                if matches!(self, Self::PermissionDenied { .. }) {
                    format!("The operating system denied network access{code} for {origin}. {advice}")
                } else {
                    format!("The operating system reported no route to host{code} for {origin}. {advice}")
                }
            }
            Self::ConnectionRefused => format!(
                "Can't reach the hub at {origin}. Is wrathd running? Connection refused: nothing is listening on that port."
            ),
            Self::DnsFailed => format!(
                "Could not resolve the hostname for {origin}. Check the spelling and DNS settings."
            ),
            Self::Timeout => format!(
                "The hub at {origin} did not answer in time. Check that wrathd is running and that this machine can reach it."
            ),
            Self::Tls => format!(
                "Could not establish a secure connection to {origin}. Check the hub's TLS certificate and hostname."
            ),
            Self::Other => format!("Can't reach the hub at {origin}. Is wrathd running?"),
        }
    }
}

fn classify(mut source: &(dyn std::error::Error + 'static)) -> TransportCause {
    use std::io::{Error, ErrorKind};
    loop {
        if let Some(io) = source.downcast_ref::<Error>() {
            match io.kind() {
                // std maps the platform's EHOSTUNREACH (65 on macOS, 113 on Linux).
                ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => {
                    return TransportCause::HostUnreachable {
                        os_code: io.raw_os_error(),
                    };
                }
                ErrorKind::PermissionDenied => {
                    return TransportCause::PermissionDenied {
                        os_code: io.raw_os_error(),
                    };
                }
                ErrorKind::ConnectionRefused => return TransportCause::ConnectionRefused,
                ErrorKind::TimedOut => return TransportCause::Timeout,
                _ => {}
            }
            // io::Error::source skips the wrapped error itself.
            if let Some(inner) = io.get_ref() {
                source = inner;
                continue;
            }
        }
        // The connector does not expose typed DNS or TLS causes. Match only
        // fixed error descriptions, never echo the text or inspect the URL.
        let text = source.to_string();
        if text.starts_with("invalid peer certificate")
            || text.starts_with("received fatal alert")
            || text.starts_with("peer is incompatible")
            || text.starts_with("received corrupt message")
            || text.starts_with("invalid TLS")
        {
            return TransportCause::Tls;
        }
        if text.starts_with("dns error") || text.starts_with("failed to lookup address information")
        {
            return TransportCause::DnsFailed;
        }
        let Some(next) = source.source() else {
            return TransportCause::Other;
        };
        source = next;
    }
}

impl ClientError {
    /// Classifies transport failures without returning the request or its sources.
    pub fn transport_cause(&self) -> Option<TransportCause> {
        match self {
            Self::Timeout(_) => Some(TransportCause::Timeout),
            Self::Transport(err) if err.is_timeout() => Some(TransportCause::Timeout),
            Self::Transport(err) => Some(classify(err)),
            _ => None,
        }
    }

    /// Returns the HTTP status carried by [`ClientError::Api`], if any.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns the stable API error code carried by [`ClientError::Api`], if any.
    pub fn api_code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => Some(code.as_str()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn transport_cause_preserves_only_the_os_code() {
        for kind in [ErrorKind::HostUnreachable, ErrorKind::NetworkUnreachable] {
            let err = Error::new(kind, "private details");
            assert_eq!(
                classify(&err),
                TransportCause::HostUnreachable { os_code: None }
            );
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let code = if cfg!(target_os = "macos") { 65 } else { 113 };
            let err = Error::other(Error::from_raw_os_error(code));
            assert_eq!(
                classify(&err),
                TransportCause::HostUnreachable {
                    os_code: Some(code)
                }
            );
        }
        assert_eq!(
            classify(&Error::from(ErrorKind::ConnectionRefused)),
            TransportCause::ConnectionRefused
        );
    }

    #[test]
    fn permission_denied_suggests_local_network_only_for_lan_hosts() {
        let cause = classify(&Error::from(ErrorKind::PermissionDenied));
        assert_eq!(cause, TransportCause::PermissionDenied { os_code: None });
        for host in ["hub.local", "hub.local."] {
            let message = cause.message(&format!("https://{host}/"));
            assert!(message.contains("Local Network"));
            assert!(message.contains("denied network access"));
        }
        assert!(!cause.message("https://example.org.").contains("Local Network"));
    }

    #[test]
    fn diagnostics_never_show_credentials_or_request_data() {
        let cause = TransportCause::HostUnreachable { os_code: Some(65) };
        let mut url = url::Url::parse("https://hub.local:8787/private?key=value#fragment").unwrap();
        url.set_username("user").unwrap();
        url.set_password(Some("secret")).unwrap();
        let message = cause.message(url.as_str());
        assert!(message.contains("https://hub.local:8787"));
        for hidden in ["user", "secret", "private", "key", "value", "fragment"] {
            assert!(!message.contains(hidden));
        }
        assert!(!cause.message("secret").contains("secret"));
    }

    #[test]
    fn transport_cause_recognizes_lookup_and_tls_failures() {
        let dns = Error::other("failed to lookup address information: name unavailable");
        assert_eq!(classify(&dns), TransportCause::DnsFailed);
        let tls = Error::new(
            ErrorKind::InvalidData,
            "invalid peer certificate: UnknownIssuer",
        );
        assert_eq!(classify(&tls), TransportCause::Tls);
        assert_eq!(classify(&Error::other("unrelated")), TransportCause::Other);
        assert_eq!(
            ClientError::Timeout(String::new()).transport_cause(),
            Some(TransportCause::Timeout)
        );
        assert_eq!(ClientError::MissingToken.transport_cause(), None);
    }
}
