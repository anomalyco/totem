//! Capability-gated host imports available to a sandboxed Totem Adapter.
//!
//! Deny-by-default: an Adapter has no ambient filesystem, socket, environment or
//! secret access. Every function here crosses the Component Model boundary into
//! the host, which enforces `Grant` checks before anything happens:
//!
//! - [`bus_emit`] and [`emit_json`] mint Events through the Adapter's own
//!   context, so only Paths under the Adapter's owned prefix can be written.
//! - [`http_fetch`] goes through the Capability-Gated Egress Broker, which
//!   strips and re-applies `secret://<name>` handles host-side.
//! - [`hmac_sha256`] signs host-side, so raw secret material never enters
//!   Adapter memory.
//!
//! When this crate is compiled for a non-Wasm target (for example while running
//! a guest Adapter's own unit tests natively) there is no host to call. The
//! functions then return a structured [`crate::AdapterError`] with code
//! `host_unavailable` instead of trapping, and [`log`] is a no-op.

use crate::types::{
    AdapterResult, EmitRequest, HmacSignRequest, HttpRequest, HttpResponse, LogLevel,
};

/// Emit a Schema-valid Event through the Adapter's context and return its EventId.
pub fn bus_emit(req: &EmitRequest) -> AdapterResult<String> {
    platform::bus_emit(req)
}

/// Serialize `payload` to JSON and emit it as an Event.
///
/// Convenience wrapper over [`EmitRequest::json`] plus [`bus_emit`].
pub fn emit_json<T: serde::Serialize>(
    path: &str,
    schema: &str,
    payload: &T,
    caused_by: Option<&str>,
) -> AdapterResult<String> {
    let request = EmitRequest::json(path, schema, payload)?;
    let request = match caused_by {
        Some(event_id) => request.caused_by(event_id),
        None => request,
    };
    bus_emit(&request)
}

/// Execute an outbound HTTP request through the Capability-Gated Egress Broker.
pub fn http_fetch(req: &HttpRequest) -> AdapterResult<HttpResponse> {
    platform::http_fetch(req)
}

/// Compute HMAC-SHA256 host-side using a sealed secret bound to the target host.
pub fn hmac_sha256(req: &HmacSignRequest) -> AdapterResult<Vec<u8>> {
    platform::hmac_sha256(req)
}

/// Emit a structured log entry to the host telemetry sink.
pub fn log(level: LogLevel, message: &str) {
    platform::log(level, message);
}

/// Log at [`LogLevel::Trace`].
pub fn log_trace(message: &str) {
    log(LogLevel::Trace, message);
}

/// Log at [`LogLevel::Debug`].
pub fn log_debug(message: &str) {
    log(LogLevel::Debug, message);
}

/// Log at [`LogLevel::Info`].
pub fn log_info(message: &str) {
    log(LogLevel::Info, message);
}

/// Log at [`LogLevel::Warn`].
pub fn log_warn(message: &str) {
    log(LogLevel::Warn, message);
}

/// Log at [`LogLevel::Error`].
pub fn log_error(message: &str) {
    log(LogLevel::Error, message);
}

#[cfg(target_arch = "wasm32")]
mod platform {
    //! Real Component Model imports.

    use super::{AdapterResult, EmitRequest, HmacSignRequest, HttpRequest, HttpResponse, LogLevel};
    use crate::wit::totem::adapter::host as wit_host;
    use crate::wit::totem::adapter::types as wit;

    pub(super) fn bus_emit(req: &EmitRequest) -> AdapterResult<String> {
        let request: wit::EmitRequest = req.into();
        wit_host::bus_emit(&request).map_err(Into::into)
    }

    pub(super) fn http_fetch(req: &HttpRequest) -> AdapterResult<HttpResponse> {
        let request: wit::HttpRequest = req.into();
        wit_host::http_fetch(&request)
            .map(HttpResponse::from)
            .map_err(Into::into)
    }

    pub(super) fn hmac_sha256(req: &HmacSignRequest) -> AdapterResult<Vec<u8>> {
        let request: wit::HmacSignRequest = req.into();
        wit_host::hmac_sha256(&request).map_err(Into::into)
    }

    pub(super) fn log(level: LogLevel, message: &str) {
        wit_host::log(level.into(), message);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod platform {
    //! Native shims used when a guest Adapter is unit tested on the host.

    use super::{AdapterResult, EmitRequest, HmacSignRequest, HttpRequest, HttpResponse, LogLevel};
    use crate::types::AdapterError;

    fn host_unavailable(import: &str) -> AdapterError {
        AdapterError::new(
            "host_unavailable",
            format!("`{import}` is only available inside the Totem Wasm host runtime"),
        )
    }

    pub(super) fn bus_emit(_req: &EmitRequest) -> AdapterResult<String> {
        Err(host_unavailable("bus-emit"))
    }

    pub(super) fn http_fetch(_req: &HttpRequest) -> AdapterResult<HttpResponse> {
        Err(host_unavailable("http-fetch"))
    }

    pub(super) fn hmac_sha256(_req: &HmacSignRequest) -> AdapterResult<Vec<u8>> {
        Err(host_unavailable("hmac-sha256"))
    }

    pub(super) fn log(_level: LogLevel, _message: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_helpers_do_not_trap() {
        log_trace("trace");
        log_debug("debug");
        log_info("info");
        log_warn("warn");
        log_error("error");
        log(LogLevel::Info, "info");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn host_calls_report_host_unavailable_off_target() {
        let emit = EmitRequest::new("/adapters/demo/x", "reading@1", "{}");
        let error = bus_emit(&emit).expect_err("native build should not reach a host");
        assert_eq!(error.code, "host_unavailable");
        assert!(error.message.contains("bus-emit"));

        let error =
            emit_json("/adapters/demo/x", "reading@1", &42_u8, None).expect_err("native build");
        assert_eq!(error.code, "host_unavailable");

        let error =
            http_fetch(&HttpRequest::get("https://example.test")).expect_err("native build");
        assert_eq!(error.code, "host_unavailable");

        let error = hmac_sha256(&HmacSignRequest::new(
            "secret://key",
            "example.test",
            b"x".to_vec(),
        ))
        .expect_err("native build");
        assert_eq!(error.code, "host_unavailable");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn emit_json_validates_the_payload_before_the_hop() {
        /// A payload that can never be encoded as JSON.
        struct NotJson;

        impl serde::Serialize for NotJson {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(<S::Error as serde::ser::Error>::custom("payload rejected"))
            }
        }

        let error = emit_json("/adapters/demo/x", "reading@1", &NotJson, None)
            .expect_err("payload cannot be encoded");
        assert_eq!(error.code, "invalid_payload");
    }
}
