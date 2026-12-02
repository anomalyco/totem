//! Conversions between the public SDK types and the generated WIT bindings.
//!
//! Keeping these in one place means [`crate::host`] and the `export_adapter!`
//! bridge never mention a generated type by hand.

use crate::types::{
    AdapterError, EmitRequest, EventEnvelope, HmacSignRequest, HttpHeader, HttpRequest,
    HttpResponse, LogLevel,
};
use crate::wit::totem::adapter::types as wit;

impl From<&HttpHeader> for wit::HttpHeader {
    fn from(header: &HttpHeader) -> Self {
        Self {
            name: header.name.clone(),
            value: header.value.clone(),
        }
    }
}

impl From<wit::HttpHeader> for HttpHeader {
    fn from(header: wit::HttpHeader) -> Self {
        Self {
            name: header.name,
            value: header.value,
        }
    }
}

impl From<&HttpRequest> for wit::HttpRequest {
    fn from(request: &HttpRequest) -> Self {
        Self {
            method: request.method.clone(),
            url: request.url.clone(),
            headers: request.headers.iter().map(Into::into).collect(),
            body: request.body.clone(),
            timeout_ms: request.timeout_ms,
        }
    }
}

impl From<wit::HttpResponse> for HttpResponse {
    fn from(response: wit::HttpResponse) -> Self {
        Self {
            status: response.status,
            headers: response.headers.into_iter().map(Into::into).collect(),
            body: response.body,
        }
    }
}

impl From<&EmitRequest> for wit::EmitRequest {
    fn from(request: &EmitRequest) -> Self {
        Self {
            path: request.path.clone(),
            schema: request.schema.clone(),
            payload_json: request.payload_json.clone(),
            caused_by: request.caused_by.clone(),
        }
    }
}

impl From<wit::EventEnvelope> for EventEnvelope {
    fn from(event: wit::EventEnvelope) -> Self {
        Self {
            id: event.id,
            thing_id: event.thing_id,
            path: event.path,
            schema: event.schema,
            timestamp: event.timestamp,
            payload_json: event.payload_json,
            trace_id: event.trace_id,
            caused_by: event.caused_by,
            emitter: event.emitter,
        }
    }
}

impl From<&HmacSignRequest> for wit::HmacSignRequest {
    fn from(request: &HmacSignRequest) -> Self {
        Self {
            secret_handle: request.secret_handle.clone(),
            target_host: request.target_host.clone(),
            payload: request.payload.clone(),
        }
    }
}

impl From<AdapterError> for wit::AdapterError {
    fn from(error: AdapterError) -> Self {
        Self {
            code: error.code,
            message: error.message,
        }
    }
}

impl From<wit::AdapterError> for AdapterError {
    fn from(error: wit::AdapterError) -> Self {
        Self {
            code: error.code,
            message: error.message,
        }
    }
}

impl From<LogLevel> for wit::LogLevel {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Trace => Self::Trace,
            LogLevel::Debug => Self::Debug,
            LogLevel::Info => Self::Info,
            LogLevel::Warn => Self::Warn,
            LogLevel::Error => Self::Error,
        }
    }
}

impl From<wit::LogLevel> for LogLevel {
    fn from(level: wit::LogLevel) -> Self {
        match level {
            wit::LogLevel::Trace => Self::Trace,
            wit::LogLevel::Debug => Self::Debug,
            wit::LogLevel::Info => Self::Info,
            wit::LogLevel::Warn => Self::Warn,
            wit::LogLevel::Error => Self::Error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_error_crosses_the_boundary_both_ways() {
        let error = AdapterError::new("denied", "grant missing");
        let wit_error: wit::AdapterError = error.clone().into();
        assert_eq!(wit_error.code, "denied");
        assert_eq!(wit_error.message, "grant missing");

        let back: AdapterError = wit_error.into();
        assert_eq!(back, error);
    }

    #[test]
    fn log_level_crosses_the_boundary_both_ways() {
        for level in [
            LogLevel::Trace,
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warn,
            LogLevel::Error,
        ] {
            let wit_level: wit::LogLevel = level.into();
            let back: LogLevel = wit_level.into();
            assert_eq!(back, level);
        }
    }

    #[test]
    fn requests_and_responses_convert() {
        let request = HttpRequest::post("https://example.test/api", b"{}".to_vec())
            .header("content-type", "application/json")
            .timeout_ms(250);
        let wit_request: wit::HttpRequest = (&request).into();
        assert_eq!(wit_request.method, "POST");
        assert_eq!(wit_request.url, "https://example.test/api");
        assert_eq!(wit_request.headers.len(), 1);
        assert_eq!(wit_request.headers[0].name, "content-type");
        assert_eq!(wit_request.body.as_deref(), Some(b"{}".as_slice()));
        assert_eq!(wit_request.timeout_ms, Some(250));

        let response = HttpResponse::from(wit::HttpResponse {
            status: 201,
            headers: vec![wit::HttpHeader {
                name: "content-type".to_string(),
                value: "application/json".to_string(),
            }],
            body: b"{}".to_vec(),
        });
        assert_eq!(response.status, 201);
        assert_eq!(response.header("content-type"), Some("application/json"));

        let emit = EmitRequest::new("/adapters/demo/x", "reading@1", "{}").caused_by("parent");
        let wit_emit: wit::EmitRequest = (&emit).into();
        assert_eq!(wit_emit.schema, "reading@1");
        assert_eq!(wit_emit.caused_by.as_deref(), Some("parent"));

        let sign = HmacSignRequest::new("secret://key", "example.test", b"payload".to_vec());
        let wit_sign: wit::HmacSignRequest = (&sign).into();
        assert_eq!(wit_sign.secret_handle, "secret://key");
        assert_eq!(wit_sign.target_host, "example.test");
        assert_eq!(wit_sign.payload, b"payload".to_vec());
    }

    #[test]
    fn event_envelope_converts_in() {
        let wit_event = wit::EventEnvelope {
            id: "id".to_string(),
            thing_id: "thing".to_string(),
            path: "/adapters/demo/x".to_string(),
            schema: "reading@1".to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            payload_json: "{}".to_string(),
            trace_id: "trace".to_string(),
            caused_by: Some("parent".to_string()),
            emitter: "demo".to_string(),
        };
        let event = EventEnvelope::from(wit_event);
        assert_eq!(event.id, "id");
        assert_eq!(event.thing_id, "thing");
        assert_eq!(event.caused_by.as_deref(), Some("parent"));
    }
}
