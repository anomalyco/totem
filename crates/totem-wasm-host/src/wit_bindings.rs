//! Generated WebAssembly Component Model bindings from `wit/totem-adapter.wit`.
//!
//! Compiles and verifies `totem:adapter@0.1.0` directly at build time via
//! `wasmtime::component::bindgen!`, wiring the `totem:adapter/host` imports to
//! [`HostState`] with byte-proportional host fuel charging.

use totem_adapter_vault::EgressRequest;

use crate::state::{HostCallError, HostState};

wasmtime::component::bindgen!({
    path: "../../wit",
    world: "adapter",
    imports: { default: async },
    exports: { default: async },
});

impl From<HostCallError> for totem::adapter::types::AdapterError {
    fn from(err: HostCallError) -> Self {
        Self {
            code: err.code,
            message: err.message,
        }
    }
}

impl totem::adapter::types::Host for HostState {}

impl totem::adapter::host::Host for HostState {
    async fn bus_emit(
        &mut self,
        req: totem::adapter::types::EmitRequest,
    ) -> Result<String, totem::adapter::types::AdapterError> {
        let bytes = req
            .path
            .len()
            .saturating_add(req.schema.len())
            .saturating_add(req.payload_json.len())
            .saturating_add(req.caused_by.as_ref().map_or(0, String::len));
        self.charge_component_host_fuel(bytes)?;

        self.host_bus_emit(
            &req.path,
            &req.schema,
            &req.payload_json,
            req.caused_by.as_deref(),
        )
        .map_err(Into::into)
    }

    async fn http_fetch(
        &mut self,
        req: totem::adapter::types::HttpRequest,
    ) -> Result<totem::adapter::types::HttpResponse, totem::adapter::types::AdapterError> {
        let req_bytes: usize = req
            .method
            .len()
            .saturating_add(req.url.len())
            .saturating_add(req.body.as_ref().map_or(0, Vec::len))
            .saturating_add(
                req.headers
                    .iter()
                    .map(|h| h.name.len().saturating_add(h.value.len()))
                    .sum::<usize>(),
            );
        self.charge_component_host_fuel(req_bytes)?;

        let egress_req = EgressRequest {
            method: req.method,
            url: req.url,
            headers: req.headers.into_iter().map(|h| (h.name, h.value)).collect(),
            body: req.body,
            timeout_ms: req.timeout_ms.map(u64::from),
        };

        let resp = self
            .host_http_fetch(egress_req)
            .await
            .map_err(totem::adapter::types::AdapterError::from)?;

        let resp_bytes: usize = resp.body.len().saturating_add(
            resp.headers
                .iter()
                .map(|(k, v)| k.len().saturating_add(v.len()))
                .sum::<usize>(),
        );
        self.charge_component_host_fuel(resp_bytes)?;

        Ok(totem::adapter::types::HttpResponse {
            status: resp.status,
            headers: resp
                .headers
                .into_iter()
                .map(|(name, value)| totem::adapter::types::HttpHeader { name, value })
                .collect(),
            body: resp.body,
        })
    }

    async fn hmac_sha256(
        &mut self,
        req: totem::adapter::types::HmacSignRequest,
    ) -> Result<Vec<u8>, totem::adapter::types::AdapterError> {
        let bytes = req
            .secret_handle
            .len()
            .saturating_add(req.target_host.len())
            .saturating_add(req.payload.len())
            .saturating_add(32);
        self.charge_component_host_fuel(bytes)?;

        self.host_hmac_sha256(&req.secret_handle, &req.target_host, &req.payload)
            .await
            .map_err(Into::into)
    }

    async fn log(&mut self, level: totem::adapter::types::LogLevel, message: String) {
        if self.charge_component_host_fuel(message.len()).is_err() {
            return;
        }
        let level_str = match level {
            totem::adapter::types::LogLevel::Trace => "trace",
            totem::adapter::types::LogLevel::Debug => "debug",
            totem::adapter::types::LogLevel::Info => "info",
            totem::adapter::types::LogLevel::Warn => "warn",
            totem::adapter::types::LogLevel::Error => "error",
        };
        self.host_log(level_str, &message);
    }
}
