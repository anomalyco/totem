//! Shared host state bridging sandboxed WASM guests to `totem-core` `AdapterContext`
//! and `totem-adapter-vault` `EgressBroker`.
//!
//! Enforces:
//! - Monotonic provenance chaining: during `on_event`, all guest `bus_emit` outputs are
//!   constructed via `Event::derived_from(current_event, ...)`, ignoring forged/mismatched
//!   guest `caused_by` values so untrusted/LLM provenance can never be laundered.
//! - Bounded host heap allocations: `logs` is a ring buffer (`VecDeque`) capped at
//!   `max_log_entries` and `thing_cache` is capped at `max_cached_things`.
//! - Host-call fuel accounting proportional to bytes transferred.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use totem_adapter_vault::{EgressBroker, EgressRequest, EgressResponse, VaultError};
use totem_core::{
    AdapterContext, AdapterManifest, Event, EventKind, Origin, Path, SchemaName, ThingId,
};
use wasmtime::component::ResourceTable;
use wasmtime::StoreLimits;
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::limits::SandboxLimits;

/// Structured log entry emitted by a sandboxed WASM adapter through the host log import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterLogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub message: String,
}

/// Structured host-call error surfaced across the WIT or core-module ABI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCallError {
    pub code: String,
    pub message: String,
}

impl HostCallError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn from_vault(err: VaultError) -> Self {
        let code = match &err {
            VaultError::Manifest(_) => "manifest_invalid",
            VaultError::SecretNotFound { .. } => "secret_not_found",
            VaultError::ManifestSecretDenied { .. } => "manifest_secret_denied",
            VaultError::ManifestHostDenied { .. } => "manifest_host_denied",
            VaultError::SecretHostDenied { .. } => "secret_host_denied",
            VaultError::SecretExpired { .. } => "secret_expired",
            VaultError::SecretKindMismatch { .. } => "secret_kind_mismatch",
            VaultError::UnsupportedResponseEncoding { .. } => "unsupported_response_encoding",
            VaultError::SsrfBlocked { .. } => "ssrf_blocked",
            VaultError::InvalidUrl { .. } => "invalid_url",
            VaultError::InvalidMethod(_) => "invalid_method",
            VaultError::InvalidHeader { .. } => "invalid_header",
            VaultError::InvalidPlaceholder(_) => "invalid_placeholder",
            VaultError::DnsResolutionFailed { .. } => "dns_failed",
            VaultError::TooManyRedirects { .. } => "too_many_redirects",
            VaultError::Timeout { .. } => "timeout",
            VaultError::ResponseTooLarge { .. } => "response_too_large",
            VaultError::HttpTransport(_) => "http_transport",
            VaultError::TlsError(_) => "tls_error",
            VaultError::Crypto(_) => "crypto_error",
            VaultError::WrongKey { .. } => "vault_wrong_key",
            VaultError::StorageIo(_) => "storage_io",
            VaultError::OAuthRefreshFailed { .. } => "oauth_refresh_failed",
        };
        Self::new(code, err.to_string())
    }
}

/// Host state attached to each Wasmtime `Store`.
///
/// Holds ZERO raw secrets: all HTTP credential injection and HMAC signing are
/// delegated to [`EgressBroker`], and all Event emissions are delegated to the
/// capability-checked [`AdapterContext`].
pub struct HostState {
    pub manifest: AdapterManifest,
    pub ctx: AdapterContext,
    pub broker: Arc<EgressBroker>,
    pub limits: SandboxLimits,
    pub store_limits: StoreLimits,
    pub logs: VecDeque<AdapterLogEntry>,
    pub thing_cache: HashMap<Path, ThingId>,
    pub last_http_error: Option<HostCallError>,
    /// Currently handled incoming Event during `call_on_event` (prevents provenance laundering).
    pub current_event: Option<Event>,
    /// Cumulative fuel charged by Component Model host imports during the active call.
    pub component_host_fuel_charged: u64,
    /// Set to `true` if a Component Model host import exhausted the per-call fuel budget.
    pub component_host_fuel_exhausted: bool,
    /// Zero-ambient-authority WASI p2 runtime context (empty env/args, closed stdin,
    /// sink stdout/stderr, no filesystem preopens, no sockets).
    pub wasi_ctx: WasiCtx,
    /// Bounded WASI resource handle table preventing resource-handle host heap DoS.
    pub resource_table: ResourceTable,
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.resource_table,
        }
    }
}

impl HostState {
    pub fn new(
        manifest: AdapterManifest,
        ctx: AdapterContext,
        broker: Arc<EgressBroker>,
        limits: SandboxLimits,
        initial_things: HashMap<Path, ThingId>,
    ) -> Self {
        let store_limits = limits.build_store_limits();
        // Deny-by-default WASI context: ZERO env vars, ZERO CLI args, ZERO preopens,
        // closed EOF stdin, discard stdout/stderr, no host sockets, tiny random cap.
        let mut wasi_builder = WasiCtxBuilder::new();
        wasi_builder.max_random_size(4096);
        let wasi_ctx = wasi_builder.build();
        let mut resource_table = ResourceTable::new();
        resource_table.set_max_capacity(limits.max_wasi_resources);
        Self {
            manifest,
            ctx,
            broker,
            limits,
            store_limits,
            logs: VecDeque::with_capacity(limits.max_log_entries.min(256)),
            thing_cache: initial_things,
            last_http_error: None,
            current_event: None,
            component_host_fuel_charged: 0,
            component_host_fuel_exhausted: false,
            wasi_ctx,
            resource_table,
        }
    }

    /// Resets per-call host fuel accounting before starting `init` or `on_event`.
    pub fn begin_call(&mut self, current_event: Option<Event>) {
        self.current_event = current_event;
        self.component_host_fuel_charged = 0;
        self.component_host_fuel_exhausted = false;
    }

    /// Clears the active event context after `init` or `on_event` finishes or traps.
    pub fn end_call(&mut self) {
        self.current_event = None;
    }

    /// Charges host fuel proportional to `byte_count` for Component Model host imports.
    pub fn charge_component_host_fuel(&mut self, byte_count: usize) -> Result<(), HostCallError> {
        let cost = self.limits.host_call_fuel_cost(byte_count);
        self.component_host_fuel_charged = self.component_host_fuel_charged.saturating_add(cost);
        if self.component_host_fuel_charged > self.limits.fuel_per_call {
            self.component_host_fuel_exhausted = true;
            return Err(HostCallError::new(
                "fuel_exhausted",
                format!(
                    "host call exceeded per-call fuel limit ({})",
                    self.limits.fuel_per_call
                ),
            ));
        }
        Ok(())
    }

    /// Emits a schema-valid Event through `totem-core`'s `AdapterContext`.
    ///
    /// When invoked inside `call_on_event`, constructs the outgoing Event via
    /// [`Event::derived_from`] against `self.current_event` and ignores any mismatched
    /// guest-supplied `caused_by`, preventing provenance laundering.
    pub fn host_bus_emit(
        &mut self,
        raw_path: &str,
        raw_schema: &str,
        payload_json: &str,
        _guest_caused_by: Option<&str>,
    ) -> Result<String, HostCallError> {
        let path = Path::new(raw_path)
            .map_err(|e| HostCallError::new("invalid_path", e.to_string()))?;
        let schema = SchemaName::parse(raw_schema)
            .map_err(|e| HostCallError::new("invalid_schema", e.to_string()))?;
        let payload: serde_json::Value = serde_json::from_str(payload_json)
            .map_err(|e| HostCallError::new("invalid_payload_json", e.to_string()))?;

        let thing_id = if let Some(id) = self.thing_cache.get(&path).copied() {
            id
        } else {
            if self.thing_cache.len() >= self.limits.max_cached_things {
                return Err(HostCallError::new(
                    "thing_cache_limit",
                    format!(
                        "adapter reached maximum cached Thing limit ({})",
                        self.limits.max_cached_things
                    ),
                ));
            }
            let id = self
                .ctx
                .register_thing(path.clone(), vec![schema.clone()], Vec::new())
                .map_err(|e| HostCallError::new("register_thing_denied", e.to_string()))?;
            self.thing_cache.insert(path.clone(), id);
            id
        };

        let event = if let Some(current) = self.current_event.as_ref() {
            // Always derive causally & monotonically from the active incoming event.
            // Any guest-supplied `caused_by` that differs from `current.id` is ignored.
            Event::derived_from(
                current,
                thing_id,
                path,
                schema,
                payload,
                EventKind::Fact,
                self.manifest.principal.clone(),
                Origin::Adapter,
            )
        } else {
            // Outside `on_event` (e.g., during `init`), ignore guest-forged `caused_by` IDs.
            Event::fact(
                thing_id,
                path,
                schema,
                payload,
                self.manifest.principal.clone(),
                Origin::Adapter,
            )
        };

        let event_id = self
            .ctx
            .emit(event)
            .map_err(|e| HostCallError::new("bus_emit_denied", e.to_string()))?;
        Ok(event_id.to_string())
    }

    /// Routes an outbound HTTP request strictly through the Capability-Gated Egress Broker.
    pub async fn host_http_fetch(
        &mut self,
        request: EgressRequest,
    ) -> Result<EgressResponse, HostCallError> {
        match self.broker.execute(&self.manifest, request).await {
            Ok(resp) => {
                self.last_http_error = None;
                Ok(resp)
            }
            Err(err) => {
                let host_err = HostCallError::from_vault(err);
                self.last_http_error = Some(host_err.clone());
                Err(host_err)
            }
        }
    }

    /// Computes a host-side HMAC-SHA256 digest without exposing secret bytes to guest memory.
    pub async fn host_hmac_sha256(
        &mut self,
        secret_handle: &str,
        target_host: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, HostCallError> {
        self.broker
            .sign_hmac_sha256(&self.manifest, secret_handle, target_host, payload)
            .await
            .map_err(HostCallError::from_vault)
    }

    /// Records a bounded structured log entry in a fixed-capacity ring buffer (`VecDeque`).
    pub fn host_log(&mut self, level: &str, message: &str) {
        let truncated = if message.len() > self.limits.max_log_bytes {
            let mut end = self.limits.max_log_bytes;
            while !message.is_char_boundary(end) && end > 0 {
                end -= 1;
            }
            &message[..end]
        } else {
            message
        };

        match level {
            "trace" => tracing::trace!(adapter = %self.manifest.principal, "{truncated}"),
            "debug" => tracing::debug!(adapter = %self.manifest.principal, "{truncated}"),
            "info" => tracing::info!(adapter = %self.manifest.principal, "{truncated}"),
            "warn" => tracing::warn!(adapter = %self.manifest.principal, "{truncated}"),
            _ => tracing::error!(adapter = %self.manifest.principal, "{truncated}"),
        }

        if self.limits.max_log_entries > 0 {
            while self.logs.len() >= self.limits.max_log_entries {
                self.logs.pop_front();
            }
            self.logs.push_back(AdapterLogEntry {
                timestamp: Utc::now(),
                level: level.to_string(),
                message: truncated.to_string(),
            });
        }
    }
}
