//! Metadata-only audit event sink for vault storage, egress, and HMAC operations.
//!
//! The core knows nothing secret: audit events carry ONLY `(adapter_id, secret_name, host,
//! action, outcome, reason)` metadata — NEVER secret values.

use serde_json::json;
use totem_core::{PrincipalId, SchemaName};

use crate::adapter::{schema_secret_revoked, schema_secret_stored, schema_vault_audit};
use crate::secret::SecretMetadata;

/// Metadata-only audit event emitted by vault storage or the Capability-Gated Egress Broker.
#[derive(Debug, Clone)]
pub struct VaultAuditEvent {
    pub schema: SchemaName,
    pub payload: serde_json::Value,
}

impl VaultAuditEvent {
    /// Builds a `vault.secret.stored@1` metadata event (zero secret bytes).
    pub fn secret_stored(metadata: &SecretMetadata) -> Self {
        Self {
            schema: schema_secret_stored(),
            payload: json!({
                "adapter_id": metadata.adapter_id.as_str(),
                "secret_name": metadata.secret_name,
                "allowed_hosts": metadata.allowed_hosts,
                "kind": metadata.kind.kind_label(),
                "expires_at": metadata.expires_at,
            }),
        }
    }

    /// Builds a `vault.secret.revoked@1` metadata event (zero secret bytes).
    pub fn secret_revoked(adapter_id: &PrincipalId, secret_name: &str) -> Self {
        Self {
            schema: schema_secret_revoked(),
            payload: json!({
                "adapter_id": adapter_id.as_str(),
                "secret_name": secret_name,
            }),
        }
    }

    /// Builds a `vault.audit@1` metadata event for egress or HMAC operations (zero secret bytes).
    pub fn audit(
        adapter_id: &PrincipalId,
        action: &str,
        outcome: &str,
        host: Option<&str>,
        secret_name: Option<&str>,
        reason: Option<&str>,
    ) -> Self {
        Self {
            schema: schema_vault_audit(),
            payload: json!({
                "adapter_id": adapter_id.as_str(),
                "action": action,
                "outcome": outcome,
                "host": host,
                "secret_name": secret_name,
                "reason": reason,
            }),
        }
    }
}

/// Sink receiving metadata-only audit events from `VaultStore` and `EgressBroker`.
pub trait VaultAuditSink: Send + Sync {
    fn emit_audit(&self, event: VaultAuditEvent);
}
