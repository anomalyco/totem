//! Removable `VaultAdapter` implementing `totem_core::Adapter` using strictly
//! the public `totem-core` API (Principle 8: core bus never holds credentials).

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, Grant, GrantEffect, GrantTarget, Origin, Path, PrincipalId, PrincipalKind, RouteFilter,
    SandboxCapability, Schema, SchemaName, SchemaPattern, SubscriberClass, ThingId,
};

use crate::audit::{VaultAuditEvent, VaultAuditSink};
use crate::egress::EgressBroker;
use crate::oauth::OAuthBroker;
use crate::secret::SecretMetadata;
use crate::store::VaultStore;

/// Schema emitted when a secret metadata record is created or rotated (zero secret material).
pub fn schema_secret_stored() -> SchemaName {
    SchemaName::parse("vault.secret.stored@1").expect("static schema valid")
}

/// Schema emitted when a secret is revoked/deleted (zero secret material).
pub fn schema_secret_revoked() -> SchemaName {
    SchemaName::parse("vault.secret.revoked@1").expect("static schema valid")
}

/// Request schema for listing observable secret metadata (never secret bytes).
pub fn schema_secret_list_request() -> SchemaName {
    SchemaName::parse("vault.secret.list.request@1").expect("static schema valid")
}

/// Response schema carrying observable [`SecretMetadata`] entries only.
pub fn schema_secret_list_response() -> SchemaName {
    SchemaName::parse("vault.secret.list.response@1").expect("static schema valid")
}

/// Audit event schema emitted for secret lifecycle and egress broker outcomes (zero secret material).
pub fn schema_vault_audit() -> SchemaName {
    SchemaName::parse("vault.audit@1").expect("static schema valid")
}

/// Request payload for `vault.secret.list.request@1`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultListRequest {
    #[serde(default)]
    pub adapter_id: Option<PrincipalId>,
}

/// Response payload for `vault.secret.list.response@1` (metadata only, zero secret values).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultListResponse {
    pub secrets: Vec<SecretMetadata>,
}

/// Bus-backed [`VaultAuditSink`] emitting metadata-only vault events via `AdapterContext`.
struct BusAuditSink {
    ctx: AdapterContext,
    thing_id: ThingId,
    path: Path,
}

impl VaultAuditSink for BusAuditSink {
    fn emit_audit(&self, audit: VaultAuditEvent) {
        let event = Event::fact(
            self.thing_id,
            self.path.clone(),
            audit.schema,
            audit.payload,
            self.ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = self.ctx.emit(event);
    }
}

/// Removable zero-core-knowledge Vault Adapter.
///
/// Holds sealed secrets in its private [`VaultStore`] and mediates outbound HTTP/HMAC
/// operations through its [`EgressBroker`]. Removing this adapter leaves `totem-core`
/// completely unaffected (RULES.md Rule 2).
pub struct VaultAdapter {
    manifest: AdapterManifest,
    store: Arc<VaultStore>,
    oauth: Arc<OAuthBroker>,
    broker: Arc<EgressBroker>,
}

impl VaultAdapter {
    /// Builds a `VaultAdapter` with a default manifest mounted at `/adapters/vault`.
    pub fn new(store: Arc<VaultStore>, oauth: Arc<OAuthBroker>, broker: Arc<EgressBroker>) -> Self {
        let principal = PrincipalId::new("/adapters/vault").expect("static principal valid");
        let owned_prefix = Path::new("/adapters/vault").expect("static path valid");
        let target = GrantTarget::ExactPath(owned_prefix.clone());
        let bus_target = GrantTarget::ExactPath(Path::new("/system/bus").expect("static bus path"));

        let vault_schemas = [
            schema_secret_stored(),
            schema_secret_revoked(),
            schema_secret_list_request(),
            schema_secret_list_response(),
            schema_vault_audit(),
        ];

        let mut bus_grants = vec![
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                target.clone(),
                SchemaPattern::Exact(schema_secret_stored()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                target.clone(),
                SchemaPattern::Exact(schema_secret_revoked()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                target.clone(),
                SchemaPattern::Exact(schema_secret_list_response()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                target.clone(),
                SchemaPattern::Exact(schema_vault_audit()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                target,
                SchemaPattern::Exact(schema_secret_list_request()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
        ];

        for schema in &vault_schemas {
            bus_grants.push(Grant::new(
                principal.clone(),
                BusAction::RegisterSchema,
                bus_target.clone(),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }

        let manifest = AdapterManifest {
            name: "totem-adapter-vault".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![
                schema_secret_stored(),
                schema_secret_revoked(),
                schema_secret_list_response(),
                schema_vault_audit(),
            ],
            schemas_accepted: vec![schema_secret_list_request()],
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };

        Self {
            manifest,
            store,
            oauth,
            broker,
        }
    }

    /// Convenience constructor with an in-memory store and default egress broker.
    pub fn in_memory() -> Self {
        let store = Arc::new(VaultStore::in_memory());
        let oauth = Arc::new(OAuthBroker::disabled(Arc::clone(&store)));
        let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));
        Self::new(store, oauth, broker)
    }

    pub fn store(&self) -> &Arc<VaultStore> {
        &self.store
    }

    pub fn oauth(&self) -> &Arc<OAuthBroker> {
        &self.oauth
    }

    pub fn broker(&self) -> &Arc<EgressBroker> {
        &self.broker
    }
}

#[async_trait]
impl Adapter for VaultAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Register metadata-only schemas via the public AdapterContext API.
        for schema in [
            Schema::new(
                schema_secret_stored(),
                json!({ "type": "object", "required": ["adapter_id", "secret_name", "allowed_hosts"] }),
            )
            .with_description("Metadata notice emitted when a secret is sealed in the vault"),
            Schema::new(
                schema_secret_revoked(),
                json!({ "type": "object", "required": ["adapter_id", "secret_name"] }),
            )
            .with_description("Metadata notice emitted when a secret is revoked from the vault"),
            Schema::new(
                schema_secret_list_request(),
                json!({ "type": "object" }),
            )
            .with_description("Request to list observable metadata for sealed vault secrets"),
            Schema::new(
                schema_secret_list_response(),
                json!({ "type": "object", "required": ["secrets"] }),
            )
            .with_description("Observable metadata list for sealed vault secrets (never secret bytes)"),
            Schema::new(
                schema_vault_audit(),
                json!({ "type": "object", "required": ["adapter_id", "action", "outcome"] }),
            )
            .with_description("Audit event for vault and egress broker activity"),
        ] {
            ctx.register_schema(schema)?;
        }

        let vault_path = self.manifest.owned_prefix.clone();
        let thing_id = ctx.register_thing(
            vault_path.clone(),
            self.manifest.schemas_emitted.clone(),
            self.manifest.schemas_accepted.clone(),
        )?;

        // Wire metadata-only audit sink so store/revoke/egress/HMAC paths emit bus events.
        let sink: Arc<dyn VaultAuditSink> = Arc::new(BusAuditSink {
            ctx: ctx.clone(),
            thing_id,
            path: vault_path.clone(),
        });
        self.store.set_audit_sink(Some(Arc::clone(&sink)));
        self.broker.set_audit_sink(Some(sink));

        let filter = RouteFilter::new(
            GrantTarget::ExactPath(vault_path),
            SchemaPattern::Exact(schema_secret_list_request()),
        )
        .with_retained(false);
        let sub = ctx.subscribe(filter, DeliveryClass::Reliable { capacity: 64 });

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let incoming = delivery.event;
                    let req: VaultListRequest = serde_json::from_value(incoming.payload.clone())
                        .unwrap_or_default();

                    // Scope non-root callers to their own adapter metadata only.
                    let scope = if incoming.emitter.is_root() {
                        req.adapter_id.as_ref()
                    } else {
                        Some(&incoming.emitter)
                    };

                    if let Ok(secrets) = self.store.list_metadata(scope) {
                        let resp_payload = serde_json::to_value(VaultListResponse { secrets })
                            .unwrap_or_else(|_| json!({ "secrets": [] }));
                        let response = Event::response_to(
                            &incoming,
                            schema_secret_list_response(),
                            resp_payload,
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(response);
                    }

                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }

        self.store.set_audit_sink(None);
        self.broker.set_audit_sink(None);
        Ok(())
    }
}
