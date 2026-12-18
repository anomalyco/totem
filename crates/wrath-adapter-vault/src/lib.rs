//! `wrath-adapter-vault`: Removable zero-core-knowledge secret store, OAuth token broker,
//! and host-side Capability-Gated Egress Broker for Wrath.

pub mod adapter;
pub mod audit;
pub mod backup;
pub mod egress;
pub mod error;
pub mod network;
pub mod oauth;
pub mod secret;
pub mod store;

pub use adapter::{
    schema_secret_list_request, schema_secret_list_response, schema_secret_revoked,
    schema_secret_stored, schema_vault_audit, VaultAdapter, VaultListRequest, VaultListResponse,
};
pub use audit::{VaultAuditEvent, VaultAuditSink};
pub use backup::{
    export_backup, import_backup, BackupImportReport, BackupKdfParams, BackupScope,
    EncryptedBackupEnvelope, BACKUP_FORMAT_VERSION, BACKUP_KDF_ARGON2ID,
};
pub use egress::{EgressBroker, EgressBrokerConfig, EgressRequest, EgressResponse};
pub use error::VaultError;
pub use network::{
    extract_embedded_ipv4, ip_in_cidrs, is_restricted_ip, manifest_allows_host,
    validate_resolved_ip, DnsResolver, StaticDnsResolver, SystemDnsResolver,
};
pub use oauth::{
    DisabledOAuthRefresher, HttpOAuthRefresher, OAuthBroker, OAuthCredential, OAuthRefresher,
    decode_jwt_expiry, PkceBootstrap, RefreshedToken, TokenAuthMethod,
};
pub use secret::{
    find_secret_placeholders, host_matches_pattern, is_valid_secret_name, normalize_secret_name,
    redact_bytes, redact_str, SecretEntry, SecretKey, SecretKind, SecretMetadata, SecretValue,
    SECRET_SCHEME_PREFIX,
};
pub use store::{
    EncryptedFileVault, InMemoryVault, VaultBackend, VaultStore, VAULT_FORMAT_VERSION,
};
