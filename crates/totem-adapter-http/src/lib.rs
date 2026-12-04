//! `totem-adapter-http`: Clean-room Unified Push Webhook + Clock-Driven Pull Poller Adapter.
//!
//! Proves Totem Principle 5 ("Push or pull must not matter"): both inbound HMAC-verified
//! HTTP webhooks and outbound `clock.tick@1`-driven HTTP polls normalize through the exact
//! same [`PayloadMapping`] engine and emit indistinguishable `ExternalUntrusted` Totem
//! [`totem_adapter_sdk::totem_core::Event`]s, with strict SSRF, redirect, body-size, and replay defenses.

pub mod egress;
pub mod extract;
pub mod hmac_auth;
pub mod poller;
pub mod schemas;
pub mod unified;
pub mod webhook;

pub use egress::{
    canonical_ip, ip_in_cidr, is_non_public_ip, validate_outbound_url, EgressError,
    ValidatedEndpoint,
};
pub use extract::{select_json_value, ExtractError, NormalizedObservation, PayloadMapping};
pub use hmac_auth::{
    sign_hmac_sha256, sign_hmac_sha256_timestamped, verify_hmac_sha256,
    verify_hmac_sha256_timestamped, HmacError, ReplayCache, DEFAULT_REPLAY_WINDOW_SECS,
    DEFAULT_SIGNATURE_HEADER, DEFAULT_TIMESTAMP_HEADER,
};
pub use poller::{
    HttpPollerAdapter, HttpPollerConfig, PollTargetConfig, DEFAULT_MAX_RESPONSE_BYTES,
};
pub use unified::{HttpAdapter, UnifiedHttpConfig};
pub use webhook::{
    HttpWebhookAdapter, HttpWebhookConfig, WebhookEndpointConfig, DEFAULT_MAX_WEBHOOK_BODY_BYTES,
};
