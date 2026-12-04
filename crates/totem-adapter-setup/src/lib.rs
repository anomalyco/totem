//! `totem-adapter-setup`: clean-room Guided Setup Flows Adapter for Totem.
//!
//! Turns passive LAN discovery into a guided, multi-step pairing experience for every built-in
//! adapter that needs a human or a physical button press: Home Assistant (side-by-side
//! mirror), Philips Hue, Lutron Caseta, HomeKit accessories, Insteon PLM modems, ESPHome nodes,
//! Matter sidecars and MQTT brokers.
//!
//! # Design rules honoured here
//!
//! - **Adapter first** (RULES.md rule 1): only the public `totem-core` Adapter API is used;
//!   hardware work is delegated to the feature adapters through pluggable pairers.
//! - **Hardware pairing never puts a credential on the bus.** Hue link-button and Lutron LAP
//!   ceremonies run locally; only a button-press confirmation travels, and only the issued
//!   keys are sealed.
//! - **In-band credentials use an ephemeral schema** (RULES.md rule 4): `setup.flow.step@1` is
//!   registered `ephemeral`, so `totem-core` Invariant 11 blocks every `Storage` and `Agent`
//!   subscriber, and the daemon additionally denies `Receive` on it to non-setup principals.
//!   Each credential is trimmed once into `Zeroizing<String>`, validated, and sealed straight
//!   into the host-injected `Arc<VaultStore>`; snapshots and `setup.flow.completed@1` carry
//!   only `secret://...` handles.
//! - **Callers may pre-seal a credential** out-of-band and send only its `secret://` handle
//!   (`token_handle`, `setup_code_handle`, `encryption_key_handle`, `password_handle`); the
//!   adapter verifies it with `VaultStore::get` and never sees the value.
//! - **Fail closed**: with no vault configured, a secret-bearing step errors with
//!   [`flows::VAULT_UNAVAILABLE`]; an existing secret is never overwritten without
//!   `replace_existing: true`.
//!
//! Zeroization is best-effort. This crate keeps no plain `String` copy of a credential after
//! sealing it and never writes one into a snapshot, `config_summary` or an event, but the
//! JSON/bus layers necessarily hold a transient copy of the payload before it is validated.
//!
//! # Example
//!
//! ```
//! use totem_adapter_setup::{SetupAdapter, SetupAdapterConfig};
//! use totem_adapter_sdk::totem_core::Adapter;
//!
//! let adapter = SetupAdapter::new(SetupAdapterConfig::default());
//! assert_eq!(adapter.manifest().owned_prefix.as_str(), "/adapters/setup");
//! ```

#![forbid(unsafe_code)]

pub mod adapter;
pub mod advertised;
pub mod flows;
pub mod schemas;

pub use adapter::{
    SetupAdapter, SetupAdapterConfig, DEFAULT_DISCOVERY_PREFIX, DEFAULT_FLOW_TTL,
    DEFAULT_MAX_ACTIVE_FLOWS, DEFAULT_MAX_DISCOVERED_CANDIDATES, DEFAULT_SETUP_PREFIX,
    DEFAULT_SETUP_PRINCIPAL, INVALID_LIST_REQUEST, INVALID_START_REQUEST, INVALID_STEP_REQUEST,
    SETUP_SECRET_HANDLE,
};
pub use flows::{
    classify_candidate, default_local_cidrs, execute_pairing, flow_descriptor,
    instance_secret_name, is_metadata_host, parse_vault_handle, primary_host, sanitize_message,
    seal_secret, vault_handle, verify_vault_handle, FlowRegistry, FlowsConfig, HueCredentials,
    HuePairer, LutronPairer, PairingCall, PairingInvocation, PairingOutcome, RealHuePairer,
    RealLutronPairer, StepResponse, ESPHOME_ADAPTER_ID, ESPHOME_ENCRYPTION_KEY_SECRET_NAME,
    ESPHOME_SECRET_PREFIX, FLOW_ALREADY_TERMINAL, FLOW_FORBIDDEN, HA_BRIDGE_ADAPTER_ID,
    HA_SECRET_PREFIX, HA_TOKEN_SECRET_NAME, HOMEKIT_CONTROLLER_ADAPTER_ID, HOMEKIT_SECRET_PREFIX,
    HOMEKIT_SETUP_CODE_SECRET_NAME, HUE_ADAPTER_ID, HUE_APPLICATION_KEY_SECRET_NAME,
    HUE_CLIENT_KEY_SECRET_NAME, HUE_SECRET_PREFIX, INVALID_SECRET_HANDLE, LUTRON_ADAPTER_ID,
    LUTRON_CA_SECRET_NAME, LUTRON_CLIENT_CERT_SECRET_NAME, LUTRON_CLIENT_KEY_SECRET_NAME,
    LUTRON_SECRET_PREFIX, MAX_ACTIVE_FLOWS_PER_PRINCIPAL, MAX_CONCURRENT_PAIRINGS, MQTT_ADAPTER_ID,
    MQTT_PASSWORD_SECRET_NAME, MQTT_SECRET_PREFIX, SECRET_ALREADY_EXISTS, TOO_MANY_PAIRINGS,
    VAULT_UNAVAILABLE,
};
pub use schemas::{
    all_setup_schemas, schema_flow_candidate, schema_flow_completed, schema_flow_list,
    schema_flow_list_response, schema_flow_start, schema_flow_state, schema_flow_step,
    DiscoveredFlowCandidate, FlowDescriptor, SetupFieldSpec, SetupFlowCompleted,
    SetupFlowErrorPayload, SetupFlowKind, SetupFlowListRequest, SetupFlowListResponse,
    SetupFlowSnapshot, SetupFlowStartRequest, SetupFlowStatus, SetupFlowStepRequest, StepAction,
};
