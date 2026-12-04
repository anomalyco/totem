//! Versioned Totem schema descriptors and non-secret payload types for guided setup flows.
//!
//! # Secret handling
//!
//! Only [`schema_flow_step`] can carry credentials, and it is registered
//! `.with_ephemeral(true)`: `totem-core` Invariant 11 then refuses to deliver a step request
//! to any `SubscriberClass::Storage` (recorder/archive) or `SubscriberClass::Agent`
//! subscriber, and the bus never keeps it in the retained map. The daemon additionally denies
//! `Receive` on `setup.flow.step@1` to every principal that is not the setup adapter, so a
//! credential never fans out to unrelated adapters.
//!
//! Hardware pairing flows (Hue, Lutron) never put a credential on the bus at all: only a
//! button-press confirmation travels. For the remaining flows a caller may either send the
//! value in an ephemeral step (sealed immediately into the host-injected `VaultStore`) or send
//! a pre-sealed `secret://...` handle that the adapter verifies with `VaultStore::get`. Every
//! other schema here is non-secret by construction and only names vault handles, never values.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use totem_adapter_sdk::totem_core::{Schema, SchemaName};

/// `setup.flow.list@1`: request the available flows, discovered candidates and active flows.
pub fn schema_flow_list() -> SchemaName {
    SchemaName::parse("setup.flow.list@1").expect("static schema valid")
}

/// `setup.flow.list.response@1`: correlated answer to [`schema_flow_list`] (non-secret).
///
/// This is the authoritative, on-demand directory of flows and discovered candidates: it is
/// computed per request from live registry state and never replayed from a retained map, so a
/// stale discovery advertisement cannot survive the adapter's own pruning.
pub fn schema_flow_list_response() -> SchemaName {
    SchemaName::parse("setup.flow.list.response@1").expect("static schema valid")
}

/// `setup.flow.start@1`: request that a guided setup flow be started.
pub fn schema_flow_start() -> SchemaName {
    SchemaName::parse("setup.flow.start@1").expect("static schema valid")
}

/// `setup.flow.step@1`: submit one guided setup step's inputs.
///
/// **Always registered `ephemeral`** — these inputs can contain the very secrets the flow
/// seals (a Hue application key, a Home Assistant token, a HAP setup code), so storage and
/// agent subscribers must never observe them (Invariant 11).
pub fn schema_flow_step() -> SchemaName {
    SchemaName::parse("setup.flow.step@1").expect("static schema valid")
}

/// `setup.flow.state@1`: current non-secret state of one guided setup flow.
pub fn schema_flow_state() -> SchemaName {
    SchemaName::parse("setup.flow.state@1").expect("static schema valid")
}

/// `setup.flow.candidate@1`: a discovered, ready-to-pair LAN candidate surfaced by a setup flow.
pub fn schema_flow_candidate() -> SchemaName {
    SchemaName::parse("setup.flow.candidate@1").expect("static schema valid")
}

/// `setup.flow.completed@1`: non-secret fact emitted when a guided setup flow completes.
pub fn schema_flow_completed() -> SchemaName {
    SchemaName::parse("setup.flow.completed@1").expect("static schema valid")
}

/// Registers every setup schema: `setup.flow.step@1` is ephemeral.
///
/// `setup.flow.candidate@1` is deliberately **not** retained: candidate facts are ordinary
/// Facts, and `setup.flow.list.response@1` is the authoritative on-demand directory (it answers
/// `setup.flow.list@1` from live adapter state instead of replaying stored facts), so a stale
/// mDNS advertisement can never outlive the adapter's own pruning.
pub fn all_setup_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            schema_flow_list(),
            json!({
                "type": "object",
                "properties": {
                    "flow_kind": { "type": ["string", "null"] },
                    "include_completed": { "type": "boolean" }
                }
            }),
        )
        .with_description(
            "Request available guided setup flows, discovered candidates and active flows",
        ),
        Schema::new(
            schema_flow_list_response(),
            json!({
                "type": "object",
                "required": ["available_flows", "discovered_candidates", "active_flows"]
            }),
        )
        .with_description(
            "Non-secret answer listing guided setup flows, candidates and active flows",
        ),
        Schema::new(
            schema_flow_start(),
            json!({
                "type": "object",
                "properties": {
                    "flow_kind": { "type": ["string", "null"] },
                    "candidate_fingerprint": { "type": ["string", "null"] },
                    "label": { "type": ["string", "null"] }
                }
            }),
        )
        .with_description(
            "Request to start a guided setup flow, optionally from a discovered candidate",
        ),
        Schema::new(
            schema_flow_step(),
            json!({
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "string" },
                    "action": { "type": "string", "enum": ["submit", "cancel"] },
                    "inputs": { "type": "object" }
                }
            }),
        )
        .with_ephemeral(true)
        .with_description(
            "Ephemeral guided setup step inputs; may carry credentials and is never stored or \
             delivered to Storage/Agent subscribers",
        ),
        Schema::new(
            schema_flow_state(),
            json!({
                "type": "object",
                "required": [
                    "flow_id", "flow_kind", "status", "step_id", "step_index", "total_steps",
                    "title", "prompt", "fields", "vault_handles", "config_summary",
                    "created_at", "updated_at"
                ]
            }),
        )
        .with_description(
            "Non-secret guided setup flow state: prompts, field descriptors, vault handles and \
             config summary only, never secret values",
        ),
        Schema::new(
            schema_flow_candidate(),
            json!({
                "type": "object",
                "required": [
                    "fingerprint", "flow_kind", "adapter_id", "display_name", "instance_name",
                    "addresses", "unverified", "discovered_at"
                ]
            }),
        )
        .with_description(
            "Unverified discovered LAN device that a guided setup flow could pair; \
             setup.flow.list.response@1 is the authoritative candidate directory",
        ),
        Schema::new(
            schema_flow_completed(),
            json!({
                "type": "object",
                "required": ["flow_id", "flow_kind", "vault_handles", "config_summary"]
            }),
        )
        .with_description("Non-secret fact emitted when a guided setup flow completes"),
    ]
}

/// Which built-in guided setup flow a request targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupFlowKind {
    /// Home Assistant instance mirrored side-by-side (read-only by default).
    HomeAssistantMirror,
    /// Philips Hue bridge via the physical link button.
    PhilipsHue,
    /// Lutron Caseta Smart Bridge via LAP pairing.
    LutronCaseta,
    /// Apple HomeKit HAP-IP accessory via its setup code.
    HomeKitController,
    /// Insteon serial PLM modem.
    InsteonPlm,
    /// ESPHome node (optionally encrypted with a Noise PSK).
    EsphomeNode,
    /// Matter sidecar websocket endpoint.
    MatterSidecar,
    /// MQTT broker.
    MqttBroker,
}

impl SetupFlowKind {
    /// Stable snake_case label used in JSON and in `config_summary`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HomeAssistantMirror => "home_assistant_mirror",
            Self::PhilipsHue => "philips_hue",
            Self::LutronCaseta => "lutron_caseta",
            Self::HomeKitController => "home_kit_controller",
            Self::InsteonPlm => "insteon_plm",
            Self::EsphomeNode => "esphome_node",
            Self::MatterSidecar => "matter_sidecar",
            Self::MqttBroker => "mqtt_broker",
        }
    }

    /// Every built-in flow kind, in a stable order.
    pub fn all() -> [Self; 8] {
        [
            Self::HomeAssistantMirror,
            Self::PhilipsHue,
            Self::LutronCaseta,
            Self::HomeKitController,
            Self::InsteonPlm,
            Self::EsphomeNode,
            Self::MatterSidecar,
            Self::MqttBroker,
        ]
    }
}

impl fmt::Display for SetupFlowKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle status of one guided setup flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupFlowStatus {
    /// Waiting for the client to submit the current step's inputs.
    #[default]
    AwaitingInput,
    /// The adapter is talking to the hardware (link button, pairing ceremony).
    Pairing,
    /// Every step succeeded and its credentials are sealed.
    Completed,
    /// The flow stopped on a hard error; `error` explains why non-secretly.
    Failed,
    /// The client asked to abandon the flow.
    Cancelled,
}

impl SetupFlowStatus {
    /// Returns `true` while the flow still expects client interaction.
    pub fn is_active(self) -> bool {
        matches!(self, Self::AwaitingInput | Self::Pairing)
    }
}

impl fmt::Display for SetupFlowStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AwaitingInput => "awaiting_input",
            Self::Pairing => "pairing",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        })
    }
}

/// Descriptor of one input a guided setup step asks for.
///
/// A `secret: true` field is never echoed back: [`SetupFlowSnapshot`] carries the descriptor
/// (so a client knows to render a masked input) but no value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupFieldSpec {
    /// Machine name of the input, matching the key in `SetupFlowStepRequest::inputs`.
    pub name: String,
    /// Human label for the input.
    pub label: String,
    /// One of `string`, `url`, `bool`, `secret`, `socket_addr`, `serial_path`, `pem`.
    pub field_type: String,
    /// Whether the client must send a value (a `default_value` satisfies this).
    #[serde(default)]
    pub required: bool,
    /// Whether the value is a credential that is sealed straight into the vault.
    #[serde(default)]
    pub secret: bool,
    /// Suggested value (candidate pre-fill or a safe default); never a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<Value>,
    /// Human description of what the value is and how it is validated.
    #[serde(default)]
    pub description: String,
}

/// A discovered LAN device that a guided setup flow can pair right away.
///
/// Every field is attacker-influenced: discovery is unauthenticated multicast, so a candidate is
/// bounded, sanitized and always reported as [`Self::unverified`]. The address is a *hint* for a
/// pre-filled form field, never a trusted identity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredFlowCandidate {
    /// Disposable discovery fingerprint (never an immutable `ThingId`).
    pub fingerprint: String,
    /// Which guided setup flow can pair it.
    pub flow_kind: SetupFlowKind,
    /// Adapter id the discovery catalog matched (`totem-adapter-hue`, ...).
    pub adapter_id: String,
    /// Human display name from the discovery catalog.
    pub display_name: String,
    /// mDNS/SSDP instance name as advertised on the LAN.
    pub instance_name: String,
    /// The device's own name, when it advertises a readable one (cleaned, untrusted text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_name: Option<String>,
    /// The device's model, when it advertises one (cleaned, untrusted text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Advertised host name, when the transport supplied one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Advertised addresses (never used as trusted identities).
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Advertised port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Ready-made endpoint to pre-fill into the flow's first step, when it passed the same
    /// local/metadata validation a human-entered endpoint must pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_endpoint: Option<String>,
    /// Always `true`: the advertisement itself has not been authenticated.
    #[serde(default = "always_true")]
    pub unverified: bool,
    /// When this candidate was last seen.
    pub discovered_at: DateTime<Utc>,
}

fn always_true() -> bool {
    true
}

/// Short description of one built-in guided setup flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowDescriptor {
    pub flow_kind: SetupFlowKind,
    /// Display title.
    pub title: String,
    /// One paragraph explaining what the flow will configure.
    pub description: String,
    /// Number of input steps (completion is the last step index).
    pub total_steps: usize,
}

/// `setup.flow.list@1` payload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SetupFlowListRequest {
    /// Restrict the answer to one flow kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_kind: Option<SetupFlowKind>,
    /// Also list completed/failed/cancelled flows (defaults to active flows only).
    #[serde(default)]
    pub include_completed: bool,
}

/// `setup.flow.list.response@1` payload (non-secret).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SetupFlowListResponse {
    pub available_flows: Vec<FlowDescriptor>,
    pub discovered_candidates: Vec<DiscoveredFlowCandidate>,
    pub active_flows: Vec<SetupFlowSnapshot>,
}

/// `setup.flow.start@1` payload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SetupFlowStartRequest {
    /// Explicit flow kind; required unless `candidate_fingerprint` resolves one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_kind: Option<SetupFlowKind>,
    /// Start from a discovered candidate, pre-filling its endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_fingerprint: Option<String>,
    /// Optional human label for the new instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// What a `setup.flow.step@1` request asks the adapter to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepAction {
    /// Validate the inputs and advance (or pair) the flow.
    #[default]
    Submit,
    /// Abandon the flow.
    Cancel,
}

/// `setup.flow.step@1` payload.
///
/// The `Debug` implementation prints `inputs: "[REDACTED]"` because those inputs can be the
/// credentials being provisioned (Hue application key, Home Assistant token, HAP setup code).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupFlowStepRequest {
    /// Flow to advance.
    pub flow_id: String,
    /// Submit (default) or cancel.
    #[serde(default)]
    pub action: StepAction,
    /// Step inputs keyed by [`SetupFieldSpec::name`].
    #[serde(default)]
    pub inputs: BTreeMap<String, Value>,
}

impl fmt::Debug for SetupFlowStepRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupFlowStepRequest")
            .field("flow_id", &self.flow_id)
            .field("action", &self.action)
            .field("inputs", &"[REDACTED]")
            .finish()
    }
}

/// `setup.flow.state@1` payload: everything a client needs to render the current step.
///
/// Carries field *descriptors* and vault *handles* only. A secret value is never present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupFlowSnapshot {
    pub flow_id: String,
    pub flow_kind: SetupFlowKind,
    pub status: SetupFlowStatus,
    /// Step identifier, e.g. `configure_connection` or `completed`.
    pub step_id: String,
    /// 1-based index of the step being described (`total_steps` when completed).
    pub step_index: usize,
    pub total_steps: usize,
    pub title: String,
    pub prompt: String,
    #[serde(default)]
    pub fields: Vec<SetupFieldSpec>,
    /// `secret://...` handles of credentials already sealed by this flow.
    #[serde(default)]
    pub vault_handles: Vec<String>,
    /// Non-secret configuration accumulated so far (never a credential).
    ///
    /// Includes `instance_id`, the sanitized instance slug every sealed secret name of this
    /// flow is scoped to, so an operator or the downstream adapter can resolve the exact
    /// `secret://` names without guessing.
    #[serde(default)]
    pub config_summary: BTreeMap<String, Value>,
    /// Non-secret reason the flow failed or the last step was rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Payload used when a request cannot produce a [`SetupFlowSnapshot`] at all.
///
/// Emitted under `setup.flow.state@1` so every request still gets a typed, correlated,
/// non-secret answer (an unknown `flow_id` has no kind to report yet).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupFlowErrorPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_kind: Option<SetupFlowKind>,
    pub status: SetupFlowStatus,
    pub error: String,
}

/// `setup.flow.completed@1` payload (non-secret).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupFlowCompleted {
    pub flow_id: String,
    pub flow_kind: SetupFlowKind,
    /// Vault handles of the sealed credentials; never the credentials themselves.
    pub vault_handles: Vec<String>,
    /// Non-secret configuration the downstream adapter instance should adopt.
    pub config_summary: BTreeMap<String, Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_setup_schemas_marks_step_ephemeral_and_candidate_a_plain_fact() {
        let schemas = all_setup_schemas();
        assert_eq!(schemas.len(), 7);

        let step = schemas
            .iter()
            .find(|s| s.name == schema_flow_step())
            .expect("step schema present");
        assert!(step.ephemeral, "setup.flow.step@1 must be ephemeral");
        assert!(!step.retained);

        // Candidate facts are ordinary Facts: setup.flow.list.response@1 is the authoritative
        // on-demand directory, so a stale advertisement cannot outlive the registry.
        let candidate = schemas
            .iter()
            .find(|s| s.name == schema_flow_candidate())
            .expect("candidate schema present");
        assert!(!candidate.retained);
        assert!(!candidate.ephemeral);

        for name in [
            schema_flow_list(),
            schema_flow_list_response(),
            schema_flow_start(),
            schema_flow_state(),
            schema_flow_completed(),
        ] {
            let schema = schemas.iter().find(|s| s.name == name).expect("schema");
            assert!(!schema.ephemeral, "{name} must not be ephemeral");
        }
    }

    #[test]
    fn step_request_debug_redacts_every_input() {
        let request = SetupFlowStepRequest {
            flow_id: "flow-1".to_string(),
            action: StepAction::Submit,
            inputs: BTreeMap::from([(
                "token".to_string(),
                Value::String("super-secret-token-value".to_string()),
            )]),
        };
        let rendered = format!("{request:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("flow-1"));
        assert!(!rendered.contains("super-secret-token-value"));
    }

    #[test]
    fn flow_status_and_kind_round_trip_as_snake_case() {
        let kind: SetupFlowKind = serde_json::from_value(json!("home_assistant_mirror")).unwrap();
        assert_eq!(kind, SetupFlowKind::HomeAssistantMirror);
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            json!("home_assistant_mirror")
        );

        let status: SetupFlowStatus = serde_json::from_value(json!("awaiting_input")).unwrap();
        assert_eq!(status, SetupFlowStatus::AwaitingInput);
        assert!(status.is_active());
        assert!(!SetupFlowStatus::Completed.is_active());
    }
}
