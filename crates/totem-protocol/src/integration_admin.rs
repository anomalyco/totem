//! Wire types for adding, changing and removing integrations from the app.
//!
//! Every route here needs the hub's own access token. A member token is answered with
//! `403 root_only`, and a hub that cannot manage integrations answers `501 not_available`.
//! Errors use the universal envelope, with an extra `field` naming the form field a
//! problem belongs to ([`crate::ApiErrorDetail::field`]).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::IntegrationStatus;

/// Free-form field values keyed by the field's `key`.
pub type FieldValues = serde_json::Map<String, serde_json::Value>;

/// Whether an integration talks to devices on the home network or to an online account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationConnection {
    Local,
    Cloud,
}

/// How an integration is added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AddMethod {
    /// One `POST /v1/integrations/{id}` with the form values.
    Form,
    /// `POST /v1/integrations/{id}/pairing`, then poll and continue.
    Pairing,
    /// Only through the hub's totem.toml file.
    ConfigFile,
}

/// Whether an integration is already part of the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CatalogState {
    NotAdded,
    /// Added from the app; it can be changed, turned off or removed from the app.
    Added,
    /// Set up in totem.toml; the app shows it but cannot change it.
    AddedInConfigFile,
}

/// Input kind of one form field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    /// Kept only in the hub's vault and never returned.
    Secret,
    /// A bare address on the home network (no scheme, port or path).
    Host,
    Number,
    Toggle,
    /// One of `options`.
    Select,
    /// A list of items that each take the sub-form in `fields`, such as one entry per device
    /// ("Add another device"). The value is an array of objects keyed by the sub-fields' keys.
    /// Items with a `name` sub-field are told apart by it: the hub turns it into a lowercase
    /// word (`Porch light` becomes `porch-light`), names must differ, and a change that keeps
    /// a name keeps that item's saved secrets. An error inside an item names the field as
    /// `<group key>.<item index>.<field key>`.
    Group,
}

/// One choice of a `select` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
}

/// One form field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct FormField {
    /// App-facing key, used in `values`.
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    pub required: bool,
    /// One plain sentence shown under the field.
    pub help: String,
    /// Prefilled value (a number, a toggle or a select value), or `null`.
    pub default: Option<serde_json::Value>,
    /// Present only for `select` fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<SelectOption>>,
    /// Present only for `group` fields: the sub-form every item takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(no_recursion)]
    pub fields: Option<Vec<FormField>>,
    /// Present only for `group` fields: the most items it takes. A required group needs at
    /// least one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
    /// Present only for `group` fields: the label of the button that adds an item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_label: Option<String>,
    /// Present for a field that applies to one type only: it is shown, asked for and
    /// `required` only while the select `field` in the same item has `value`. With nothing
    /// chosen, the select's first option counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_when: Option<OnlyWhen>,
}

/// The type a field applies to: the select `field` beside it set to `value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OnlyWhen {
    pub field: String,
    pub value: String,
}

/// One step a person takes while pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CatalogStep {
    pub id: String,
    pub title: String,
    pub message: String,
    /// `true` when the person must do something to the device itself.
    pub physical: bool,
}

/// One integration the app can show in its catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CatalogEntry {
    pub id: String,
    pub name: String,
    /// `lights`, `climate`, `security`, `media`, `hubs`, `sensors`, `energy` or `other`.
    pub category: String,
    pub summary: String,
    pub connection: IntegrationConnection,
    pub add: AddMethod,
    pub state: CatalogState,
    /// `false` when this hub may not add it; `blocked_reason` then says why.
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub fields: Vec<FormField>,
    pub steps: Vec<CatalogStep>,
}

/// Response returned by `GET /v1/integrations/catalog`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CatalogResponse {
    pub integrations: Vec<CatalogEntry>,
}

/// Something supported that the hub saw on the home network.
///
/// Everything here came from the network unauthenticated: names are cleaned up and
/// `values` are only a prefill that is checked again when the integration is added.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct FoundItem {
    /// Pass back as `found_id` when adding.
    pub found_id: String,
    pub integration: String,
    /// The device's own advertised name when it has a readable one, otherwise the
    /// integration's name.
    pub name: String,
    /// The device's advertised model, when it advertises one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub address: String,
    #[schema(value_type = Object)]
    pub values: FieldValues,
    pub already_added: bool,
    pub last_seen_ms: i64,
}

/// Response returned by `GET /v1/integrations/found`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct FoundResponse {
    pub found: Vec<FoundItem>,
}

/// Body of `POST /v1/integrations/{id}` and `POST /v1/integrations/{id}/pairing`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AddIntegrationRequest {
    #[serde(default)]
    #[schema(value_type = Object)]
    pub values: FieldValues,
    /// The `found_id` this add started from, if any.
    #[serde(default)]
    pub found_id: Option<String>,
}

/// Who manages an integration's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SettingsSource {
    /// Saved from the app; the app may change, turn off or remove it.
    App,
    /// Written in totem.toml; change it there, then restart the hub.
    ConfigFile,
}

/// Response of a form add (`201`) or a change (`200`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationChangeResponse {
    /// Status after the first start attempt, or after 10 seconds at most.
    pub integration: IntegrationStatus,
    pub source: SettingsSource,
    /// Set when the saved file had been changed by hand since the hub last read it: one
    /// sentence naming the copy of that version the hub kept before writing over it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<String>,
}

/// Body of `PATCH /v1/integrations/{id}`: new values, or turning it off or on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ChangeIntegrationRequest {
    /// Changed values. A secret field that is left out keeps the saved secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub values: Option<FieldValues>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Saved secrets to forget, by the key the settings list them under
    /// (`devices.porch.password`, by the item's `id`). A secret the form needs must be given
    /// again in `values`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clear_secrets: Vec<String>,
}

/// Whether a secret field has a saved value. The value itself is never returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SecretState {
    pub saved: bool,
}

/// Response returned by `GET /v1/integrations/{id}/settings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationSettings {
    pub id: String,
    pub source: SettingsSource,
    pub enabled: bool,
    /// Current values of every non-secret field. Each item of a group whose items have a
    /// `name` also carries `id`: the id the hub keeps that device by (its path, its saved
    /// secrets). The name is shown exactly as it was typed; the id never changes while the
    /// device stays in the list. Send `id` back unchanged with the item, so a renamed device
    /// stays the same device; an item without one is a new device unless its name is a
    /// listed device's name.
    #[schema(value_type = Object)]
    pub values: FieldValues,
    /// One entry per secret field. A secret of a group item is keyed
    /// `<group key>.<item id>.<field key>`, for example `devices.kitchen.password`, and only
    /// for the secrets the item's type takes. `saved` is `true` only while the secret can be
    /// used: kept in the hub's vault for the device at its address.
    pub secrets: std::collections::BTreeMap<String, SecretState>,
}

/// Where a pairing is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PairingState {
    /// Waiting for the person; `step` says what to do, then select Continue.
    Waiting,
    /// The hub is talking to the device. Poll again in a second.
    Pairing,
    /// Added; `integration` is its status.
    Done,
    Failed,
    Cancelled,
}

/// The step a pairing is waiting on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PairingStep {
    pub id: String,
    pub title: String,
    pub message: String,
    pub physical: bool,
    pub fields: Vec<FormField>,
}

/// A problem with the last attempt; the pairing can still go on when `status` is `waiting`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PairingProblem {
    pub code: String,
    pub message: String,
}

/// The integration a pairing is for: its id, and once `done`, its status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum PairingIntegration {
    Status(IntegrationStatus),
    Id(String),
}

/// Response of every pairing route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PairingResponse {
    pub pairing_id: String,
    /// The integration id while pairing, its status once `done`.
    pub integration: PairingIntegration,
    pub status: PairingState,
    /// After this time, in Unix milliseconds, the pairing is forgotten.
    pub expires_ms: i64,
    /// What the person should do next; `null` when nothing is waiting on them.
    pub step: Option<PairingStep>,
    pub error: Option<PairingProblem>,
}

/// Body of `POST /v1/integrations/pairing/{pairing_id}` (Continue).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ContinuePairingRequest {
    #[serde(default)]
    #[schema(value_type = Object)]
    pub values: FieldValues,
}

/// Response returned by `GET /v1/integrations/homekit/pairing`.
///
/// The only route that returns a code: the person types it or scans `setup_uri` as a QR code
/// in the Home app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HomekitPairingResponse {
    /// `XXX-XX-XXX`.
    pub setup_code: String,
    /// `X-HM://` link to draw as a QR code.
    pub setup_uri: String,
    /// Whether a Home app already added the hub.
    pub paired: bool,
    /// Pairing is locked after too many wrong codes: no Home app can add the hub with this
    /// code until Apple Home is removed and added again, which makes a new one.
    #[serde(default)]
    pub locked: bool,
}

/// Response returned by `DELETE /v1/integrations/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RemovedIntegrationResponse {
    pub id: String,
    pub removed: bool,
}

#[allow(dead_code)]
pub(crate) mod paths {
    use super::*;
    use crate::ApiErrorEnvelope;

    #[utoipa::path(
        get,
        path = "/v1/integrations/catalog",
        tag = "integrations",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Every integration the app can show, with what adding it takes", body = CatalogResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`: only the hub's own access token may manage integrations", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`: this hub cannot manage integrations", body = ApiErrorEnvelope)
        )
    )]
    pub fn catalog() {}

    #[utoipa::path(
        get,
        path = "/v1/integrations/found",
        tag = "integrations",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Supported devices seen on the home network", body = FoundResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn found() {}

    #[utoipa::path(
        get,
        path = "/v1/integrations/{id}/settings",
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id, for example `mqtt`")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Current values, without secrets", body = IntegrationSettings),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`: not known, or not added", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn settings() {}

    #[utoipa::path(
        post,
        path = "/v1/integrations/{id}",
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id, for example `weather`")),
        request_body = AddIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 201, description = "Added and started; the status is taken after the first attempt, or after 10 seconds at most", body = IntegrationChangeResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`already_added`, `managed_by_config_file`, `watch_only`, `vault_off`, `needs_cloud_sign_in` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn add() {}

    #[utoipa::path(
        patch,
        path = "/v1/integrations/{id}",
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id")),
        request_body = ChangeIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Changed, or turned off or on, and restarted", body = IntegrationChangeResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`managed_by_config_file`, `watch_only`, `vault_off` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn change() {}

    #[utoipa::path(
        delete,
        path = "/v1/integrations/{id}",
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Stopped, and its settings and saved secrets deleted", body = RemovedIntegrationResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`managed_by_config_file`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn remove() {}

    #[utoipa::path(
        post,
        path = "/v1/integrations/{id}/pairing",
        tag = "integrations",
        params(("id" = String, Path, description = "Integration id, for example `hue`")),
        request_body = AddIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 201, description = "Pairing started; poll it every second", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`", body = ApiErrorEnvelope),
            (status = 409, description = "`already_added`, `managed_by_config_file`, `watch_only`, `vault_off`, `needs_cloud_sign_in` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn start_pairing() {}

    #[utoipa::path(
        get,
        path = "/v1/integrations/pairing/{pairing_id}",
        tag = "integrations",
        params(("pairing_id" = String, Path, description = "From the start of the pairing")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Where the pairing is", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`pairing_not_found`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn get_pairing() {}

    #[utoipa::path(
        post,
        path = "/v1/integrations/pairing/{pairing_id}",
        tag = "integrations",
        params(("pairing_id" = String, Path, description = "From the start of the pairing")),
        request_body = ContinuePairingRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 202, description = "Continue accepted; the hub is pairing", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`pairing_not_found`", body = ApiErrorEnvelope),
            (status = 409, description = "`pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `button_not_pressed`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn continue_pairing() {}

    #[utoipa::path(
        delete,
        path = "/v1/integrations/pairing/{pairing_id}",
        tag = "integrations",
        params(("pairing_id" = String, Path, description = "From the start of the pairing")),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Cancelled", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`pairing_not_found`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn cancel_pairing() {}

    #[utoipa::path(
        get,
        path = "/v1/integrations/homekit/pairing",
        tag = "integrations",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "The Apple Home pairing code and the data for its QR code", body = HomekitPairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 404, description = "`unknown_integration`: Apple Home is not added", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn homekit_pairing() {}

    #[utoipa::path(
        post,
        path = "/v1/integrations/homekit/pairing",
        tag = "integrations",
        request_body = AddIntegrationRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 201, description = "The hub's Apple Home bridge added and ready to pair, so the Home app can add this hub (it takes the bridge's settings, `port` and `listen_address`, not an accessory's); poll it every second. The same call as `POST /v1/integrations/{id}/pairing` with `homekit` as the id. To control an Apple Home accessory from the hub, add `homekit_controller` instead", body = PairingResponse),
            (status = 401, description = "Missing, expired or revoked access token", body = ApiErrorEnvelope),
            (status = 403, description = "`root_only`", body = ApiErrorEnvelope),
            (status = 409, description = "`already_added`, `managed_by_config_file`, `watch_only`, `vault_off` or `pairing_in_progress`", body = ApiErrorEnvelope),
            (status = 422, description = "`invalid_field` or `host_not_local`, with `field`", body = ApiErrorEnvelope),
            (status = 501, description = "`not_available`", body = ApiErrorEnvelope)
        )
    )]
    pub fn start_homekit_pairing() {}
}
