//! What the hub sends and accepts for adding, changing and removing integrations.
//!
//! Routes under `/v1/integrations`: the catalog of everything addable, what was seen on the
//! network, one integration's saved settings, pairing sessions, and the Apple Home code. Every
//! reader here is lenient: an entry the app cannot use is dropped instead of failing the list.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::integrations::{INTEGRATION_PATH_PREFIX, IntegrationStatus};

/// Where an integration talks to its devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    Local,
    Cloud,
    #[serde(other)]
    Unknown,
}

/// How an integration is added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddKind {
    /// One form, one call.
    Form,
    /// A form, then one or more steps such as pressing a button on a bridge.
    Pairing,
    /// Only from the hub's wrath.toml file.
    ConfigFile,
    #[serde(other)]
    Unknown,
}

/// Whether an integration is already part of the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    NotAdded,
    Added,
    AddedInConfigFile,
    #[serde(other)]
    Unknown,
}

/// The kind of input a field takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Secret,
    Host,
    Number,
    Toggle,
    Select,
    /// A set of fields that repeats, one copy per device ("Add another device").
    Group,
    #[serde(other)]
    Unknown,
}

/// One choice of a `select` field.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
}

/// One input of an integration's form.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct FieldSpec {
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub help: Option<String>,
    #[serde(default)]
    pub default: Option<Value>,
    /// `select`: the choices, filled in by the hub when it lists the catalog. A select of the
    /// serial ports the hub sees (Insteon's modem) can be empty: nothing is plugged in.
    #[serde(default, deserialize_with = "usable_options")]
    pub options: Vec<SelectOption>,
    /// `group`: the sub-form every item takes.
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    /// `group`: the most items it takes. A required group needs at least one.
    #[serde(default)]
    pub max_items: Option<u32>,
    /// `group`: the add button's words, like "Add another device".
    #[serde(default)]
    pub add_label: Option<String>,
    /// A field of a group's item that belongs to one type only: it is shown, asked for and
    /// required only while the select `field` beside it has `value` (with nothing chosen, the
    /// select's first option counts).
    #[serde(default)]
    pub only_when: Option<OnlyWhen>,
}

/// The type a field belongs to: the select `field` in the same item set to `value`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OnlyWhen {
    pub field: String,
    pub value: String,
}

/// A select's options without the ones the app could not show (no value or no label).
fn usable_options<'de, D>(deserializer: D) -> Result<Vec<SelectOption>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Option<Vec<Value>> = Option::deserialize(deserializer)?;
    Ok(raw
        .unwrap_or_default()
        .into_iter()
        .filter_map(|o| serde_json::from_value::<SelectOption>(o).ok())
        .filter(|o| !o.value.is_empty() && !o.label.trim().is_empty())
        .collect())
}

/// One step of a pairing, such as pressing the button on a bridge.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct StepSpec {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub message: String,
    /// `true` when the step asks the person to do something to a device.
    #[serde(default)]
    pub physical: bool,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
}

/// One entry of `GET /v1/integrations/catalog`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default = "unknown_connection")]
    pub connection: Connection,
    #[serde(default = "unknown_add")]
    pub add: AddKind,
    #[serde(default = "unknown_state")]
    pub state: EntryState,
    #[serde(default = "yes")]
    pub allowed: bool,
    #[serde(default)]
    pub blocked_reason: Option<String>,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default)]
    pub steps: Vec<StepSpec>,
}

fn unknown_connection() -> Connection {
    Connection::Unknown
}
fn unknown_add() -> AddKind {
    AddKind::Unknown
}
fn unknown_state() -> EntryState {
    EntryState::Unknown
}
fn yes() -> bool {
    true
}

impl CatalogEntry {
    /// `true` when the app can add it: a form or pairing the hub allows.
    pub fn addable_here(&self) -> bool {
        self.allowed && matches!(self.add, AddKind::Form | AddKind::Pairing)
    }

    /// `true` once the hub runs it, from the app or its config file.
    pub fn is_added(&self) -> bool {
        matches!(self.state, EntryState::Added | EntryState::AddedInConfigFile)
    }
}

/// One entry of `GET /v1/integrations/found`: a bridge or device seen on the network.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct FoundItem {
    pub found_id: String,
    pub integration: String,
    /// What the hub calls the find, like "Philips Hue Bridge".
    pub name: String,
    /// The name the device gives itself ("Living room bridge"), when it announces one.
    #[serde(default, alias = "device_name")]
    pub own_name: Option<String>,
    /// The device's model ("Hue Bridge v2"), when it announces one.
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub address: String,
    /// Prefill for the form. The hub checks these again when they are sent back.
    #[serde(default)]
    pub values: Map<String, Value>,
    #[serde(default)]
    pub already_added: bool,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
}

impl FoundItem {
    /// The row's first two lines: the device's own name, then what it is. Without an own name
    /// the hub's name leads and the model (or the integration) says what it is; a line that
    /// would repeat the one above it is left out.
    pub fn lines(&self, integration_name: Option<&str>) -> (String, Option<String>) {
        let clean = |s: Option<&str>| s.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        let own = clean(self.own_name.as_deref());
        let model = clean(self.model.as_deref());
        let name = self.name.trim().to_owned();
        let (title, what) = match own {
            Some(own) => (own, model.or(Some(name))),
            None => (name, model.or_else(|| clean(integration_name))),
        };
        let what = what.filter(|w| !w.eq_ignore_ascii_case(&title) && !title.to_lowercase().contains(&w.to_lowercase()));
        (title, what)
    }
}

/// Who manages an integration's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    App,
    ConfigFile,
    #[serde(other)]
    Unknown,
}

/// Whether a secret field has a saved value. The value itself never leaves the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct SecretState {
    #[serde(default)]
    pub saved: bool,
}

/// `GET /v1/integrations/{id}/settings`: current values, without secrets.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct IntegrationSettings {
    pub id: String,
    #[serde(default = "unknown_source")]
    pub source: Source,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub values: Map<String, Value>,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretState>,
}

fn unknown_source() -> Source {
    Source::Unknown
}

impl IntegrationSettings {
    /// `true` when the settings live in the hub's own wrath.toml file.
    pub fn read_only(&self) -> bool {
        self.source == Source::ConfigFile
    }
}

/// Where a pairing session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingStatus {
    /// Waiting for the person (press the button, then Continue).
    Waiting,
    /// The hub is pairing; the app polls.
    Pairing,
    Done,
    Failed,
    Cancelled,
    #[serde(other)]
    Unknown,
}

/// A code and a plain sentence from the hub.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HubNotice {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

/// One answer about a pairing session.
#[derive(Debug, Clone, PartialEq)]
pub struct Pairing {
    pub pairing_id: String,
    pub status: PairingStatus,
    pub expires_ms: Option<u64>,
    pub step: Option<StepSpec>,
    pub error: Option<HubNotice>,
    /// The integration's first status, once `status` is `done`.
    pub added: Option<Value>,
}

/// `GET /v1/integrations/homekit/pairing`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HomekitPairing {
    pub setup_code: String,
    pub setup_uri: String,
    #[serde(default)]
    pub paired: bool,
}

/// A refused or failed call, already in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminFailure {
    /// HTTP status, or 0 when the hub could not be reached at all.
    pub status: u16,
    /// The hub's code (`invalid_field`, `not_available`...). Never shown.
    pub code: String,
    /// One plain sentence for the person.
    pub message: String,
    /// The form field the message belongs to, when the hub named one.
    pub field: Option<String>,
}

impl AdminFailure {
    /// A failure before any answer: `message` is already a sentence.
    pub fn unreachable(message: String) -> Self {
        Self {
            status: 0,
            code: String::new(),
            message,
            field: None,
        }
    }

    /// `true` when this hub has no add-from-the-app routes at all.
    pub fn not_available(&self) -> bool {
        self.status == 501 || self.code == "not_available" || self.status == 404 && self.code.is_empty()
    }
}

/// Reads an error answer: `{"error":{"code","message","field"}}`.
///
/// `fallback` gives the sentence to use when the hub sent no message the app can show.
pub fn failure_from(status: u16, body: &str, fallback: impl FnOnce() -> String) -> AdminFailure {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let error = parsed.as_ref().and_then(|v| v.get("error")).unwrap_or(&Value::Null);
    let text = |key: &str| error.get(key).and_then(Value::as_str).map(str::to_owned);
    let code = text("code").unwrap_or_default();
    let field = text("field").filter(|f| !f.is_empty());
    let message = text("message")
        .and_then(|m| crate::hub_error::plain_server_message(&m))
        .unwrap_or_else(fallback);
    AdminFailure {
        status,
        code,
        message,
        field,
    }
}

/// Every usable entry of the catalog, in the hub's order.
pub fn catalog_from(value: &Value) -> Vec<CatalogEntry> {
    list(value, "integrations")
        .filter_map(|item| serde_json::from_value::<CatalogEntry>(item.clone()).ok())
        .filter(|e| crate::protocol::is_safe_path_segment(&e.id) && !e.name.trim().is_empty())
        .collect()
}

/// Every usable item of the found list.
pub fn found_from(value: &Value) -> Vec<FoundItem> {
    list(value, "found")
        .filter_map(|item| serde_json::from_value::<FoundItem>(item.clone()).ok())
        .filter(|f| !f.found_id.is_empty() && !f.name.trim().is_empty())
        .collect()
}

/// One integration's saved settings.
pub fn settings_from(value: &Value) -> Option<IntegrationSettings> {
    serde_json::from_value(value.clone()).ok()
}

/// The Apple Home code and the data for its QR code.
pub fn homekit_from(value: &Value) -> Option<HomekitPairing> {
    serde_json::from_value::<HomekitPairing>(value.clone())
        .ok()
        .filter(|h| !h.setup_code.is_empty())
}

/// One pairing answer. On `done`, `integration` is the new integration's status object.
pub fn pairing_from(value: &Value) -> Option<Pairing> {
    let pairing_id = value.get("pairing_id")?.as_str()?.to_owned();
    let status = value
        .get("status")
        .and_then(|s| serde_json::from_value(s.clone()).ok())
        .unwrap_or(PairingStatus::Unknown);
    let step = value
        .get("step")
        .filter(|s| !s.is_null())
        .and_then(|s| serde_json::from_value(s.clone()).ok());
    let error = value
        .get("error")
        .filter(|e| !e.is_null())
        .and_then(|e| serde_json::from_value::<HubNotice>(e.clone()).ok())
        .map(|mut e| {
            e.message = crate::hub_error::plain_server_message(&e.message).unwrap_or_default();
            e
        });
    let added = value
        .get("integration")
        .filter(|i| i.is_object())
        .cloned();
    Some(Pairing {
        pairing_id,
        status,
        expires_ms: value.get("expires_ms").and_then(Value::as_u64),
        step,
        error,
        added,
    })
}

/// The new integration's status from an add or change answer (`{"integration":{..}}`).
pub fn added_status(value: &Value) -> Option<Value> {
    value.get("integration").filter(|i| i.is_object()).cloned()
}

/// Reads a status object the way the list reads retained facts.
pub fn status_of(payload: &Value) -> Option<IntegrationStatus> {
    let id = payload.get("id")?.as_str()?;
    IntegrationStatus::from_fact(&format!("{INTEGRATION_PATH_PREFIX}{id}"), payload)
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter())
        .into_iter()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_catalog_reads_the_documented_shape_and_drops_what_it_cannot_use() {
        let body = json!({ "integrations": [
            { "id": "hue", "name": "Philips Hue", "category": "lights",
              "summary": "Lights and sensors on a Hue bridge.", "connection": "local",
              "add": "pairing", "state": "not_added", "allowed": true,
              "fields": [{ "key": "host", "label": "Bridge address", "kind": "host",
                "required": true, "help": "Shown in the Hue app under Settings, Bridges.",
                "default": null }],
              "steps": [{ "id": "press_link_button", "title": "Press the link button",
                "message": "Press the round button on top of the bridge, then select Continue.",
                "physical": true }] },
            { "id": "mqtt", "name": "MQTT", "category": "network", "add": "form",
              "fields": [{ "key": "mode", "label": "Mode", "kind": "select",
                "options": [{ "value": "tcp", "label": "Plain" }] },
                { "key": "odd", "label": "Odd", "kind": "colour" }] },
            { "id": "../etc", "name": "Bad" },
            { "id": "nameless", "name": " " },
            { "name": "No id" }
        ]});
        let list = catalog_from(&body);
        assert_eq!(list.len(), 2);
        let hue = &list[0];
        assert_eq!(hue.add, AddKind::Pairing);
        assert!(hue.addable_here() && !hue.is_added());
        assert_eq!(hue.fields[0].kind, FieldKind::Host);
        assert!(hue.steps[0].physical);
        let mqtt = &list[1];
        assert_eq!(mqtt.fields[0].options[0].label, "Plain");
        assert_eq!(mqtt.fields[1].kind, FieldKind::Unknown);
        assert_eq!(mqtt.state, EntryState::Unknown);
        assert!(mqtt.allowed, "allowed defaults to true");
        assert!(catalog_from(&json!({})).is_empty());
    }

    #[test]
    fn allowed_forms_and_pairings_are_addable_here() {
        let entry = |connection: &str, add: &str, allowed: bool| {
            serde_json::from_value::<CatalogEntry>(json!({
                "id": "x", "name": "X", "connection": connection, "add": add, "allowed": allowed
            }))
            .unwrap()
        };
        assert!(entry("cloud", "form", true).addable_here());
        assert!(!entry("cloud", "config_file", false).addable_here());
        assert!(!entry("cloud", "form", false).addable_here());
        assert!(!entry("local", "config_file", true).addable_here());
        assert!(!entry("local", "form", false).addable_here());
        assert!(entry("local", "form", true).addable_here());
    }

    #[test]
    fn a_found_device_leads_with_its_own_name_then_what_it_is() {
        let item = |extra: Value| {
            let mut base = json!({ "found_id": "f-1", "integration": "hue", "name": "Philips Hue Bridge",
                "address": "192.0.2.10" });
            base.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<FoundItem>(base).unwrap()
        };
        let full = item(json!({ "device_name": "Upstairs bridge", "model": "Hue Bridge v2" }));
        assert_eq!(full.lines(Some("Philips Hue")), ("Upstairs bridge".to_owned(), Some("Hue Bridge v2".to_owned())));
        let no_model = item(json!({ "own_name": "Upstairs bridge" }));
        assert_eq!(no_model.lines(Some("Philips Hue")).1.as_deref(), Some("Philips Hue Bridge"));
        let model_only = item(json!({ "model": "Hue Bridge v2", "device_name": "  " }));
        assert_eq!(model_only.lines(Some("Philips Hue")), ("Philips Hue Bridge".to_owned(), Some("Hue Bridge v2".to_owned())));
        let bare = item(json!({}));
        assert_eq!(bare.lines(Some("Philips Hue")), ("Philips Hue Bridge".to_owned(), None), "no line that repeats the name");
        let shelly = serde_json::from_value::<FoundItem>(json!({ "found_id": "f-2", "integration": "shelly",
            "name": "Shelly Plus 1", "address": "192.0.2.21" })).unwrap();
        assert_eq!(shelly.lines(Some("Shelly")).1, None);
        let other = serde_json::from_value::<FoundItem>(json!({ "found_id": "f-3", "integration": "matter",
            "name": "Kitchen node", "address": "192.0.2.22" })).unwrap();
        assert_eq!(other.lines(Some("Matter")).1.as_deref(), Some("Matter"));
    }

    #[test]
    fn found_settings_and_homekit_read_their_documented_shapes() {
        let found = found_from(&json!({ "found": [{
            "found_id": "f-3c1a9e20", "integration": "hue", "name": "Philips Hue Bridge",
            "address": "192.0.2.10", "values": { "host": "192.0.2.10" },
            "already_added": false, "last_seen_ms": 1_796_300_000_000_u64
        }, { "found_id": "", "integration": "hue", "name": "x" }]}));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].values["host"], json!("192.0.2.10"));

        let settings = settings_from(&json!({
            "id": "mqtt", "source": "app", "enabled": true,
            "values": { "host": "192.0.2.20", "port": 1883, "username": "wrath" },
            "secrets": { "password": { "saved": true } }
        }))
        .unwrap();
        assert!(!settings.read_only());
        assert!(settings.secrets["password"].saved);
        let file = settings_from(&json!({ "id": "hue", "source": "config_file" })).unwrap();
        assert!(file.read_only() && file.enabled);

        let hk = homekit_from(&json!({
            "setup_code": "482-91-375", "setup_uri": "X-HM://0023ISYWYTOTM", "paired": false
        }))
        .unwrap();
        assert_eq!(hk.setup_uri, "X-HM://0023ISYWYTOTM");
        assert!(homekit_from(&json!({ "setup_code": "" , "setup_uri": "" })).is_none());
    }

    #[test]
    fn pairing_answers_carry_the_step_the_error_and_the_result() {
        let waiting = pairing_from(&json!({
            "pairing_id": "p_7Hc2", "integration": "hue", "status": "waiting",
            "expires_ms": 1_796_300_900_000_u64,
            "step": { "id": "press_link_button", "title": "Press the link button",
              "message": "Press the round button on top of the bridge, then select Continue.",
              "physical": true, "fields": [] },
            "error": null
        }))
        .unwrap();
        assert_eq!(waiting.status, PairingStatus::Waiting);
        assert!(waiting.step.as_ref().unwrap().physical);
        assert!(waiting.added.is_none(), "a plain integration id is not a result");

        let again = pairing_from(&json!({
            "pairing_id": "p_7Hc2", "status": "waiting",
            "error": { "code": "button_not_pressed",
              "message": "The bridge did not see the button press. Press it, then select Continue within 30 seconds." }
        }))
        .unwrap();
        assert_eq!(again.error.unwrap().code, "button_not_pressed");

        let done = pairing_from(&json!({
            "pairing_id": "p_7Hc2", "status": "done",
            "integration": { "id": "hue", "name": "Philips Hue", "state": "starting" }
        }))
        .unwrap();
        assert_eq!(done.status, PairingStatus::Done);
        let status = status_of(done.added.as_ref().unwrap()).unwrap();
        assert_eq!(status.name, "Philips Hue");
        assert!(pairing_from(&json!({ "status": "done" })).is_none());
    }

    #[test]
    fn errors_keep_the_field_and_never_show_raw_text() {
        let field = failure_from(
            422,
            r#"{"error":{"code":"invalid_field","message":"Enter an address on your home network, like 192.168.1.20.","field":"host"}}"#,
            || "fallback".to_owned(),
        );
        assert_eq!(field.field.as_deref(), Some("host"));
        assert_eq!(field.message, "Enter an address on your home network, like 192.168.1.20.");
        assert_eq!(field.code, "invalid_field");

        let raw = failure_from(500, r#"{"error":{"code":"internal","message":"{\"errno\":61}"}}"#, || {
            "The hub ran into a problem.".to_owned()
        });
        assert_eq!(raw.message, "The hub ran into a problem.");
        assert_eq!(raw.field, None);

        let missing = failure_from(501, "", || "x".to_owned());
        assert!(missing.not_available());
        let plain_404 = failure_from(404, "not json", || "x".to_owned());
        assert!(plain_404.not_available(), "an older hub without the routes");
        let unknown = failure_from(404, r#"{"error":{"code":"unknown_integration","message":"No such integration."}}"#, || "x".to_owned());
        assert!(!unknown.not_available());
    }
}
