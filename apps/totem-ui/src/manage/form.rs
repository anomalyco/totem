//! A form built from an integration's field specs, and the catalog picker's grouping and search.
//!
//! Pure: the form holds what the person typed, checks what can be checked before sending
//! (required fields, numbers), and turns the inputs into the `values` object the hub expects.
//! The hub checks everything again; its field-level errors land back on the field they name.

use rune::TextEdit;
use serde_json::{Map, Number, Value};

use crate::manage::wire::{CatalogEntry, FieldKind, FieldSpec, IntegrationSettings, SelectOption};

/// Shown under a required field left empty.
pub const REQUIRED: &str = "Required.";
/// Shown under a number field that does not hold a number.
pub const NOT_A_NUMBER: &str = "Enter a number.";

/// One input on the form.
#[derive(Debug, Clone, PartialEq)]
pub struct FormField {
    pub spec: FieldSpec,
    /// Text, secret, host and number fields.
    pub text: TextEdit,
    /// Toggle fields.
    pub on: bool,
    /// Select fields: the chosen option's value.
    pub choice: Option<String>,
    /// The hub already keeps a value for this secret; leaving it empty keeps that value.
    pub secret_saved: bool,
    /// Why the last attempt did not accept this field.
    pub error: Option<String>,
}

impl FormField {
    fn new(spec: &FieldSpec, value: Option<&Value>) -> Self {
        let mut field = Self {
            spec: spec.clone(),
            text: TextEdit::new(""),
            on: false,
            choice: None,
            secret_saved: false,
            error: None,
        };
        let value = value.filter(|v| !v.is_null());
        match spec.kind {
            FieldKind::Toggle => field.on = value.and_then(Value::as_bool).unwrap_or(false),
            FieldKind::Select => {
                field.choice = value
                    .and_then(Value::as_str)
                    .filter(|v| spec.options.iter().any(|o| o.value == *v))
                    .map(str::to_owned)
                    .or_else(|| spec.options.first().map(|o| o.value.clone()).filter(|_| spec.required));
            }
            // A secret is never prefilled: the hub does not send it, and a default is no secret.
            FieldKind::Secret => {}
            _ => {
                let text = match value {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::Bool(b)) => b.to_string(),
                    _ => String::new(),
                };
                field.text = TextEdit::new(&text);
            }
        }
        field
    }

    /// The selected option, if any.
    pub fn chosen(&self) -> Option<&SelectOption> {
        let choice = self.choice.as_deref()?;
        self.spec.options.iter().find(|o| o.value == choice)
    }

    /// Reads the input as a JSON value; `Ok(None)` when it is empty and may be left out.
    fn value(&self) -> Result<Option<Value>, &'static str> {
        let text = self.text.text.trim();
        match self.spec.kind {
            FieldKind::Toggle => Ok(Some(Value::Bool(self.on))),
            FieldKind::Select => match &self.choice {
                Some(choice) => Ok(Some(Value::String(choice.clone()))),
                None if self.spec.required => Err(REQUIRED),
                None => Ok(None),
            },
            _ if text.is_empty() => {
                if self.spec.required && !(self.spec.kind == FieldKind::Secret && self.secret_saved) {
                    Err(REQUIRED)
                } else {
                    Ok(None)
                }
            }
            FieldKind::Number => parse_number(text).map(Some).ok_or(NOT_A_NUMBER),
            FieldKind::Secret => Ok(Some(Value::String(self.text.text.clone()))),
            _ => Ok(Some(Value::String(text.to_owned()))),
        }
    }
}

/// "52.37" is a float, "1883" an integer, anything else is not a number.
pub fn parse_number(text: &str) -> Option<Value> {
    let text = text.trim();
    if let Ok(n) = text.parse::<i64>() {
        return Some(Value::from(n));
    }
    let f: f64 = text.parse().ok()?;
    if !f.is_finite() || text.contains(['e', 'E', 'i', 'n', 'N']) {
        return None;
    }
    Number::from_f64(f).map(Value::Number)
}

/// The inputs of one form, in the order the hub listed them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Form {
    pub fields: Vec<FormField>,
}

impl Form {
    /// A fresh form for adding: `prefill` first (from a device found on the network), then
    /// each field's default.
    pub fn for_add(specs: &[FieldSpec], prefill: &Map<String, Value>) -> Self {
        Self {
            fields: specs
                .iter()
                .map(|spec| FormField::new(spec, prefill.get(&spec.key).or(spec.default.as_ref())))
                .collect(),
        }
    }

    /// The form for changing an integration that is already added: its current values, and
    /// every saved secret marked as kept.
    pub fn for_change(entry: &CatalogEntry, settings: &IntegrationSettings) -> Self {
        let mut form = Self::for_add(&entry.fields, &settings.values);
        for field in &mut form.fields {
            if field.spec.kind == FieldKind::Secret {
                field.secret_saved = settings.secrets.get(&field.spec.key).is_some_and(|s| s.saved);
            }
        }
        form
    }

    /// Checks every field and returns the values to send, or marks what is wrong.
    ///
    /// Empty optional inputs are left out, and so are secrets that were not retyped, so a change
    /// keeps the secret the hub already saved.
    pub fn values(&mut self) -> Option<Map<String, Value>> {
        let mut out = Map::new();
        let mut ok = true;
        for field in &mut self.fields {
            match field.value() {
                Ok(Some(value)) => {
                    field.error = None;
                    out.insert(field.spec.key.clone(), value);
                }
                Ok(None) => field.error = None,
                Err(message) => {
                    field.error = Some(message.to_owned());
                    ok = false;
                }
            }
        }
        ok.then_some(out)
    }

    /// Puts the hub's message under the field it names. `false` when no field has that key.
    pub fn set_error(&mut self, key: &str, message: &str) -> bool {
        match self.fields.iter_mut().find(|f| f.spec.key == key) {
            Some(field) => {
                field.error = Some(message.to_owned());
                true
            }
            None => false,
        }
    }

    pub fn clear_errors(&mut self) {
        for field in &mut self.fields {
            field.error = None;
        }
    }

    pub fn field_mut(&mut self, key: &str) -> Option<&mut FormField> {
        self.fields.iter_mut().find(|f| f.spec.key == key)
    }

    /// Secret inputs are wiped as soon as they are sent or abandoned.
    pub fn forget_secrets(&mut self) {
        for field in &mut self.fields {
            if field.spec.kind == FieldKind::Secret {
                field.text.clear();
            }
        }
    }
}

/// How a catalog category reads as a heading.
pub fn category_label(category: &str) -> String {
    match category {
        "" | "other" => "Other".to_owned(),
        "lights" => "Lights".to_owned(),
        "climate" => "Climate".to_owned(),
        "security" => "Security".to_owned(),
        "sensors" => "Sensors".to_owned(),
        "media" => "Media".to_owned(),
        "energy" => "Energy".to_owned(),
        "weather" => "Weather".to_owned(),
        "bridges" | "hubs" => "Bridges and hubs".to_owned(),
        "radios" | "protocols" => "Radios".to_owned(),
        "network" => "Network".to_owned(),
        "apple" | "homekit" => "Apple Home".to_owned(),
        other => {
            let spaced = other.replace(['_', '-'], " ");
            let mut chars = spaced.chars();
            chars
                .next()
                .map(|c| c.to_uppercase().chain(chars).collect())
                .unwrap_or_default()
        }
    }
}

/// Where a category sorts: the common ones first, then the rest by name, "Other" last.
fn category_rank(category: &str) -> (u8, String) {
    const ORDER: &[&str] = &[
        "lights", "climate", "security", "sensors", "media", "energy", "bridges", "hubs",
        "radios", "protocols", "network", "apple", "homekit", "weather",
    ];
    match ORDER.iter().position(|c| *c == category) {
        Some(i) => (i as u8, String::new()),
        None if category.is_empty() || category == "other" => (u8::MAX, String::new()),
        None => (ORDER.len() as u8, category.to_owned()),
    }
}

/// `true` when every word of `query` appears in the entry's name, summary or category.
pub fn matches(entry: &CatalogEntry, query: &str) -> bool {
    let haystack = format!(
        "{} {} {} {}",
        entry.name,
        entry.summary,
        category_label(&entry.category),
        entry.id
    )
    .to_lowercase();
    query
        .split_whitespace()
        .all(|word| haystack.contains(&word.to_lowercase()))
}

/// The catalog under category headings, filtered by `query`, names sorted within each group.
pub fn grouped<'a>(entries: &'a [CatalogEntry], query: &str) -> Vec<(String, Vec<&'a CatalogEntry>)> {
    let all: Vec<&CatalogEntry> = entries.iter().collect();
    grouped_refs(&all, query)
}

/// The picker's contents: what the app can add (or has added), by category, then what only
/// the hub's config file can set up.
#[derive(Debug, Default)]
pub struct PickerList<'a> {
    pub groups: Vec<(String, Vec<&'a CatalogEntry>)>,
    /// Not added, and set up only in the hub's config file, sorted by name.
    pub file_only: Vec<&'a CatalogEntry>,
    /// The hub's reason shared by most of `file_only`, said once above them.
    pub file_only_reason: Option<String>,
}

impl PickerList<'_> {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.file_only.is_empty()
    }

    /// The line under a file-only entry: its own reason when it differs from the shared one.
    pub fn own_reason(&self, entry: &CatalogEntry) -> Option<String> {
        let reason = crate::manage::not_addable_reason(entry)?;
        (Some(&reason) != self.file_only_reason.as_ref()).then_some(reason)
    }
}

/// `true` for an entry only the hub's config file can set up, and that is not set up yet.
pub fn file_only(entry: &CatalogEntry) -> bool {
    use crate::manage::wire::AddKind;
    !entry.is_added() && !matches!(entry.add, AddKind::Form | AddKind::Pairing)
}

/// Splits the catalog for the picker, filtered by `query`.
pub fn picker_list<'a>(entries: &'a [CatalogEntry], query: &str) -> PickerList<'a> {
    let in_app: Vec<&CatalogEntry> = entries.iter().filter(|e| !file_only(e)).collect();
    let mut file: Vec<&CatalogEntry> = entries
        .iter()
        .filter(|e| file_only(e) && matches(e, query))
        .collect();
    file.sort_by_key(|e| e.name.to_lowercase());
    let mut counts: Vec<(String, usize)> = Vec::new();
    for reason in file.iter().filter_map(|e| crate::manage::not_addable_reason(e)) {
        match counts.iter_mut().find(|(r, _)| *r == reason) {
            Some((_, n)) => *n += 1,
            None => counts.push((reason, 1)),
        }
    }
    let file_only_reason = counts
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|(reason, _)| reason);
    PickerList {
        groups: grouped_refs(&in_app, query),
        file_only: file,
        file_only_reason,
    }
}

fn grouped_refs<'a>(entries: &[&'a CatalogEntry], query: &str) -> Vec<(String, Vec<&'a CatalogEntry>)> {
    let mut groups: Vec<(&str, Vec<&CatalogEntry>)> = Vec::new();
    for entry in entries.iter().copied().filter(|e| matches(e, query)) {
        match groups.iter_mut().find(|(c, _)| *c == entry.category) {
            Some((_, list)) => list.push(entry),
            None => groups.push((&entry.category, vec![entry])),
        }
    }
    groups.sort_by_key(|(c, _)| category_rank(c));
    groups
        .into_iter()
        .map(|(c, mut list)| {
            list.sort_by_key(|e| e.name.to_lowercase());
            (category_label(c), list)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn file_only_entries_sit_apart_with_the_hubs_reason_said_once() {
        let reason = "This integration is set up in the hub's config file. Its guide shows how.";
        let catalog = vec![
            entry(json!({ "id": "hue", "name": "Philips Hue", "category": "lights", "add": "pairing", "state": "not_added", "allowed": true })),
            entry(json!({ "id": "shelly", "name": "Shelly", "category": "lights", "add": "config_file", "state": "not_added", "allowed": false, "blocked_reason": reason })),
            entry(json!({ "id": "wled", "name": "WLED", "category": "lights", "add": "config_file", "state": "added_in_config_file", "allowed": false, "blocked_reason": reason })),
            entry(json!({ "id": "govee", "name": "Govee", "category": "lights", "add": "config_file", "state": "not_added", "allowed": false, "blocked_reason": reason })),
            entry(json!({ "id": "nest", "name": "Google Nest", "category": "climate", "add": "config_file", "connection": "cloud", "state": "not_added", "allowed": false, "blocked_reason": "Google Nest needs a sign-in with your Google account." })),
        ];
        let list = picker_list(&catalog, "");
        let in_app: Vec<&str> = list.groups.iter().flat_map(|(_, l)| l.iter().map(|e| e.id.as_str())).collect();
        assert_eq!(in_app, ["hue", "wled"], "one set up in the config file stays with its category");
        let file: Vec<&str> = list.file_only.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(file, ["nest", "govee", "shelly"], "sorted by name: Google Nest, Govee, Shelly");
        assert_eq!(list.file_only_reason.as_deref(), Some(reason));
        assert_eq!(list.own_reason(list.file_only[2]), None, "the shared reason is said once");
        assert!(list.own_reason(list.file_only[1]).is_none());
        let nest = list.file_only.iter().find(|e| e.id == "nest").unwrap();
        assert!(list.own_reason(nest).unwrap().starts_with("Google Nest needs"));
        assert_eq!(picker_list(&catalog, "nest").file_only.len(), 1);
        assert!(picker_list(&catalog, "zzz").is_empty());
    }

    fn spec(v: Value) -> FieldSpec {
        serde_json::from_value(v).unwrap()
    }

    fn entry(v: Value) -> CatalogEntry {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn values_are_typed_by_kind_and_empty_optional_fields_are_left_out() {
        let specs = vec![
            spec(json!({ "key": "host", "label": "Address", "kind": "host", "required": true })),
            spec(json!({ "key": "port", "label": "Port", "kind": "number", "default": 1883 })),
            spec(json!({ "key": "lat", "label": "Latitude", "kind": "number" })),
            spec(json!({ "key": "tls", "label": "Use TLS", "kind": "toggle", "default": true })),
            spec(json!({ "key": "mode", "label": "Mode", "kind": "select", "required": true,
                "options": [{ "value": "a", "label": "A" }, { "value": "b", "label": "B" }] })),
            spec(json!({ "key": "user", "label": "User name", "kind": "text" })),
            spec(json!({ "key": "password", "label": "Password", "kind": "secret", "default": "nope" })),
        ];
        let mut prefill = Map::new();
        prefill.insert("host".into(), json!("192.0.2.10"));
        let mut form = Form::for_add(&specs, &prefill);
        assert_eq!(form.fields[0].text.text, "192.0.2.10", "found values prefill the form");
        assert_eq!(form.fields[1].text.text, "1883", "defaults fill the rest");
        assert!(form.fields[3].on);
        assert_eq!(form.fields[4].choice.as_deref(), Some("a"), "a required select starts on its first option");
        assert!(form.fields[6].text.text.is_empty(), "a secret is never prefilled");

        form.field_mut("lat").unwrap().text = TextEdit::new("52.37");
        let values = form.values().expect("valid");
        assert_eq!(
            Value::Object(values),
            json!({ "host": "192.0.2.10", "port": 1883, "lat": 52.37, "tls": true, "mode": "a" })
        );
    }

    #[test]
    fn missing_and_malformed_fields_are_marked_on_the_field() {
        let specs = vec![
            spec(json!({ "key": "host", "label": "Address", "kind": "host", "required": true })),
            spec(json!({ "key": "port", "label": "Port", "kind": "number" })),
        ];
        let mut form = Form::for_add(&specs, &Map::new());
        form.field_mut("port").unwrap().text = TextEdit::new("eighty");
        assert!(form.values().is_none());
        assert_eq!(form.fields[0].error.as_deref(), Some(REQUIRED));
        assert_eq!(form.fields[1].error.as_deref(), Some(NOT_A_NUMBER));

        assert!(form.set_error("host", "Enter an address on your home network."));
        assert!(!form.set_error("nope", "x"));
        form.clear_errors();
        assert!(form.fields.iter().all(|f| f.error.is_none()));
    }

    #[test]
    fn a_change_keeps_saved_secrets_unless_retyped() {
        let hue = entry(json!({ "id": "mqtt", "name": "MQTT", "fields": [
            { "key": "host", "label": "Address", "kind": "host", "required": true },
            { "key": "password", "label": "Password", "kind": "secret", "required": true }
        ]}));
        let settings: IntegrationSettings = serde_json::from_value(json!({
            "id": "mqtt", "source": "app", "values": { "host": "192.0.2.20" },
            "secrets": { "password": { "saved": true } }
        }))
        .unwrap();
        let mut form = Form::for_change(&hue, &settings);
        assert!(form.fields[1].secret_saved);
        let values = form.values().expect("a saved secret satisfies required");
        assert_eq!(Value::Object(values), json!({ "host": "192.0.2.20" }));

        form.field_mut("password").unwrap().text = TextEdit::new("new secret");
        let values = form.values().unwrap();
        assert_eq!(values["password"], json!("new secret"));
        form.forget_secrets();
        assert!(form.fields[1].text.text.is_empty());
    }

    #[test]
    fn numbers_parse_strictly() {
        assert_eq!(parse_number("4.9"), Some(json!(4.9)));
        assert_eq!(parse_number(" -12 "), Some(json!(-12)));
        assert_eq!(parse_number("1e3"), None);
        assert_eq!(parse_number("NaN"), None);
        assert_eq!(parse_number("inf"), None);
        assert_eq!(parse_number("12a"), None);
    }

    #[test]
    fn the_picker_groups_by_category_and_searches_every_word() {
        let catalog = vec![
            entry(json!({ "id": "weather", "name": "Weather", "category": "weather", "summary": "Forecast for your location." })),
            entry(json!({ "id": "lifx", "name": "LIFX", "category": "lights", "summary": "Wi-Fi bulbs." })),
            entry(json!({ "id": "hue", "name": "Philips Hue", "category": "lights", "summary": "Lights and sensors on a Hue bridge." })),
            entry(json!({ "id": "odd", "name": "Odd", "category": "garden_tools" })),
            entry(json!({ "id": "misc", "name": "Misc" })),
        ];
        let groups = grouped(&catalog, "");
        let heads: Vec<&str> = groups.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(heads, ["Lights", "Weather", "Garden tools", "Other"]);
        let lights: Vec<&str> = groups[0].1.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(lights, ["LIFX", "Philips Hue"]);

        let hits = grouped(&catalog, "HUE bridge");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1[0].id, "hue");
        assert_eq!(grouped(&catalog, "lights").iter().map(|(_, l)| l.len()).sum::<usize>(), 2);
        assert!(grouped(&catalog, "zzz").is_empty());
    }
}
