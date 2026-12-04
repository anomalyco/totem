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

/// Shown under a group with fewer copies than the hub needs.
pub const TOO_FEW: &str = "Add at least one.";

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
    /// Group fields: one form per copy.
    pub items: Vec<Form>,
    /// Select fields with `options_from`: `true` while the hub is asked for them.
    pub options_loading: bool,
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
            items: Vec::new(),
            options_loading: false,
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
            FieldKind::Group => {
                field.items = value
                    .and_then(Value::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(Value::as_object)
                            .map(|obj| Form::for_add(&spec.fields, obj))
                            .collect()
                    })
                    .unwrap_or_default();
                // A group starts with as many empty copies as it needs, and at least one.
                while field.items.len() < field.min_items().max(1) && field.can_add() {
                    field.items.push(Form::for_add(&spec.fields, &Map::new()));
                }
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

    /// Group fields: fewest copies the hub accepts.
    pub fn min_items(&self) -> usize {
        self.spec.min.map_or(usize::from(self.spec.required), |m| m as usize)
    }

    /// Group fields: `true` while another copy may be added.
    pub fn can_add(&self) -> bool {
        self.spec.max.is_none_or(|m| self.items.len() < m as usize)
    }

    /// Group fields: `true` while a copy may be removed.
    pub fn can_remove(&self) -> bool {
        self.items.len() > self.min_items().max(1)
    }

    /// Reads the input as a JSON value; `Ok(None)` when it is empty and may be left out.
    /// A group checks each copy; its copies' problems are marked on their own fields.
    fn value(&mut self) -> Result<Option<Value>, Option<&'static str>> {
        let text = self.text.text.trim();
        match self.spec.kind {
            FieldKind::Toggle => Ok(Some(Value::Bool(self.on))),
            FieldKind::Select => match &self.choice {
                Some(choice) => Ok(Some(Value::String(choice.clone()))),
                None if self.spec.required => Err(Some(REQUIRED)),
                None => Ok(None),
            },
            FieldKind::Group => {
                let mut out = Vec::with_capacity(self.items.len());
                let mut ok = true;
                for item in &mut self.items {
                    match item.values() {
                        Some(values) => out.push(Value::Object(values)),
                        None => ok = false,
                    }
                }
                if !ok {
                    Err(None)
                } else if out.len() < self.min_items() {
                    Err(Some(TOO_FEW))
                } else if out.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(Value::Array(out)))
                }
            }
            _ if text.is_empty() => {
                if self.spec.required && !(self.spec.kind == FieldKind::Secret && self.secret_saved) {
                    Err(Some(REQUIRED))
                } else {
                    Ok(None)
                }
            }
            FieldKind::Number => parse_number(text).map(Some).ok_or(Some(NOT_A_NUMBER)),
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

/// Splits `devices.1.host` (or `devices[1].host`) into the group key, the copy and the rest.
fn split_path(path: &str) -> Option<(&str, usize, &str)> {
    let i = path.find(['.', '['])?;
    let (head, rest) = (&path[..i], path[i..].trim_start_matches(['.', '[']));
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    let index = rest[..end].parse().ok()?;
    let tail = rest[end..].trim_start_matches(']').trim_start_matches('.');
    (!tail.is_empty()).then_some((head, index, tail))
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
    /// every saved secret marked as kept (`devices.1.password` for one inside a group).
    pub fn for_change(entry: &CatalogEntry, settings: &IntegrationSettings) -> Self {
        let mut form = Self::for_add(&entry.fields, &settings.values);
        form.mark_saved_secrets("", &|path| settings.secrets.get(path).is_some_and(|s| s.saved));
        form
    }

    fn mark_saved_secrets(&mut self, prefix: &str, saved: &dyn Fn(&str) -> bool) {
        for field in &mut self.fields {
            let path = format!("{prefix}{}", field.spec.key);
            match field.spec.kind {
                FieldKind::Secret => field.secret_saved = saved(&path),
                FieldKind::Group => {
                    for (i, item) in field.items.iter_mut().enumerate() {
                        item.mark_saved_secrets(&format!("{path}.{i}."), saved);
                    }
                }
                _ => {}
            }
        }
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
                    field.error = message.map(str::to_owned);
                    ok = false;
                }
            }
        }
        ok.then_some(out)
    }

    /// Puts the hub's message under the field it names (`host`, or `devices.1.host` inside a
    /// group). `false` when no field has that key.
    pub fn set_error(&mut self, key: &str, message: &str) -> bool {
        match self.field_mut(key) {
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
            for item in &mut field.items {
                item.clear_errors();
            }
        }
    }

    /// One input by its key, or by its path inside a group (`devices.1.host`).
    pub fn field_mut(&mut self, key: &str) -> Option<&mut FormField> {
        if let Some(i) = self.fields.iter().position(|f| f.spec.key == key) {
            return self.fields.get_mut(i);
        }
        let (group, index, rest) = split_path(key)?;
        self.fields
            .iter_mut()
            .find(|f| f.spec.key == group && f.spec.kind == FieldKind::Group)?
            .items
            .get_mut(index)?
            .field_mut(rest)
    }

    /// Group fields: adds an empty copy at the end. `false` at the hub's limit.
    pub fn add_item(&mut self, key: &str) -> bool {
        match self.field_mut(key) {
            Some(field) if field.spec.kind == FieldKind::Group && field.can_add() => {
                field.items.push(Form::for_add(&field.spec.fields, &Map::new()));
                field.error = None;
                true
            }
            _ => false,
        }
    }

    /// Group fields: removes one copy, keeping at least the fewest the hub accepts.
    pub fn remove_item(&mut self, key: &str, index: usize) -> bool {
        match self.field_mut(key) {
            Some(field) if field.spec.kind == FieldKind::Group && field.can_remove() && index < field.items.len() => {
                let mut gone = field.items.remove(index);
                gone.forget_secrets();
                true
            }
            _ => false,
        }
    }

    /// Every select on the form (inside groups too) whose options the hub lists on request:
    /// `(path, route)`, one per distinct route and key.
    pub fn option_routes(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for field in &self.fields {
            if let Some(route) = field.spec.options_route()
                && !out.iter().any(|(k, r)| *k == field.spec.key && r == route)
            {
                out.push((field.spec.key.clone(), route.to_owned()));
            }
            for spec in &field.spec.fields {
                if let Some(route) = spec.options_route()
                    && !out.iter().any(|(k, r)| *k == spec.key && r == route)
                {
                    out.push((spec.key.clone(), route.to_owned()));
                }
            }
        }
        out
    }

    /// Marks every select keyed `key` (inside groups too) as waiting for its options.
    pub fn options_loading(&mut self, key: &str) {
        self.each_select(key, &mut |field| field.options_loading = true);
    }

    /// Puts the hub's options on every select keyed `key`, and on the copies a group adds
    /// later. A required select with nothing chosen takes the first option.
    pub fn set_options(&mut self, key: &str, options: &[SelectOption]) {
        self.each_select(key, &mut |field| {
            field.options_loading = false;
            field.spec.options = options.to_vec();
            if field.choice.as_ref().is_some_and(|c| !options.iter().any(|o| o.value == *c)) {
                field.choice = None;
            }
            if field.choice.is_none() && field.spec.required {
                field.choice = options.first().map(|o| o.value.clone());
            }
        });
        for field in &mut self.fields {
            for spec in field.spec.fields.iter_mut().filter(|s| s.key == key) {
                spec.options = options.to_vec();
            }
        }
    }

    fn each_select(&mut self, key: &str, apply: &mut dyn FnMut(&mut FormField)) {
        for field in &mut self.fields {
            if field.spec.key == key && field.spec.kind == FieldKind::Select {
                apply(field);
            }
            for item in &mut field.items {
                item.each_select(key, apply);
            }
        }
    }

    /// Secret inputs are wiped as soon as they are sent or abandoned.
    pub fn forget_secrets(&mut self) {
        for field in &mut self.fields {
            if field.spec.kind == FieldKind::Secret {
                field.text.clear();
            }
            for item in &mut field.items {
                item.forget_secrets();
            }
        }
    }
}

/// The picker's categories, in the order they are shown, with their headings. Anything the
/// app does not place lands in "Other", last.
pub const CATEGORIES: &[(&str, &str)] = &[
    ("lights", "Lights and switches"),
    ("climate", "Climate"),
    ("doors", "Locks and doors"),
    ("security", "Security"),
    ("cameras", "Cameras"),
    ("media", "Media"),
    ("energy", "Energy"),
    ("sensors", "Sensors"),
    ("hubs", "Bridges and hubs"),
    ("appliances", "Appliances"),
    ("system", "System"),
];

/// Where an integration sits in the picker. The hub's own categories are broad (a camera is
/// "security", a robot vacuum "other"), so every integration the hub lists is placed by id;
/// one the app does not know yet falls back to the hub's category.
pub fn category_of(entry: &CatalogEntry) -> &'static str {
    match entry.id.as_str() {
        "hue" | "lutron" | "insteon" | "shelly" | "tplink" | "wled" | "lifx" | "tuya" | "sonoff"
        | "meross" | "govee" | "adaptive_lighting" => "lights",
        "hvac" | "nest" => "climate",
        "aladdin" => "doors",
        "alarm" | "unifi" => "security",
        "camera" | "frigate" => "cameras",
        "media" | "sonos" | "appletv" | "cast" | "tv" => "media",
        "energy" | "solar" | "ev" | "ups" | "powercalc" => "energy",
        "weather" | "esphome" | "ble" | "presence" | "room_presence" => "sensors",
        "ha_bridge" | "homekit" | "homekit_controller" | "mqtt" | "zwave" | "zigbee" | "matter"
        | "federation" => "hubs",
        "vacuum" | "bambu" | "irrigation" => "appliances",
        "sun" | "http" | "notify" | "calendar" | "voice" | "scheduler" => "system",
        _ => match entry.category.as_str() {
            "lights" => "lights",
            "climate" => "climate",
            "security" => "security",
            "media" => "media",
            "energy" => "energy",
            "sensors" => "sensors",
            "hubs" | "bridges" => "hubs",
            _ => "other",
        },
    }
}

/// How a category reads as a heading.
pub fn category_label(category: &str) -> &'static str {
    CATEGORIES
        .iter()
        .find(|(id, _)| *id == category)
        .map_or("Other", |(_, label)| label)
}

/// Where a category sorts: in [`CATEGORIES`] order, "Other" last.
fn category_rank(category: &str) -> usize {
    CATEGORIES
        .iter()
        .position(|(id, _)| *id == category)
        .unwrap_or(CATEGORIES.len())
}

/// `true` when every word of `query` appears in the entry's name, summary or category.
pub fn matches(entry: &CatalogEntry, query: &str) -> bool {
    let haystack = format!(
        "{} {} {} {}",
        entry.name,
        entry.summary,
        category_label(category_of(entry)),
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
    /// The hub's reason shared by several of `file_only`, said once above them.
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
    // Said once above the list only when several entries share it; the hub gives most of them
    // a reason of their own.
    let file_only_reason = counts
        .into_iter()
        .filter(|(_, n)| *n > 1)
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
        let category = category_of(entry);
        match groups.iter_mut().find(|(c, _)| *c == category) {
            Some((_, list)) => list.push(entry),
            None => groups.push((category, vec![entry])),
        }
    }
    groups.sort_by_key(|(c, _)| category_rank(c));
    groups
        .into_iter()
        .map(|(c, mut list)| {
            list.sort_by_key(|e| e.name.to_lowercase());
            (category_label(c).to_owned(), list)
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
        assert_eq!(picker_list(&catalog, "nest").file_only_reason, None, "one entry's reason is not a shared one");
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
    fn a_group_keeps_its_limits_and_reads_back_saved_copies() {
        let devices_json = json!({ "key": "devices", "label": "Devices", "kind": "group", "min": 1, "max": 2,
            "fields": [{ "key": "host", "label": "Address", "kind": "host", "required": true },
                       { "key": "password", "label": "Password", "kind": "secret" }] });
        let devices = spec(devices_json.clone());
        let mut form = Form::for_add(std::slice::from_ref(&devices), &Map::new());
        assert_eq!(form.fields[0].items.len(), 1, "starts with one copy");
        assert!(!form.remove_item("devices", 0), "never fewer than the hub needs");
        assert!(form.add_item("devices"));
        assert!(!form.add_item("devices"), "never more than the hub takes");
        assert!(form.values().is_none(), "empty required addresses");
        assert_eq!(form.fields[0].items[1].fields[0].error.as_deref(), Some(REQUIRED));
        assert_eq!(form.fields[0].error, None, "the copy says what is wrong, not the group");
        assert!(form.set_error("devices[0].host", "x") && form.set_error("devices.1.host", "y"));
        assert!(!form.set_error("devices.5.host", "z"));

        let entry = entry(json!({ "id": "shelly", "name": "Shelly", "fields": [devices_json] }));
        let settings: IntegrationSettings = serde_json::from_value(json!({
            "id": "shelly", "values": { "devices": [{ "host": "192.0.2.40" }, { "host": "192.0.2.41" }] },
            "secrets": { "devices.1.password": { "saved": true } }
        })).unwrap();
        let mut change = Form::for_change(&entry, &settings);
        assert_eq!(change.fields[0].items.len(), 2);
        assert!(!change.fields[0].items[0].fields[1].secret_saved);
        assert!(change.fields[0].items[1].fields[1].secret_saved);
        assert_eq!(
            Value::Object(change.values().unwrap()),
            json!({ "devices": [{ "host": "192.0.2.40" }, { "host": "192.0.2.41" }] })
        );
    }

    #[test]
    fn hub_listed_options_reach_every_copy_and_only_hub_routes_are_called() {
        let port = json!({ "key": "port", "label": "Port", "kind": "select", "required": true,
            "options_from": "/v1/integrations/x/options/port" });
        let group = spec(json!({ "key": "radios", "label": "Radios", "kind": "group", "fields": [port] }));
        let mut form = Form::for_add(&[group], &Map::new());
        assert_eq!(form.option_routes(), [("port".to_owned(), "/v1/integrations/x/options/port".to_owned())]);
        let options = vec![SelectOption { value: "/dev/ttyUSB0".into(), label: "USB".into() }];
        form.set_options("port", &options);
        assert_eq!(form.fields[0].items[0].fields[0].choice.as_deref(), Some("/dev/ttyUSB0"));
        assert!(form.add_item("radios"));
        assert_eq!(form.fields[0].items[1].fields[0].spec.options.len(), 1, "a new copy has them too");

        for bad in ["https://example.org/ports", "/v1/integrations/../grants", "/v1/devices", "/v1/integrations/x?y=1"] {
            let s = spec(json!({ "key": "p", "label": "P", "kind": "select", "options_from": bad }));
            assert_eq!(s.options_route(), None, "{bad}");
        }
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
            entry(json!({ "id": "weather", "name": "Weather", "category": "sensors", "summary": "Forecast for your location." })),
            entry(json!({ "id": "lifx", "name": "LIFX", "category": "lights", "summary": "Wi-Fi bulbs." })),
            entry(json!({ "id": "hue", "name": "Philips Hue", "category": "lights", "summary": "Lights and sensors on a Hue bridge." })),
            entry(json!({ "id": "vacuum", "name": "Robot vacuums", "category": "other" })),
            entry(json!({ "id": "newthing", "name": "New thing", "category": "climate" })),
            entry(json!({ "id": "misc", "name": "Misc" })),
        ];
        let groups = grouped(&catalog, "");
        let heads: Vec<&str> = groups.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(heads, ["Lights and switches", "Climate", "Sensors", "Appliances", "Other"]);
        let lights: Vec<&str> = groups[0].1.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(lights, ["LIFX", "Philips Hue"]);

        let hits = grouped(&catalog, "HUE bridge");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1[0].id, "hue");
        assert_eq!(grouped(&catalog, "switches").iter().map(|(_, l)| l.len()).sum::<usize>(), 2);
        assert!(grouped(&catalog, "zzz").is_empty());
    }

    /// Every id the hub's catalog lists today, with the hub's own category.
    const HUB_CATALOG: &[(&str, &str)] = &[
        ("sun", "other"), ("ha_bridge", "hubs"), ("hue", "lights"), ("lutron", "lights"), ("insteon", "lights"),
        ("homekit", "hubs"), ("homekit_controller", "hubs"), ("http", "other"), ("mqtt", "hubs"),
        ("esphome", "sensors"), ("zwave", "hubs"), ("matter", "hubs"), ("aladdin", "security"),
        ("notify", "other"), ("presence", "sensors"), ("energy", "energy"), ("weather", "sensors"),
        ("shelly", "lights"), ("media", "media"), ("calendar", "other"), ("camera", "security"),
        ("voice", "other"), ("zigbee", "hubs"), ("sonos", "media"), ("tplink", "lights"), ("wled", "lights"),
        ("lifx", "lights"), ("appletv", "media"), ("cast", "media"), ("unifi", "security"), ("ble", "sensors"),
        ("tv", "media"), ("tuya", "lights"), ("frigate", "security"), ("solar", "energy"), ("ev", "energy"),
        ("irrigation", "other"), ("vacuum", "other"), ("ups", "energy"), ("alarm", "security"),
        ("adaptive_lighting", "lights"), ("powercalc", "energy"), ("scheduler", "other"),
        ("room_presence", "sensors"), ("nest", "climate"), ("sonoff", "lights"), ("meross", "lights"),
        ("govee", "lights"), ("bambu", "other"), ("hvac", "climate"), ("federation", "hubs"),
    ];

    #[test]
    fn every_integration_the_hub_lists_has_a_real_category() {
        assert_eq!(HUB_CATALOG.len(), 51);
        let mut used = std::collections::BTreeSet::new();
        for (id, hub_category) in HUB_CATALOG {
            let e = entry(json!({ "id": id, "name": id, "category": hub_category }));
            let category = category_of(&e);
            assert_ne!(category, "other", "{id} sits in the catch-all");
            assert!(CATEGORIES.iter().any(|(c, _)| *c == category), "{id}: {category}");
            used.insert(category);
        }
        assert_eq!(used.len(), CATEGORIES.len(), "every heading has at least one integration");
        // Sensors now holds what senses, not every hub category the hub calls "other".
        let sensors: Vec<&str> = HUB_CATALOG
            .iter()
            .filter(|(id, c)| category_of(&entry(json!({ "id": id, "name": id, "category": c }))) == "sensors")
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(sensors, ["esphome", "presence", "weather", "ble", "room_presence"]);
    }
}
