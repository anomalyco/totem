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
    /// A saved secret: the person chose Replace, so the input for a new one shows.
    pub replacing: bool,
    /// A saved secret: the person chose Forget, so the hub is asked to drop it on save.
    pub clear_saved: bool,
    /// Group fields: one form per item.
    pub items: Vec<Form>,
    /// Select fields: `true` while the hub is asked again for what it sees (serial ports).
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
            replacing: false,
            clear_saved: false,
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
                // A required group starts with one empty item; an optional one with none.
                while field.items.len() < field.min_items() && field.can_add() {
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

    /// How a secret field shows: nothing saved (an input), saved (with Replace and Forget),
    /// being replaced, or to be forgotten on save.
    pub fn secret(&self) -> SecretView {
        match (self.secret_saved, self.clear_saved, self.replacing) {
            (false, _, _) => SecretView::Empty,
            (true, true, _) => SecretView::Forgotten,
            (true, false, true) => SecretView::Replacing,
            (true, false, false) => SecretView::Saved,
        }
    }

    /// A saved secret the integration can do without: the hub asks again for a required one,
    /// so that one is replaced, never just forgotten.
    pub fn can_forget(&self) -> bool {
        self.spec.kind == FieldKind::Secret && self.secret_saved && !self.spec.required
    }

    /// The selected option, if any.
    pub fn chosen(&self) -> Option<&SelectOption> {
        let choice = self.choice.as_deref()?;
        self.spec.options.iter().find(|o| o.value == choice)
    }

    /// Group fields: fewest items the hub accepts (one when the group is required).
    pub fn min_items(&self) -> usize {
        usize::from(self.spec.required)
    }

    /// Group fields: `true` while another item may be added.
    pub fn can_add(&self) -> bool {
        self.spec.max_items.is_none_or(|m| self.items.len() < m as usize)
    }

    /// Group fields: `true` while an item may be removed.
    pub fn can_remove(&self) -> bool {
        self.items.len() > self.min_items()
    }

    /// Group fields: `true` when its items are told apart by a `name` sub-field.
    pub fn named_items(&self) -> bool {
        self.spec.fields.iter().any(|f| f.key == "name")
    }

    /// Reads the input as a JSON value; `Ok(None)` when it is empty and may be left out.
    /// A group checks each item; its items' problems are marked on their own fields.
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
                    item.refresh_saved_secrets();
                    match item.values() {
                        Some(values) => out.push(Value::Object(values)),
                        None => ok = false,
                    }
                }
                if !ok {
                    Err(None)
                } else if out.len() < self.min_items() {
                    Err(Some(TOO_FEW))
                } else {
                    // Sent even when empty, so a change can take the last item away.
                    Ok(Some(Value::Array(out)))
                }
            }
            // To be forgotten: nothing is sent for it, and the hub is asked to drop it.
            FieldKind::Secret if self.clear_saved && self.secret_saved => Ok(None),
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

/// Splits `devices.1.host`, the hub's name for a field inside a group's second item, into the
/// group key, the item and the rest.
fn split_path(path: &str) -> Option<(&str, usize, &str)> {
    let (head, rest) = path.split_once('.')?;
    let (index, tail) = rest.split_once('.')?;
    let index = index.parse().ok().filter(|_| index.bytes().all(|b| b.is_ascii_digit()))?;
    (!tail.is_empty()).then_some((head, index, tail))
}

/// Turns a device name into the lowercase word the hub names it by (`Porch light` becomes
/// `porch-light`), the same way the hub does: letters and digits kept and lowercased, every run
/// of anything else one dash, no dash at either end, at most 40 characters.
pub fn slug(name: &str) -> Option<String> {
    let mut out = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out: String = out.trim_end_matches('-').chars().take(40).collect();
    let out = out.trim_end_matches('-').to_owned();
    (!out.is_empty()).then_some(out)
}

/// `porch-light` as "Porch light": a name the hub keeps, read back for a person.
pub fn readable_name(kept: &str) -> String {
    let spaced = kept.trim().replace('-', " ");
    let mut chars = spaced.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// How a secret field shows on the change form (see [`FormField::secret`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretView {
    /// Nothing saved: an input.
    Empty,
    /// Saved: shown as saved, with Replace and Forget.
    Saved,
    /// Saved, and a new one is being typed.
    Replacing,
    /// Saved, and the hub is asked to forget it when the change is saved.
    Forgotten,
}

/// What the hub kept for one item of a group, read from its settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SavedItem {
    /// The id the hub keeps the device by (`porch-light`): sent back with the item, so a
    /// renamed device stays the same device. `None` from a hub that gives no ids.
    pub id: Option<String>,
    /// The item's name as the hub kept it; `None` for a group without names.
    pub name: Option<String>,
    /// Keys of the item's secrets that have a saved value.
    pub secrets: Vec<String>,
}

/// The inputs of one form, in the order the hub listed them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Form {
    pub fields: Vec<FormField>,
    /// A group item read back from the hub: which of its secrets the hub keeps. They stay kept
    /// while the item keeps its name; the hub drops them with a renamed item.
    pub saved: Option<SavedItem>,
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
            saved: None,
        }
    }

    /// The form for changing an integration that is already added: its current values, and
    /// every saved secret marked as kept. The hub names a secret inside a group by the item's
    /// name (`devices.porch-light.password`), or by its place for a group without names.
    pub fn for_change(entry: &CatalogEntry, settings: &IntegrationSettings) -> Self {
        let saved = |path: &str| settings.secrets.get(path).is_some_and(|s| s.saved);
        let mut form = Self::for_add(&entry.fields, &settings.values);
        for field in &mut form.fields {
            let key = field.spec.key.clone();
            match field.spec.kind {
                FieldKind::Secret => field.secret_saved = saved(&key),
                FieldKind::Group => {
                    let named = field.named_items();
                    let ids: Vec<Option<String>> = settings
                        .values
                        .get(&key)
                        .and_then(Value::as_array)
                        .map(|items| {
                            items.iter().map(|item| item.get("id").and_then(Value::as_str).map(str::to_owned)).collect()
                        })
                        .unwrap_or_default();
                    for (i, item) in field.items.iter_mut().enumerate() {
                        let id = named.then(|| ids.get(i).cloned().flatten()).flatten();
                        let name = named.then(|| item.text_of("name")).flatten();
                        // A hub that gives ids shows each name exactly as it was typed. An older
                        // one keeps `porch-light`, read back as "Porch light", which it turns into
                        // the same name.
                        if let Some(input) = name
                            .as_deref()
                            .filter(|_| id.is_none())
                            .and_then(|_| item.fields.iter_mut().find(|f| f.spec.key == "name"))
                            && slug(&input.text.text).as_deref() == Some(input.text.text.as_str())
                        {
                            input.text = TextEdit::new(readable_name(&input.text.text));
                        }
                        let label = id.clone().or_else(|| name.clone()).unwrap_or_else(|| i.to_string());
                        let secrets = item
                            .fields
                            .iter()
                            .filter(|f| f.spec.kind == FieldKind::Secret)
                            .map(|f| f.spec.key.clone())
                            .filter(|k| saved(&format!("{key}.{label}.{k}")))
                            .collect();
                        item.saved = Some(SavedItem { id, name, secrets });
                        item.refresh_saved_secrets();
                    }
                }
                _ => {}
            }
        }
        form
    }

    /// The trimmed text of one input, when it holds any.
    fn text_of(&self, key: &str) -> Option<String> {
        self.fields
            .iter()
            .find(|f| f.spec.key == key)
            .map(|f| f.text.text.trim().to_owned())
            .filter(|t| !t.is_empty())
    }

    /// A group item: its secrets stay saved while it is the same device. A device the hub
    /// gave an id is the same device under any name; from a hub that gives no ids, only while
    /// it keeps the name the hub knows.
    pub fn refresh_saved_secrets(&mut self) {
        let Some(saved) = &self.saved else {
            return;
        };
        let same_item = match (&saved.id, &saved.name) {
            (Some(_), _) | (None, None) => true,
            (None, Some(name)) => self.text_of("name").and_then(|n| slug(&n)).as_deref() == Some(name.as_str()),
        };
        let kept: Vec<String> = if same_item { saved.secrets.clone() } else { Vec::new() };
        for field in self.fields.iter_mut().filter(|f| f.spec.kind == FieldKind::Secret) {
            field.secret_saved = kept.contains(&field.spec.key);
            if !field.secret_saved {
                field.clear_saved = false;
                field.replacing = false;
            }
        }
    }

    /// Replace on a saved secret: the input for a new one shows. `false` when nothing is saved.
    pub fn replace_secret(&mut self, key: &str) -> bool {
        match self.field_mut(key) {
            Some(field) if field.spec.kind == FieldKind::Secret && field.secret_saved => {
                field.replacing = true;
                field.clear_saved = false;
                true
            }
            _ => false,
        }
    }

    /// Forget on a saved secret the integration can do without. `false` otherwise.
    pub fn forget_secret(&mut self, key: &str) -> bool {
        match self.field_mut(key) {
            Some(field) if field.can_forget() => {
                field.clear_saved = true;
                field.replacing = false;
                field.text.clear();
                field.error = None;
                true
            }
            _ => false,
        }
    }

    /// Keeps a saved secret after Replace or Forget: what was typed goes, the saved one stays.
    pub fn keep_secret(&mut self, key: &str) {
        if let Some(field) = self.field_mut(key).filter(|f| f.spec.kind == FieldKind::Secret) {
            field.clear_saved = false;
            field.replacing = false;
            field.text.clear();
            field.error = None;
        }
    }

    /// The saved secrets to forget, by the keys the hub's settings list them under: `password`,
    /// or `devices.porch-light.password` inside a group (the item's place for a group without
    /// names).
    pub fn clear_secrets(&self) -> Vec<String> {
        let forgotten = |field: &FormField| field.spec.kind == FieldKind::Secret && field.secret_saved && field.clear_saved;
        let mut keys = Vec::new();
        for field in &self.fields {
            if forgotten(field) {
                keys.push(field.spec.key.clone());
            }
            for (i, item) in field.items.iter().enumerate() {
                let Some(saved) = &item.saved else { continue };
                let label = saved.id.clone().or_else(|| saved.name.clone()).unwrap_or_else(|| i.to_string());
                keys.extend(
                    item.fields
                        .iter()
                        .filter(|sub| forgotten(sub))
                        .map(|sub| format!("{}.{label}.{}", field.spec.key, sub.spec.key)),
                );
            }
        }
        keys
    }

    /// After an edit: every group item checks again whether it still has the hub's name.
    pub fn refresh_all_saved_secrets(&mut self) {
        for field in &mut self.fields {
            for item in &mut field.items {
                item.refresh_saved_secrets();
            }
        }
    }

    /// The title of a group's item `index` (0-based) of `count`: its name once one is typed,
    /// else "Device", numbered when there are several.
    pub fn item_title(&self, index: usize, count: usize) -> String {
        match self.text_of("name") {
            Some(name) => name,
            None if count > 1 => format!("Device {}", index + 1),
            None => "Device".to_owned(),
        }
    }

    /// Checks every field and returns the values to send, or marks what is wrong.
    ///
    /// Empty optional inputs are left out, and so are secrets that were not retyped, so a change
    /// keeps the secret the hub already saved.
    pub fn values(&mut self) -> Option<Map<String, Value>> {
        let mut out = Map::new();
        let mut ok = true;
        let applies: Vec<bool> = self.fields.iter().map(|field| self.applies(field)).collect();
        for (field, applies) in self.fields.iter_mut().zip(applies) {
            // A field of another type is neither asked for nor sent.
            if !applies {
                field.error = None;
                continue;
            }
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
        // The id the hub keeps this device by goes back with it.
        if let Some(id) = self.saved.as_ref().and_then(|saved| saved.id.clone()) {
            out.insert("id".to_owned(), Value::String(id));
        }
        ok.then_some(out)
    }

    /// Whether `field` belongs on this form now: always, unless it is for one type only and
    /// the select beside it (or, with nothing chosen, that select's first option) names
    /// another type.
    pub fn applies(&self, field: &FormField) -> bool {
        let Some(only) = &field.spec.only_when else {
            return true;
        };
        // A hidden select is omitted on submit. Use its default, not a choice made
        // for the previous type (for example MQTT before changing to an inverter).
        fn choice<'a>(fields: &'a [FormField], key: &str) -> Option<&'a str> {
            let index = fields.iter().position(|f| f.spec.key == key)?;
            let select = &fields[index];
            let shown = select.spec.only_when.as_ref().is_none_or(|parent| {
                choice(&fields[..index], &parent.field) == Some(parent.value.as_str())
            });
            select.choice.as_deref().filter(|_| shown)
                .or_else(|| select.spec.options.first().map(|o| o.value.as_str()))
        }
        choice(&self.fields, &only.field) == Some(only.value.as_str())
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

    /// Marks every select with nothing to choose (inside groups too) as being asked again.
    pub fn empty_selects_loading(&mut self) {
        for field in &mut self.fields {
            if field.spec.kind == FieldKind::Select && field.spec.options.is_empty() {
                field.options_loading = true;
            }
            for item in &mut field.items {
                item.empty_selects_loading();
            }
        }
    }

    /// Puts a fresh catalog's options on every select (inside groups too, and on the items a
    /// group adds later): the serial ports the hub sees now, say. A choice that is gone is
    /// cleared; a required select with nothing chosen takes the first option.
    pub fn refresh_options(&mut self, specs: &[FieldSpec]) {
        for field in &mut self.fields {
            let Some(spec) = specs.iter().find(|s| s.key == field.spec.key && s.kind == field.spec.kind) else {
                field.options_loading = false;
                continue;
            };
            field.options_loading = false;
            match field.spec.kind {
                FieldKind::Select => {
                    let options = &spec.options;
                    field.spec.options.clone_from(options);
                    if field.choice.as_ref().is_some_and(|c| !options.iter().any(|o| o.value == *c)) {
                        field.choice = None;
                    }
                    if field.choice.is_none() && field.spec.required {
                        field.choice = options.first().map(|o| o.value.clone());
                    }
                }
                FieldKind::Group => {
                    field.spec.fields.clone_from(&spec.fields);
                    for item in &mut field.items {
                        item.refresh_options(&spec.fields);
                    }
                }
                _ => {}
            }
        }
    }

    /// `true` when a select on the form (inside groups too) has nothing to choose.
    pub fn has_empty_select(&self) -> bool {
        self.fields.iter().any(|f| {
            (f.spec.kind == FieldKind::Select && f.spec.options.is_empty())
                || f.items.iter().any(Form::has_empty_select)
        })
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
        | "meross" | "govee" | "wiz" | "adaptive_lighting" => "lights",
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

    /// Shelly's group exactly as the hub's catalog lists it.
    fn shelly_devices() -> Value {
        json!({ "key": "devices", "label": "Devices", "kind": "group", "required": true,
            "help": "One entry per Shelly device.", "default": null,
            "fields": [
                { "key": "name", "label": "Name", "kind": "text", "required": true, "default": null },
                { "key": "host", "label": "Address", "kind": "host", "required": true, "default": null },
                { "key": "family", "label": "Type", "kind": "select", "required": true, "default": "switch",
                  "options": [{ "value": "switch", "label": "Switch or plug" }, { "value": "light", "label": "Dimmer" },
                              { "value": "cover", "label": "Shutter or blind" }] },
                { "key": "password", "label": "Password", "kind": "secret", "required": false, "default": null }
            ],
            "max_items": 2, "add_label": "Add another device" })
    }

    #[test]
    fn a_group_keeps_the_hubs_limit_and_names_its_errors_by_item() {
        let mut form = Form::for_add(&[spec(shelly_devices())], &Map::new());
        assert_eq!(form.fields[0].items.len(), 1, "a required group starts with one item");
        assert_eq!(form.fields[0].items[0].fields[2].choice.as_deref(), Some("switch"), "the hub's default");
        assert!(!form.remove_item("devices", 0), "never fewer than one");
        assert!(form.add_item("devices"));
        assert!(!form.add_item("devices"), "never more than max_items");
        assert!(form.values().is_none(), "empty required names and addresses");
        assert_eq!(form.fields[0].items[1].fields[1].error.as_deref(), Some(REQUIRED));
        assert_eq!(form.fields[0].error, None, "the item says what is wrong, not the group");
        assert!(form.set_error("devices.1.host", "y"));
        assert_eq!(form.fields[0].items[1].fields[1].error.as_deref(), Some("y"));
        assert!(!form.set_error("devices.5.host", "z"));
        assert!(!form.set_error("devices.x.host", "z"));
        assert_eq!(form.fields[0].items[0].item_title(0, 2), "Device 1");
        form.field_mut("devices.0.name").unwrap().text = TextEdit::new("Kitchen");
        assert_eq!(form.fields[0].items[0].item_title(0, 2), "Kitchen");
    }

    #[test]
    fn an_optional_group_starts_empty_and_can_be_emptied() {
        let lights = spec(json!({ "key": "lights", "label": "Bulbs to ask directly", "kind": "group",
            "required": false, "fields": [{ "key": "host", "label": "Address", "kind": "host", "required": true }],
            "max_items": 32, "add_label": "Add another device" }));
        let mut form = Form::for_add(std::slice::from_ref(&lights), &Map::new());
        assert!(form.fields[0].items.is_empty());
        assert_eq!(Value::Object(form.values().unwrap()), json!({ "lights": [] }));
        assert!(form.add_item("lights"));
        assert!(form.remove_item("lights", 0), "an optional group may be emptied again");
    }

    #[test]
    fn saved_secrets_in_a_group_are_found_by_the_items_id_and_stay_through_a_rename() {
        let entry = entry(json!({ "id": "shelly", "name": "Shelly", "fields": [shelly_devices()] }));
        // The settings exactly as the hub answers them: each device's name as typed, and the
        // id it is kept by.
        let settings: IntegrationSettings = serde_json::from_value(json!({
            "id": "shelly", "source": "app", "enabled": true,
            "values": { "devices": [
                { "family": "switch", "host": "192.0.2.40", "name": "Kitchen", "id": "kitchen" },
                { "family": "light", "host": "192.0.2.41", "name": "Café porch", "id": "porch-light" } ] },
            "secrets": { "devices.kitchen.password": { "saved": false },
                         "devices.porch-light.password": { "saved": true } }
        })).unwrap();
        let mut change = Form::for_change(&entry, &settings);
        let items = &change.fields[0].items;
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].fields[0].text.text, "Café porch", "the name as typed");
        assert!(!items[0].fields[3].secret_saved);
        assert!(items[1].fields[3].secret_saved);
        assert_eq!(
            Value::Object(change.values().unwrap()),
            json!({ "devices": [
                { "name": "Kitchen", "host": "192.0.2.40", "family": "switch", "id": "kitchen" },
                { "name": "Café porch", "host": "192.0.2.41", "family": "light", "id": "porch-light" } ] }),
            "a kept password is not sent, and each device goes back with its id"
        );
        change.field_mut("devices.1.name").unwrap().text = TextEdit::new("Back porch");
        change.refresh_all_saved_secrets();
        assert!(change.fields[0].items[1].fields[3].secret_saved, "a renamed device keeps its password");
        assert_eq!(change.values().unwrap()["devices"][1]["id"], json!("porch-light"), "and its id");
        change.fields[0].items[1].fields[3].clear_saved = true;
        assert_eq!(change.clear_secrets(), ["devices.porch-light.password"]);
    }

    #[test]
    fn switching_from_an_mqtt_meter_to_an_inverter_restores_address_and_port() {
        let solar = crate::manage::samples::catalog().into_iter().find(|e| e.id == "solar").unwrap();
        let meter = json!({"name":"Unit","dialect":"dsmr","transport":"mqtt","topic":"meter/Raw"});
        let mut item = Form::for_add(&solar.fields[0].fields, meter.as_object().unwrap());
        assert_eq!(item.values().unwrap(), *meter.as_object().unwrap());
        item.field_mut("dialect").unwrap().choice = Some("sunspec".into());
        item.field_mut("host").unwrap().text = TextEdit::new("192.0.2.60");
        item.field_mut("port").unwrap().text = TextEdit::new("1502");
        let values = item.values().unwrap();
        assert_eq!(values["host"], "192.0.2.60");
        assert_eq!(values["port"].as_f64(), Some(1502.0));
        assert!(!values.contains_key("topic"));
    }

    #[test]
    fn a_field_of_another_type_is_hidden_not_required_and_not_sent() {
        let devices = json!({ "key": "devices", "label": "Devices", "kind": "group", "required": true,
            "fields": [
                { "key": "name", "label": "Name", "kind": "text", "required": true },
                { "key": "host", "label": "Address", "kind": "host", "required": true },
                { "key": "backend", "label": "Type", "kind": "select", "required": true,
                  "options": [{ "value": "frigate", "label": "Frigate" }, { "value": "reolink", "label": "Reolink camera" }] },
                { "key": "token", "label": "Access token", "kind": "secret", "required": false,
                  "only_when": { "field": "backend", "value": "frigate" } },
                { "key": "password", "label": "Password", "kind": "secret", "required": true,
                  "only_when": { "field": "backend", "value": "reolink" } } ] });
        let mut form = Form::for_add(&[spec(devices)], &Map::new());
        let item = &form.fields[0].items[0];
        let shown = |item: &Form| item.fields.iter().filter(|f| item.applies(f)).map(|f| f.spec.key.clone()).collect::<Vec<_>>();
        assert_eq!(shown(item), ["name", "host", "backend", "token"], "a Frigate source asks for no password");
        form.field_mut("devices.0.name").unwrap().text = TextEdit::new("NVR");
        form.field_mut("devices.0.host").unwrap().text = TextEdit::new("192.0.2.60");
        let values = form.values().expect("a Frigate source needs no Reolink password");
        assert_eq!(values["devices"], json!([{ "name": "NVR", "host": "192.0.2.60", "backend": "frigate" }]));
        // Switched to a Reolink camera: the password shows and is required; a token typed for
        // the other type is not sent.
        form.field_mut("devices.0.token").unwrap().text = TextEdit::new("t0k3n");
        form.field_mut("devices.0.backend").unwrap().choice = Some("reolink".to_owned());
        assert_eq!(shown(&form.fields[0].items[0]), ["name", "host", "backend", "password"]);
        assert!(form.values().is_none());
        assert_eq!(form.fields[0].items[0].fields[4].error.as_deref(), Some(REQUIRED));
        form.field_mut("devices.0.password").unwrap().text = TextEdit::new("pw");
        assert_eq!(
            form.values().unwrap()["devices"],
            json!([{ "name": "NVR", "host": "192.0.2.60", "backend": "reolink", "password": "pw" }])
        );
    }

    #[test]
    fn a_name_the_hub_keeps_as_typed_comes_back_as_typed() {
        // Helpers keeps a switch's name exactly as it was typed. Reading it back as if it were
        // a slug made "Jean-Luc's lamp" "Jean Luc's lamp", and saving the form renamed it.
        let switches = json!({ "key": "switches", "label": "Switches", "kind": "group", "required": false,
            "default": null, "fields": [{ "key": "name", "label": "Name", "kind": "text", "required": true, "default": null }] });
        let entry = entry(json!({ "id": "helpers", "name": "Helpers", "fields": [switches] }));
        let settings: IntegrationSettings = serde_json::from_value(json!({
            "id": "helpers", "source": "app", "enabled": true,
            "values": { "switches": [{ "name": "Jean-Luc's lamp" }, { "name": "客厅灯" }, { "name": "porch-light" }] },
            "secrets": {}
        })).unwrap();
        let change = Form::for_change(&entry, &settings);
        let names: Vec<&str> = change.fields[0].items.iter().map(|i| i.fields[0].text.text.as_str()).collect();
        assert_eq!(names, ["Jean-Luc's lamp", "客厅灯", "Porch light"]);
    }

    #[test]
    fn names_become_the_hubs_lowercase_words() {
        assert_eq!(slug("Porch light").as_deref(), Some("porch-light"));
        assert_eq!(slug("  Kitchen relay #2 ").as_deref(), Some("kitchen-relay-2"));
        assert_eq!(slug("Café").as_deref(), Some("caf"));
        assert_eq!(slug("--"), None);
        assert_eq!(slug(&"a".repeat(50)).map(|s| s.len()), Some(40));
        assert_eq!(slug(&readable_name("porch-light")).as_deref(), Some("porch-light"));
    }

    #[test]
    fn a_fresh_catalog_refreshes_a_select_of_serial_ports() {
        let insteon = spec(json!({ "key": "serial_port", "label": "Modem", "kind": "select", "required": true,
            "help": "The serial port the Insteon modem is plugged into.", "default": null, "options": [] }));
        let mut form = Form::for_add(std::slice::from_ref(&insteon), &Map::new());
        assert!(form.has_empty_select());
        assert_eq!(form.values(), None, "a port must be chosen");
        form.empty_selects_loading();
        assert!(form.fields[0].options_loading);
        let plugged = spec(json!({ "key": "serial_port", "label": "Modem", "kind": "select", "required": true,
            "options": [{ "value": "/dev/ttyUSB0", "label": "/dev/ttyUSB0" }, { "value": "", "label": "No value" }] }));
        form.refresh_options(std::slice::from_ref(&plugged));
        assert!(!form.fields[0].options_loading);
        assert_eq!(form.fields[0].spec.options.len(), 1, "an option without a value is dropped");
        assert_eq!(form.fields[0].choice.as_deref(), Some("/dev/ttyUSB0"));
        form.refresh_options(std::slice::from_ref(&insteon));
        assert_eq!(form.fields[0].choice, None, "an unplugged port is no longer chosen");

        let mut group = Form::for_add(&[spec(shelly_devices())], &Map::new());
        let mut fewer = shelly_devices();
        fewer["fields"][2]["options"] = json!([{ "value": "cover", "label": "Shutter or blind" }]);
        group.refresh_options(&[spec(fewer)]);
        assert_eq!(group.fields[0].items[0].fields[2].choice.as_deref(), Some("cover"));
        assert!(group.add_item("devices"));
        assert_eq!(group.fields[0].items[1].fields[2].spec.options.len(), 1, "a new item has them too");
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
        ("govee", "lights"), ("wiz", "lights"), ("bambu", "other"), ("hvac", "climate"),
        ("federation", "hubs"),
    ];

    #[test]
    fn every_integration_the_hub_lists_has_a_real_category() {
        assert_eq!(HUB_CATALOG.len(), 52);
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
