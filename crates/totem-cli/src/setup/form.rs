//! Pure helpers for `totem integrations`: finding an integration in the hub's catalog,
//! turning `--set KEY=VALUE` words into the values its form takes, and the words shown for
//! each part of the catalog.
//!
//! Group items are numbered from 1 on the command line (`devices.1.host` is the first device)
//! and from 0 on the wire; [`cli_field`] turns the hub's names back into the command line's.

use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

use totem_protocol::{AddMethod, CatalogEntry, FieldKind, FormField, SecretState};

use crate::home::find;
use crate::problem::Problem;

/// Form values keyed by field key.
pub type Values = Map<String, Value>;

/// How the person adds an integration, in the words the docs use.
pub fn how_added(add: AddMethod) -> &'static str {
    match add {
        AddMethod::Form => "Form",
        AddMethod::Pairing => "Button press",
        AddMethod::ConfigFile => "Config file",
    }
}

/// The app's title for a catalog category.
pub fn category_label(category: &str) -> &str {
    match category {
        "lights" => "Lights",
        "hubs" => "Bridges and hubs",
        "climate" => "Climate",
        "energy" => "Energy",
        "security" => "Security",
        "sensors" => "Sensors",
        "media" => "Media",
        "other" => "Other",
        other => other,
    }
}

/// The catalog entries whose name, id, category or summary hold every word.
pub fn search<'a>(catalog: &'a [CatalogEntry], words: &[String]) -> Vec<&'a CatalogEntry> {
    // The words name one integration exactly, by id or by name: that one, not every integration
    // whose description mentions it.
    let query = find::normalize(&words.join(" "));
    let exact: Vec<&CatalogEntry> = catalog
        .iter()
        .filter(|entry| find::normalize(&entry.id) == query || find::normalize(&entry.name) == query)
        .collect();
    if !exact.is_empty() {
        return exact;
    }
    let wanted: Vec<String> = words
        .iter()
        .flat_map(|w| find::normalize(w).split(' ').map(str::to_owned).collect::<Vec<_>>())
        .filter(|w| !w.is_empty())
        .collect();
    catalog
        .iter()
        .filter(|entry| {
            let text = find::normalize(&format!(
                "{} {} {} {}",
                entry.name,
                entry.id,
                category_label(&entry.category),
                entry.summary
            ));
            wanted.iter().all(|word| text.split(' ').any(|t| t.starts_with(word.as_str())))
        })
        .collect()
}

/// The one integration `words` names, by id or by name, in any case.
pub fn find_entry<'a>(catalog: &'a [CatalogEntry], words: &[String]) -> Result<&'a CatalogEntry, Problem> {
    let query = words.join(" ");
    let wanted = find::normalize(&query);
    if wanted.is_empty() {
        return Err(Problem::usage(
            "empty_name",
            "Give the integration's name, like WLED. Run `totem integrations available` to see them all.",
        ));
    }
    let exact: Vec<&CatalogEntry> = catalog
        .iter()
        .filter(|e| find::normalize(&e.id) == wanted || find::normalize(&e.name) == wanted || e.id == query)
        .collect();
    if let [one] = exact.as_slice() {
        return Ok(one);
    }
    let close = search(catalog, words);
    match close.as_slice() {
        [one] => Ok(one),
        [] => Err(Problem::not_found(
            "unknown_integration",
            format!(
                "No integration is called \"{query}\". Run `totem integrations available` to see \
                 what this hub can add."
            ),
        )),
        many => {
            let names: Vec<String> = many.iter().take(6).map(|e| format!("{} ({})", e.name, e.id)).collect();
            Err(Problem::usage(
                "ambiguous_integration",
                format!("\"{query}\" could be {}. Say which one by its id.", names.join(", ")),
            ))
        }
    }
}

/// One `KEY=VALUE` word.
pub fn assignment(raw: &str, flag: &str) -> Result<(String, String), Problem> {
    match raw.split_once('=') {
        Some((key, value)) if !key.trim().is_empty() => Ok((key.trim().to_owned(), value.to_owned())),
        _ => Err(Problem::usage(
            "invalid_argument",
            format!("{flag} takes KEY=VALUE, for example {flag} host=192.168.1.20. \"{raw}\" has no KEY=."),
        )),
    }
}

/// Where a setting goes: a field of the form, or a field of one item of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    Top(String),
    /// `group`, item number counted from 1, sub-field key.
    Item(String, usize, String),
}

impl Slot {
    /// Reads `host` or `devices.2.host`.
    pub fn parse(key: &str) -> Result<Self, Problem> {
        let parts: Vec<&str> = key.split('.').collect();
        match parts.as_slice() {
            [one] => Ok(Self::Top((*one).to_owned())),
            [group, number, sub] => match number.parse::<usize>() {
                Ok(n) if n >= 1 => Ok(Self::Item((*group).to_owned(), n, (*sub).to_owned())),
                _ => Err(Problem::usage(
                    "invalid_argument",
                    format!("In {key}, {number} is not a device number. Count devices from 1, like {group}.1.{sub}."),
                )),
            },
            _ => Err(Problem::usage(
                "invalid_argument",
                format!("{key} is not a setting name. Use a name like host, or devices.1.host for the first device of a list."),
            )),
        }
    }

    /// How the command line writes it.
    pub fn shown(&self) -> String {
        match self {
            Self::Top(key) => key.clone(),
            Self::Item(group, n, sub) => format!("{group}.{n}.{sub}"),
        }
    }
}

/// `host (Bridge address)` lines for an error.
fn field_list(fields: &[FormField], prefix: &str) -> String {
    fields
        .iter()
        .map(|f| match f.kind {
            FieldKind::Group => format!("{prefix}{}.N.<{}>", f.key, sub_keys(f)),
            _ => format!("{prefix}{} ({})", f.key, f.label),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn sub_keys(group: &FormField) -> String {
    group
        .fields
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|f| f.key.as_str())
        .collect::<Vec<_>>()
        .join("|")
}

/// The form field a slot names.
pub fn field_for<'a>(entry: &'a CatalogEntry, slot: &Slot) -> Result<&'a FormField, Problem> {
    let unknown = |what: String| {
        let list = if entry.fields.is_empty() {
            format!("{} has no settings.", entry.name)
        } else {
            format!("Its settings are: {}.", field_list(&entry.fields, ""))
        };
        Problem::usage("unknown_setting", format!("{what} {list}"))
    };
    match slot {
        Slot::Top(key) => {
            let field = entry
                .fields
                .iter()
                .find(|f| &f.key == key)
                .ok_or_else(|| unknown(format!("{} has no setting called {key}.", entry.name)))?;
            if field.kind == FieldKind::Group {
                return Err(Problem::usage(
                    "invalid_argument",
                    format!(
                        "{key} is a list of devices. Set each device's settings by number, like \
                         {key}.1.<{}>.",
                        sub_keys(field)
                    ),
                ));
            }
            Ok(field)
        }
        Slot::Item(group, _, sub) => {
            let field = entry
                .fields
                .iter()
                .find(|f| &f.key == group && f.kind == FieldKind::Group)
                .ok_or_else(|| unknown(format!("{} has no list called {group}.", entry.name)))?;
            if let Some(max) = field.max_items {
                if let Slot::Item(_, n, _) = slot {
                    if *n > max as usize {
                        return Err(Problem::usage(
                            "invalid_argument",
                            format!("{} takes at most {max} in {group}.", entry.name),
                        ));
                    }
                }
            }
            field
                .fields
                .as_deref()
                .unwrap_or_default()
                .iter()
                .find(|f| &f.key == sub)
                .ok_or_else(|| {
                    Problem::usage(
                        "unknown_setting",
                        format!(
                            "Each item of {group} has no setting called {sub}. Its settings are: {}.",
                            field_list(field.fields.as_deref().unwrap_or_default(), "")
                        ),
                    )
                })
        }
    }
}

/// A command-line word as the JSON value a field takes.
pub fn typed_value(field: &FormField, slot: &Slot, raw: &str) -> Result<Value, Problem> {
    let shown = slot.shown();
    match field.kind {
        FieldKind::Number => {
            let number: f64 = raw.trim().parse().map_err(|_| {
                Problem::usage("invalid_value", format!("{shown} takes a number, like {shown}=52.37. \"{raw}\" is not one."))
            })?;
            if !number.is_finite() {
                return Err(Problem::usage("invalid_value", format!("{shown} takes a number.")));
            }
            if number.fract() == 0.0 && number.abs() < 9.0e15 {
                Ok(Value::Number(Number::from(number as i64)))
            } else {
                Ok(Number::from_f64(number).map(Value::Number).unwrap_or(Value::Null))
            }
        }
        FieldKind::Toggle => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Ok(Value::Bool(true)),
            "false" | "no" | "off" | "0" => Ok(Value::Bool(false)),
            _ => Err(Problem::usage("invalid_value", format!("{shown} is on or off: use {shown}=on or {shown}=off."))),
        },
        FieldKind::Select => {
            let options = field.options.as_deref().unwrap_or_default();
            if options.is_empty() {
                return Ok(Value::String(raw.to_owned()));
            }
            let wanted = find::normalize(raw);
            options
                .iter()
                .find(|o| o.value == raw || find::normalize(&o.value) == wanted || find::normalize(&o.label) == wanted)
                .map(|o| Value::String(o.value.clone()))
                .ok_or_else(|| {
                    let list: Vec<&str> = options.iter().map(|o| o.value.as_str()).collect();
                    Problem::usage("invalid_value", format!("{shown} is one of: {}.", list.join(", ")))
                })
        }
        FieldKind::Secret => Err(secret_on_command_line(&shown)),
        FieldKind::Group => Err(Problem::usage("invalid_argument", format!("{shown} is a list of devices."))),
        FieldKind::Text | FieldKind::Host => Ok(Value::String(raw.to_owned())),
    }
}

/// Why a password is refused on the command line, and the three ways to give it.
pub fn secret_on_command_line(shown: &str) -> Problem {
    Problem::usage(
        "secret_on_command_line",
        format!(
            "{shown} is a password or key, so totem does not take it with --set, where it would \
             stay in your shell history. Use --secret-env {shown}=VARIABLE to read it from an \
             environment variable, --secret-stdin {shown} to read it from standard input, or \
             leave it out to be asked."
        ),
    )
}

/// Puts `value` in its slot. A group item that does not exist yet is added; numbers must not
/// skip one.
pub fn place(values: &mut Values, slot: &Slot, value: Value) -> Result<(), Problem> {
    match slot {
        Slot::Top(key) => {
            values.insert(key.clone(), value);
            Ok(())
        }
        Slot::Item(group, n, sub) => {
            let list = values
                .entry(group.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            if !list.is_array() {
                *list = Value::Array(Vec::new());
            }
            let items = list.as_array_mut().expect("made an array above");
            let index = n - 1;
            if index > items.len() {
                return Err(Problem::usage(
                    "invalid_argument",
                    format!(
                        "{} is set but {group}.{}.<setting> is not. Number devices 1, 2, 3 without a gap.",
                        slot.shown(),
                        items.len() + 1
                    ),
                ));
            }
            if index == items.len() {
                items.push(Value::Object(Map::new()));
            }
            if let Value::Object(item) = &mut items[index] {
                item.insert(sub.clone(), value);
            }
            Ok(())
        }
    }
}

/// Applies every `--set` word to `values`.
pub fn apply_settings(entry: &CatalogEntry, values: &mut Values, sets: &[String]) -> Result<(), Problem> {
    for raw in sets {
        let (key, text) = assignment(raw, "--set")?;
        let slot = Slot::parse(&key)?;
        let field = field_for(entry, &slot)?;
        let value = typed_value(field, &slot, &text)?;
        place(values, &slot, value)?;
    }
    Ok(())
}

/// Where `--remove LIST.DEVICE` points in the saved list `saved`: the list, and the device's
/// place counted from 0. The device is named by its number as `settings` shows it, or by its
/// name in the list. [`removal_shown`] also takes the name the device list shows for it.
pub fn removal(entry: &CatalogEntry, saved: &Values, raw: &str) -> Result<(String, usize), Problem> {
    let Some((list, device)) = raw.split_once('.').filter(|(list, device)| !list.is_empty() && !device.is_empty()) else {
        return Err(Problem::usage(
            "invalid_argument",
            format!("--remove takes LIST.DEVICE, like devices.Kitchen or devices.2. \"{raw}\" is not that."),
        ));
    };
    if !entry.fields.iter().any(|f| f.key == list && f.kind == FieldKind::Group) {
        return Err(Problem::usage(
            "unknown_setting",
            format!("{} has no list called {list}.", entry.name),
        ));
    }
    let items = saved.get(list).and_then(Value::as_array).cloned().unwrap_or_default();
    let index = match device.parse::<usize>() {
        Ok(n) => (1..=items.len()).contains(&n).then(|| n - 1),
        Err(_) => named_item(&items, list, device)?,
    };
    index.map(|index| (list.to_owned(), index)).ok_or_else(|| {
        Problem::usage(
            "unknown_device",
            format!(
                "{} has no device \"{device}\" in {list}. Run totem integrations settings {} to see them.",
                entry.name, entry.id
            ),
        )
    })
}

/// [`removal`], also taking the name the hub shows for a device the person renamed there:
/// `--remove switches.Second` removes the switch shown as Second, whatever the integration's
/// own list calls it. The integration's own names are tried first.
pub fn removal_shown(
    entry: &CatalogEntry,
    saved: &Values,
    raw: &str,
    devices: &[totem_protocol::Device],
) -> Result<(String, usize), Problem> {
    let first = removal(entry, saved, raw);
    let Err(problem) = &first else {
        return first;
    };
    if problem.code != "unknown_device" {
        return first;
    }
    let Some((list, device)) = raw.split_once('.') else {
        return first;
    };
    let own: Vec<totem_protocol::Device> =
        devices.iter().filter(|d| d.integration == entry.id).cloned().collect();
    match find::find_device(&own, device) {
        find::Found::One(found) if !found.own_name.trim().is_empty() => {
            removal(entry, saved, &format!("{list}.{}", found.own_name))
        }
        _ => first,
    }
}

/// The place of the device of `items` called `device`, by the rule every lookup follows: a name
/// in either Unicode form and any case, then an id, and only then the name without accents
/// while one device fits. Several that fit are never guessed at.
fn named_item(items: &[Value], list: &str, device: &str) -> Result<Option<usize>, Problem> {
    let text = |item: &Value, key: &str| item.get(key).and_then(Value::as_str).map(str::to_owned);
    let fits = |key: &str, form: fn(&str) -> String| -> Vec<usize> {
        let wanted = form(device);
        items
            .iter()
            .enumerate()
            .filter(|(_, item)| text(item, key).is_some_and(|value| form(&value) == wanted))
            .map(|(index, _)| index)
            .collect()
    };
    for found in [fits("name", find::normalize), fits(ITEM_ID, find::normalize), fits("name", find::loose)] {
        match found.as_slice() {
            [] => continue,
            [one] => return Ok(Some(*one)),
            several => {
                let names: Vec<String> = several
                    .iter()
                    .map(|index| format!("{} ({})", text(&items[*index], "name").unwrap_or_default(), index + 1))
                    .collect();
                return Err(Problem::usage(
                    "ambiguous_device",
                    format!(
                        "\"{device}\" could be {}. Say which one by its number, for example --remove {list}.{}.",
                        names.join(", "),
                        several[0] + 1
                    ),
                ));
            }
        }
    }
    Ok(None)
}

/// Takes the devices `removals` names out of their lists.
pub fn remove_items(values: &mut Values, removals: &[(String, usize)]) {
    let mut sorted = removals.to_vec();
    sorted.sort_by_key(|(list, index)| (std::cmp::Reverse(*index), list.clone()));
    sorted.dedup();
    for (list, index) in sorted {
        if let Some(Value::Array(items)) = values.get_mut(&list) {
            if index < items.len() {
                items.remove(index);
            }
        }
    }
}

/// `--add LIST.KEY=VALUE` words as `--set` words for one new device at the end of each list,
/// and the number each list's new device gets.
pub fn additions(values: &Values, adds: &[String]) -> Result<(Vec<String>, BTreeMap<String, usize>), Problem> {
    let mut numbers: BTreeMap<String, usize> = BTreeMap::new();
    let mut sets = Vec::new();
    for raw in adds {
        let (key, value) = assignment(raw, "--add")?;
        let Some((list, sub)) = key.split_once('.').filter(|(list, sub)| !list.is_empty() && !sub.is_empty() && !sub.contains('.')) else {
            return Err(Problem::usage(
                "invalid_argument",
                format!("--add takes LIST.KEY=VALUE, like devices.name=Kitchen. \"{raw}\" is not that."),
            ));
        };
        let number = *numbers
            .entry(list.to_owned())
            .or_insert_with(|| values.get(list).and_then(Value::as_array).map_or(0, Vec::len) + 1);
        let set = format!("{list}.{number}.{sub}=");
        if sets.iter().any(|earlier: &String| earlier.starts_with(&set)) {
            return Err(Problem::usage(
                "invalid_argument",
                format!(
                    "--add {list}.{sub} is given twice. Every --add for {list} is a setting of one new device: \
                     add one device at a time."
                ),
            ));
        }
        sets.push(format!("{set}{value}"));
    }
    Ok((sets, numbers))
}

/// A password's key with `new` for the device `--add` makes (`devices.new.password`) numbered
/// as that device.
pub fn numbered_new(key: &str, numbers: &BTreeMap<String, usize>) -> Result<String, Problem> {
    match key.split('.').collect::<Vec<_>>().as_slice() {
        [list, "new", sub] => numbers
            .get(*list)
            .map(|number| format!("{list}.{number}.{sub}"))
            .ok_or_else(|| {
                Problem::usage(
                    "invalid_argument",
                    format!("{key} is for a device added with --add {list}.<setting>=VALUE, and none is added."),
                )
            }),
        _ => Ok(key.to_owned()),
    }
}

/// Puts a secret in its slot, after checking the slot is a secret field.
pub fn apply_secret(entry: &CatalogEntry, values: &mut Values, key: &str, secret: String) -> Result<(), Problem> {
    let slot = Slot::parse(key)?;
    let field = field_for(entry, &slot)?;
    if field.kind != FieldKind::Secret {
        return Err(Problem::usage(
            "invalid_argument",
            format!("{key} is not a password or key. Give it with --set {key}=VALUE."),
        ));
    }
    if secret.trim().is_empty() {
        return Err(Problem::usage("empty_secret", format!("The value given for {key} is empty.")));
    }
    place(values, &slot, Value::String(secret))
}

/// The key the hub keeps a saved password or key under, for `--clear`: the first device's
/// `devices.1.password` becomes `devices.porch.password`, after the name the device was saved
/// with; `devices.porch.password` and `password` are already that key. Only a password or key
/// can be cleared.
pub fn saved_secret_key(entry: &CatalogEntry, saved: &Values, key: &str) -> Result<String, Problem> {
    let parts: Vec<&str> = key.split('.').collect();
    let (slot, numbered) = match parts.as_slice() {
        [group, name, sub] if name.parse::<usize>().is_err() => {
            (Slot::Item((*group).to_owned(), 1, (*sub).to_owned()), false)
        }
        _ => (Slot::parse(key)?, true),
    };
    let field = field_for(entry, &slot)?;
    if field.kind != FieldKind::Secret {
        return Err(Problem::usage(
            "invalid_argument",
            format!("{key} is not a password or key, so there is nothing saved to clear."),
        ));
    }
    match (&slot, numbered) {
        (Slot::Item(group, n, sub), true) => saved
            .get(group)
            .and_then(Value::as_array)
            .and_then(|items| items.get(n - 1))
            // The hub keeps a device's secrets under its id; settings from before ids were
            // given name it by its name.
            .and_then(|item| item.get(ITEM_ID).or_else(|| item.get("name")))
            .and_then(Value::as_str)
            .map(|id| format!("{group}.{id}.{sub}"))
            .ok_or_else(|| {
                Problem::usage(
                    "invalid_argument",
                    format!("{} has no device {n} in {group}. Run totem integrations settings {} to see them.", entry.name, entry.id),
                )
            }),
        _ => Ok(key.to_owned()),
    }
}

/// Fills in each field's default where nothing was given: the form's own prefill.
pub fn fill_defaults(entry: &CatalogEntry, values: &mut Values) {
    for field in &entry.fields {
        if field.kind == FieldKind::Group {
            let subs = field.fields.as_deref().unwrap_or_default();
            if let Some(Value::Array(items)) = values.get_mut(&field.key) {
                for item in items.iter_mut() {
                    if let Value::Object(item) = item {
                        for sub in subs {
                            if let Some(default) = sub.default.clone().filter(|d| !d.is_null()) {
                                item.entry(sub.key.clone()).or_insert(default);
                            }
                        }
                    }
                }
            }
            continue;
        }
        if let Some(default) = field.default.clone().filter(|d| !d.is_null()) {
            values.entry(field.key.clone()).or_insert(default);
        }
    }
}

/// A required field still missing from `values`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// As the command line writes it.
    pub key: String,
    pub label: String,
    pub help: String,
    pub secret: bool,
}

/// Whether `field` applies to `item`: always, unless it is only for one type and the item's
/// select (or, with nothing chosen, that select's first option) names another.
pub fn applies(field: &FormField, siblings: &[FormField], item: &Value) -> bool {
    let Some(only) = &field.only_when else {
        return true;
    };
    let chosen = item
        .get(&only.field)
        .and_then(Value::as_str)
        .filter(|chosen| !chosen.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            siblings
                .iter()
                .find(|sibling| sibling.key == only.field)
                .and_then(|select| select.options.as_ref()?.first().map(|option| option.value.clone()))
        });
    chosen.as_deref() == Some(only.value.as_str())
}

/// The required fields `values` lacks, group items included.
pub fn missing(entry: &CatalogEntry, values: &Values) -> Vec<Missing> {
    let mut out = Vec::new();
    let empty = |v: Option<&Value>| match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        _ => false,
    };
    for field in &entry.fields {
        if field.kind == FieldKind::Group {
            let subs = field.fields.as_deref().unwrap_or_default();
            match values.get(&field.key) {
                Some(Value::Array(items)) if !items.is_empty() => {
                    for (index, item) in items.iter().enumerate() {
                        for sub in subs.iter().filter(|s| s.required && applies(s, subs, item)) {
                            if empty(item.get(&sub.key)) {
                                out.push(Missing {
                                    key: format!("{}.{}.{}", field.key, index + 1, sub.key),
                                    label: sub.label.clone(),
                                    help: sub.help.clone(),
                                    secret: sub.kind == FieldKind::Secret,
                                });
                            }
                        }
                    }
                }
                _ if field.required => {
                    let filled = |s: &FormField| s.default.as_ref().is_some_and(|d| !d.is_null());
                    let fresh = Value::Object(serde_json::Map::new());
                    for sub in subs
                        .iter()
                        .filter(|s| s.required && s.kind != FieldKind::Secret && !filled(s) && applies(s, subs, &fresh))
                    {
                        out.push(Missing {
                            key: format!("{}.1.{}", field.key, sub.key),
                            label: sub.label.clone(),
                            help: sub.help.clone(),
                            secret: false,
                        });
                    }
                }
                _ => {}
            }
            continue;
        }
        if field.required && empty(values.get(&field.key)) {
            out.push(Missing {
                key: field.key.clone(),
                label: field.label.clone(),
                help: field.help.clone(),
                secret: field.kind == FieldKind::Secret,
            });
        }
    }
    out
}

/// The hub names a group item's field `devices.0.host`; the command line counts from 1.
pub fn cli_field(field: &str) -> String {
    let parts: Vec<&str> = field.split('.').collect();
    match parts.as_slice() {
        [group, index, sub] => match index.parse::<usize>() {
            Ok(i) => format!("{group}.{}.{sub}", i + 1),
            Err(_) => field.to_owned(),
        },
        _ => field.to_owned(),
    }
}

/// A pairing step's message for the terminal: the app says "select Continue".
pub fn step_message(message: &str, next: &str) -> String {
    message.replace("select Continue", next)
}

/// One line per field, for `totem integrations available <name>`.
pub fn describe_fields(fields: &[FormField]) -> Vec<String> {
    let mut lines = Vec::new();
    for field in fields {
        let need = if field.required { "required" } else { "optional" };
        match field.kind {
            FieldKind::Group => {
                let most = field.max_items.map(|m| format!(", at most {m}")).unwrap_or_default();
                lines.push(format!("{}.N  {} ({need}{most}): {}", field.key, field.label, field.help));
                let subs = field.fields.as_deref().unwrap_or_default();
                for sub in subs.iter().filter(|sub| sub.only_when.is_none()) {
                    lines.push(format!("  {}.N.{}", field.key, describe_one(sub)));
                }
                // A field of one type only is listed under that type, so "required" is read
                // as required for that type.
                for select in subs.iter().filter(|sub| sub.kind == FieldKind::Select) {
                    for option in select.options.as_deref().unwrap_or_default() {
                        let own: Vec<&FormField> = subs
                            .iter()
                            .filter(|sub| {
                                sub.only_when
                                    .as_ref()
                                    .is_some_and(|only| only.field == select.key && only.value == option.value)
                            })
                            .collect();
                        if own.is_empty() {
                            continue;
                        }
                        lines.push(format!(
                            "  Only with {}.N.{}={} ({}):",
                            field.key, select.key, option.value, option.label
                        ));
                        for sub in own {
                            lines.push(format!("    {}.N.{}", field.key, describe_one(sub)));
                        }
                    }
                }
            }
            _ => lines.push(describe_one(field)),
        }
    }
    lines
}

fn describe_one(field: &FormField) -> String {
    let need = if field.required { "required" } else { "optional" };
    let kind = match field.kind {
        FieldKind::Secret => ", a secret: use --secret-env or --secret-stdin".to_owned(),
        FieldKind::Number => ", a number".to_owned(),
        FieldKind::Toggle => ", on or off".to_owned(),
        FieldKind::Select => {
            let options: Vec<&str> = field.options.as_deref().unwrap_or_default().iter().map(|o| o.value.as_str()).collect();
            if options.is_empty() {
                String::new()
            } else {
                format!(", one of {}", options.join(", "))
            }
        }
        _ => String::new(),
    };
    let default = field
        .default
        .as_ref()
        .filter(|d| !d.is_null())
        .map(|d| format!(", default {}", plain(d)))
        .unwrap_or_default();
    let help = if field.help.is_empty() { String::new() } else { format!(": {}", field.help) };
    format!("{}  {} ({need}{kind}{default}){help}", field.key, field.label)
}

/// A JSON value as plain words.
pub fn plain(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "on".to_owned(),
        Value::Bool(false) => "off".to_owned(),
        Value::Null => "No data".to_owned(),
        other => other.to_string(),
    }
}

/// The key a listed device's settings carry its id under: it says which saved device it is,
/// and is sent back unchanged, but is never a setting to show.
pub const ITEM_ID: &str = "id";

/// `key = value` lines for saved settings, groups numbered from 1.
pub fn settings_lines(values: &Values) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    for (key, value) in values {
        match value {
            Value::Array(items) if items.iter().all(Value::is_object) => {
                for (index, item) in items.iter().enumerate() {
                    if let Value::Object(item) = item {
                        for (sub, v) in item.iter().filter(|(sub, _)| sub.as_str() != ITEM_ID) {
                            lines.push((format!("{key}.{}.{sub}", index + 1), plain(v)));
                        }
                    }
                }
            }
            other => lines.push((key.clone(), plain(other))),
        }
    }
    lines
}

/// [`settings_lines`] with whether each password or key is saved, in order: a device's
/// secret is shown under its place in the list (`devices.1.password`) beside its other
/// settings, not under the id the hub keeps it by.
pub fn settings_lines_with_secrets(values: &Values, secrets: &BTreeMap<String, SecretState>) -> Vec<(String, String)> {
    let mut lines = settings_lines(values);
    for (key, state) in secrets {
        let shown = match key.splitn(3, '.').collect::<Vec<_>>().as_slice() {
            [group, id, sub] => values
                .get(*group)
                .and_then(Value::as_array)
                .and_then(|items| {
                    items.iter().position(|item| {
                        item.get(ITEM_ID).or_else(|| item.get("name")).and_then(Value::as_str) == Some(*id)
                    })
                })
                .map_or_else(|| cli_field(key), |index| format!("{group}.{}.{sub}", index + 1)),
            _ => key.clone(),
        };
        lines.push((shown, if state.saved { "Saved, not shown" } else { "Not saved" }.to_owned()));
    }
    // Each device's lines together, devices in list order.
    lines.sort_by_key(|line| line_order(&line.0));
    lines
}

/// Sorts `devices.10.host` after `devices.2.host`.
fn line_order(key: &str) -> (String, usize, String) {
    match key.splitn(3, '.').collect::<Vec<_>>().as_slice() {
        [group, index, sub] => (group.to_string(), index.parse().unwrap_or(usize::MAX), sub.to_string()),
        _ => (key.to_owned(), 0, String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use totem_protocol::{CatalogState, IntegrationConnection, OnlyWhen, SelectOption};

    fn field(key: &str, kind: FieldKind, required: bool) -> FormField {
        FormField {
            key: key.into(),
            label: key.to_uppercase(),
            kind,
            required,
            help: String::new(),
            default: None,
            options: None,
            fields: None,
            max_items: None,
            add_label: None,
            only_when: None,
        }
    }

    fn entry(id: &str, name: &str, fields: Vec<FormField>) -> CatalogEntry {
        CatalogEntry {
            id: id.into(),
            name: name.into(),
            category: "lights".into(),
            summary: format!("{name} on your network."),
            connection: IntegrationConnection::Local,
            add: AddMethod::Form,
            state: CatalogState::NotAdded,
            allowed: true,
            blocked_reason: None,
            fields,
            steps: Vec::new(),
        }
    }

    fn shelly() -> CatalogEntry {
        let mut devices = field("devices", FieldKind::Group, true);
        devices.fields = Some(vec![
            field("name", FieldKind::Text, true),
            field("host", FieldKind::Host, true),
            field("password", FieldKind::Secret, false),
        ]);
        devices.max_items = Some(5);
        entry("shelly", "Shelly", vec![devices])
    }

    fn mqtt() -> CatalogEntry {
        let mut port = field("port", FieldKind::Number, true);
        port.default = Some(json!(1883));
        let mut tls = field("tls", FieldKind::Toggle, false);
        tls.default = Some(json!(false));
        let mut family = field("family", FieldKind::Select, false);
        family.options = Some(vec![SelectOption { value: "switch".into(), label: "Switch".into() }]);
        entry(
            "mqtt",
            "MQTT",
            vec![
                field("host", FieldKind::Host, true),
                port,
                tls,
                family,
                field("password", FieldKind::Secret, false),
            ],
        )
    }

    #[test]
    fn an_integration_named_exactly_is_the_one_found_not_those_that_mention_it() {
        let esphome = entry("esphome", "ESPHome", Vec::new());
        let mut ble = entry("ble", "Bluetooth sensors", Vec::new());
        ble.summary = "Bluetooth sensors heard by the hub or an ESPHome proxy.".into();
        let mut ev = entry("ev", "EV chargers", Vec::new());
        ev.summary = "OpenEVSE chargers.".into();
        let mut calendar = entry("calendar", "Calendar", Vec::new());
        calendar.summary = "Events from a calendar.".into();
        let all = [esphome, ble, ev, calendar];
        for words in [&["esphome"][..], &["ESPHome"], &["ev"]] {
            let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
            let found: Vec<&str> = search(&all, &words).iter().map(|e| e.id.as_str()).collect();
            assert_eq!(found.len(), 1, "{words:?} found {found:?}");
        }
        // A word that names none of them still finds every one that mentions it.
        let found = search(&all, &["bluetooth".to_owned()]);
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn settings_become_typed_values() {
        let mqtt = mqtt();
        let mut values = Values::new();
        apply_settings(
            &mqtt,
            &mut values,
            &["host=192.168.1.20".into(), "port=1884".into(), "tls=on".into(), "family=Switch".into()],
        )
        .unwrap();
        assert_eq!(
            Value::Object(values),
            json!({"host": "192.168.1.20", "port": 1884, "tls": true, "family": "switch"})
        );
        let mut location = Values::new();
        let sun = entry("sun", "Sunrise and sunset", vec![field("latitude", FieldKind::Number, true)]);
        apply_settings(&sun, &mut location, &["latitude=52.37".into()]).unwrap();
        assert_eq!(location["latitude"], json!(52.37));
    }

    #[test]
    fn wrong_settings_are_refused_with_what_would_work() {
        let mqtt = mqtt();
        let mut values = Values::new();
        let unknown = apply_settings(&mqtt, &mut values, &["hots=1".into()]).unwrap_err();
        assert_eq!(unknown.code, "unknown_setting");
        assert!(unknown.message.contains("host (HOST)"), "{}", unknown.message);
        let number = apply_settings(&mqtt, &mut values, &["port=many".into()]).unwrap_err();
        assert_eq!(number.code, "invalid_value");
        let toggle = apply_settings(&mqtt, &mut values, &["tls=maybe".into()]).unwrap_err();
        assert!(toggle.message.contains("tls=on"), "{}", toggle.message);
        let select = apply_settings(&mqtt, &mut values, &["family=fan".into()]).unwrap_err();
        assert!(select.message.contains("one of: switch"), "{}", select.message);
        let no_equals = apply_settings(&mqtt, &mut values, &["host".into()]).unwrap_err();
        assert_eq!(no_equals.exit_code(), 2);
    }

    #[test]
    fn a_secret_is_never_taken_from_set() {
        let mqtt = mqtt();
        let mut values = Values::new();
        let refused = apply_settings(&mqtt, &mut values, &["password=hunter2".into()]).unwrap_err();
        assert_eq!(refused.code, "secret_on_command_line");
        assert!(!refused.message.contains("hunter2"), "the secret is never echoed: {}", refused.message);
        assert!(refused.message.contains("--secret-env password=VARIABLE"));
        assert!(values.is_empty());
        apply_secret(&mqtt, &mut values, "password", "hunter2".into()).unwrap();
        assert_eq!(values["password"], json!("hunter2"));
        let not_secret = apply_secret(&mqtt, &mut values, "host", "x".into()).unwrap_err();
        assert!(not_secret.message.contains("--set host=VALUE"));
        assert_eq!(apply_secret(&mqtt, &mut values, "password", " ".into()).unwrap_err().code, "empty_secret");
    }

    #[test]
    fn group_items_are_numbered_from_one_without_gaps() {
        let shelly = shelly();
        let mut values = Values::new();
        apply_settings(
            &shelly,
            &mut values,
            &[
                "devices.1.name=Kitchen".into(),
                "devices.1.host=192.168.1.21".into(),
                "devices.2.name=Porch".into(),
                "devices.2.host=192.168.1.22".into(),
            ],
        )
        .unwrap();
        apply_secret(&shelly, &mut values, "devices.2.password", "pw".into()).unwrap();
        assert_eq!(
            Value::Object(values.clone()),
            json!({"devices": [
                {"name": "Kitchen", "host": "192.168.1.21"},
                {"name": "Porch", "host": "192.168.1.22", "password": "pw"}
            ]})
        );
        let gap = apply_settings(&shelly, &mut values, &["devices.4.name=Shed".into()]).unwrap_err();
        assert!(gap.message.contains("without a gap"), "{}", gap.message);
        let many = apply_settings(&shelly, &mut Values::new(), &["devices.9.name=x".into()]).unwrap_err();
        assert!(many.message.contains("at most 5"), "{}", many.message);
        let zero = apply_settings(&shelly, &mut Values::new(), &["devices.0.name=x".into()]).unwrap_err();
        assert!(zero.message.contains("Count devices from 1"), "{}", zero.message);
        let whole = apply_settings(&shelly, &mut Values::new(), &["devices=x".into()]).unwrap_err();
        assert!(whole.message.contains("devices.1.<name|host|password>"), "{}", whole.message);
    }

    #[test]
    fn missing_required_fields_are_listed_after_defaults() {
        let mqtt = mqtt();
        let mut values = Values::new();
        fill_defaults(&mqtt, &mut values);
        assert_eq!(values["port"], json!(1883));
        let gaps = missing(&mqtt, &values);
        assert_eq!(gaps.iter().map(|m| m.key.as_str()).collect::<Vec<_>>(), vec!["host"]);

        let shelly = shelly();
        let none = missing(&shelly, &Values::new());
        assert_eq!(none.iter().map(|m| m.key.as_str()).collect::<Vec<_>>(), vec!["devices.1.name", "devices.1.host"]);
        let mut one = Values::new();
        apply_settings(&shelly, &mut one, &["devices.1.name=Kitchen".into()]).unwrap();
        assert_eq!(missing(&shelly, &one)[0].key, "devices.1.host");
    }

    #[test]
    fn a_field_only_for_another_type_is_not_asked_for() {
        let mut backend = field("backend", FieldKind::Select, true);
        backend.options = Some(vec![
            SelectOption { value: "frigate".into(), label: "Frigate".into() },
            SelectOption { value: "reolink".into(), label: "Reolink camera".into() },
        ]);
        backend.default = Some(json!("frigate"));
        let mut password = field("password", FieldKind::Secret, true);
        password.only_when = Some(OnlyWhen { field: "backend".into(), value: "reolink".into() });
        let mut devices = field("devices", FieldKind::Group, true);
        devices.fields = Some(vec![field("name", FieldKind::Text, true), backend, password]);
        let frigate = entry("frigate", "Frigate cameras", vec![devices]);

        let mut values = Values::new();
        apply_settings(&frigate, &mut values, &["devices.1.name=Cam".into()]).unwrap();
        fill_defaults(&frigate, &mut values);
        assert!(missing(&frigate, &values).is_empty(), "a Frigate source needs no Reolink password: {:?}", missing(&frigate, &values));
        apply_settings(&frigate, &mut values, &["devices.1.backend=reolink".into()]).unwrap();
        assert_eq!(missing(&frigate, &values)[0].key, "devices.1.password");

        // `available` lists the fields of each type under that type, never as asked of all.
        let lines = describe_fields(&frigate.fields);
        assert_eq!(
            lines,
            [
                "devices.N  DEVICES (required): ",
                "  devices.N.name  NAME (required)",
                "  devices.N.backend  BACKEND (required, one of frigate, reolink, default frigate)",
                "  Only with devices.N.backend=reolink (Reolink camera):",
                "    devices.N.password  PASSWORD (required, a secret: use --secret-env or --secret-stdin)",
            ]
        );
    }

    #[test]
    fn hub_field_names_are_counted_from_one() {
        assert_eq!(cli_field("devices.1.host"), "devices.2.host");
        assert_eq!(cli_field("host"), "host");
        assert_eq!(cli_field("devices.porch.password"), "devices.porch.password");
    }

    #[test]
    fn integrations_are_found_by_id_or_name() {
        let catalog = vec![
            entry("hue", "Philips Hue", Vec::new()),
            entry("homekit", "Apple Home", Vec::new()),
            entry("homekit_controller", "HomeKit accessories", Vec::new()),
        ];
        assert_eq!(find_entry(&catalog, &["hue".into()]).unwrap().id, "hue");
        assert_eq!(find_entry(&catalog, &["philips".into(), "HUE".into()]).unwrap().id, "hue");
        assert_eq!(find_entry(&catalog, &["apple home".into()]).unwrap().id, "homekit");
        assert_eq!(find_entry(&catalog, &["homekit".into()]).unwrap().id, "homekit");
        assert_eq!(find_entry(&catalog, &["homekit_controller".into()]).unwrap().id, "homekit_controller");
        assert_eq!(find_entry(&catalog, &["toaster".into()]).unwrap_err().exit_code(), 5);
        assert_eq!(search(&catalog, &["lights".into()]).len(), 3);
        assert_eq!(search(&catalog, &["accessories".into()]).len(), 1);
    }

    #[test]
    fn the_apps_continue_button_becomes_the_terminals_next_step() {
        assert_eq!(
            step_message("Press the round button on top of the bridge, then select Continue.", "press Enter"),
            "Press the round button on top of the bridge, then press Enter."
        );
        assert_eq!(how_added(AddMethod::Pairing), "Button press");
    }

    #[test]
    fn saved_settings_read_as_numbered_lines() {
        let values = json!({"latitude": 52.37, "devices": [{"name": "kitchen"}, {"name": "porch"}], "tls": false});
        let Value::Object(values) = values else { unreachable!() };
        let lines = settings_lines(&values);
        assert!(lines.contains(&("devices.2.name".to_owned(), "porch".to_owned())));
        assert!(lines.contains(&("latitude".to_owned(), "52.37".to_owned())));
        assert!(lines.contains(&("tls".to_owned(), "off".to_owned())));
    }

    /// A device's name is shown as typed, its id never: a saved password or key is shown
    /// under the device's place in the list, and `--clear` finds it by the device's id.
    #[test]
    fn saved_settings_show_each_device_by_its_place_never_by_its_id() {
        let values = json!({"devices": [
            {"name": "Café Strip", "id": "cafe-strip", "host": "192.168.1.91"},
            {"name": "Front Porch", "id": "bob-s-lamp", "host": "192.168.1.92"}]});
        let Value::Object(values) = values else { unreachable!() };
        let secrets: BTreeMap<String, SecretState> = [
            ("devices.cafe-strip.password".to_owned(), SecretState { saved: true }),
            ("devices.bob-s-lamp.password".to_owned(), SecretState { saved: false }),
        ]
        .into();
        let lines = settings_lines_with_secrets(&values, &secrets);
        assert_eq!(
            lines,
            [
                ("devices.1.host".to_owned(), "192.168.1.91".to_owned()),
                ("devices.1.name".to_owned(), "Café Strip".to_owned()),
                ("devices.1.password".to_owned(), "Saved, not shown".to_owned()),
                ("devices.2.host".to_owned(), "192.168.1.92".to_owned()),
                ("devices.2.name".to_owned(), "Front Porch".to_owned()),
                ("devices.2.password".to_owned(), "Not saved".to_owned()),
            ]
        );
        let shelly = shelly();
        assert_eq!(saved_secret_key(&shelly, &values, "devices.2.password").unwrap(), "devices.bob-s-lamp.password");
    }
    #[test]
    fn a_device_removed_by_name_is_found_by_the_one_name_rule_and_never_guessed() {
        let shelly = shelly();
        let saved: Values = serde_json::from_value(json!({
            "devices": [
                { "id": "kitchen", "name": "Lamp", "host": "192.168.1.20" },
                { "id": "porch", "name": "Kitchen", "host": "192.168.1.21" },
                { "id": "cafe-1", "name": "Caf\u{e9}", "host": "192.168.1.22" },
                { "id": "cafe-2", "name": "Caf\u{e9} Bar", "host": "192.168.1.23" },
                { "id": "snug", "name": "Cr\u{e8}me", "host": "192.168.1.24" },
                { "id": "snug-2", "name": "Creme", "host": "192.168.1.25" }
            ]
        }))
        .unwrap();
        let at = |raw: &str| removal(&shelly, &saved, raw).map(|(_, index)| index);
        // A name a person gave wins over another device's id.
        assert_eq!(at("devices.Kitchen").unwrap(), 1);
        // Either Unicode form of a name is the same name.
        assert_eq!(at("devices.Cafe\u{301}").unwrap(), 2);
        // No accent finds the one name it fits.
        assert_eq!(at("devices.cafe bar").unwrap(), 3);
        // A name typed exactly is that device, even when another differs only by an accent.
        assert_eq!(at("devices.Creme").unwrap(), 5);
        // A number still counts from 1, as settings shows it.
        assert_eq!(at("devices.1").unwrap(), 0);
        // Several that fit without accents are never guessed at.
        let nothing = removal(&shelly, &saved, "devices.Garden");
        assert_eq!(nothing.unwrap_err().code, "unknown_device");
        let saved_two: Values = serde_json::from_value(json!({
            "devices": [
                { "id": "a", "name": "Cr\u{e8}me", "host": "192.168.1.24" },
                { "id": "b", "name": "Cr\u{e9}me", "host": "192.168.1.25" }
            ]
        }))
        .unwrap();
        let several = removal(&shelly, &saved_two, "devices.creme").unwrap_err();
        assert_eq!(several.code, "ambiguous_device", "{}", several.message);
        assert!(several.message.contains("Cr\u{e8}me") && several.message.contains("Cr\u{e9}me"), "{}", several.message);
    }
    #[test]
    fn a_device_renamed_on_the_hub_is_removed_by_the_name_the_hub_shows() {
        let shelly = shelly();
        let saved: Values = serde_json::from_value(json!({
            "devices": [
                { "id": "porch-light", "name": "Porch light", "host": "192.168.1.20" },
                { "id": "counter", "name": "Counter", "host": "192.168.1.21" }
            ]
        }))
        .unwrap();
        let shown = |own: &str, name: &str, integration: &str| {
            let mut device: totem_protocol::Device = serde_json::from_value(json!({
                "id": uuid::Uuid::now_v7(),
                "path": format!("/shelly/{}", own.to_lowercase().replace(' ', "-")),
                "name": name,
                "own_name": own,
                "integration": integration,
                "kind": "switch",
                "available": true,
                "summary": "Off",
                "state": {},
                "capabilities": [],
            }))
            .expect("a device");
            device.room = None;
            device
        };
        // `totem devices rename /shelly/counter --to Second`: the hub shows it as Second.
        let devices = vec![
            shown("Porch light", "Porch light", "shelly"),
            shown("Counter", "Second", "shelly"),
            shown("Second", "Second", "other"),
        ];
        let at = |raw: &str| removal_shown(&shelly, &saved, raw, &devices).map(|(_, index)| index);
        assert_eq!(at("devices.Second").unwrap(), 1, "the name the device list shows");
        assert_eq!(at("devices.second").unwrap(), 1, "in any case");
        assert_eq!(at("devices.Counter").unwrap(), 1, "its own name still finds it");
        assert_eq!(at("devices.2").unwrap(), 1);
        let unknown = at("devices.Garden").unwrap_err();
        assert_eq!(unknown.code, "unknown_device");
    }

    #[test]
    fn one_setting_given_twice_for_the_new_device_is_refused_never_overwritten() {
        let saved: Values = serde_json::from_value(json!({ "switches": [{ "id": "a", "name": "A" }] })).unwrap();
        let (sets, numbers) = additions(&saved, &["switches.name=B".to_owned()]).unwrap();
        assert_eq!((sets, numbers.get("switches").copied()), (vec!["switches.2.name=B".to_owned()], Some(2)));
        let twice = additions(&saved, &["switches.name=B".to_owned(), "switches.name=C".to_owned()]).unwrap_err();
        assert_eq!(twice.code, "invalid_argument");
        assert!(twice.message.contains("one device at a time"), "{}", twice.message);
    }
}
