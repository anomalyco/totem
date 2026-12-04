//! The name and model a device advertises about itself on the home network.
//!
//! Discovery announcements are unauthenticated and come from anything on the network, so every
//! value read here is untrusted text: it is cut to a short length, stripped of control and
//! invisible formatting characters, its whitespace collapsed, and it is only ever shown, never
//! parsed further or used to decide anything.
//!
//! The name is the first of the device's own name records (`fn`, `friendly_name`, `dn`, ...)
//! and otherwise the instance label it announces itself under, unless that label is a
//! machine identifier (a Matter node announces `<fabric>-<node>` in hexadecimal). The model is
//! the first of the model records (`md`, `model`, ...).

use std::collections::BTreeMap;

/// Longest advertised name kept, in characters.
pub const MAX_ADVERTISED_NAME_CHARS: usize = 64;

/// Longest advertised model kept, in characters.
pub const MAX_ADVERTISED_MODEL_CHARS: usize = 48;

/// At most this many characters of any advertised value are ever looked at.
const MAX_RAW_CHARS: usize = 256;

/// Records a device uses for its own name, in order of preference (case-insensitive).
const NAME_KEYS: &[&str] = &["fn", "friendly_name", "friendlyname", "dn", "name"];

/// Records a device uses for its model, in order of preference (case-insensitive).
const MODEL_KEYS: &[&str] = &["md", "model", "modelname", "mdl", "modelid"];

/// What a device says about itself: both cleaned, either may be missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Advertised {
    pub name: Option<String>,
    pub model: Option<String>,
}

/// Reads the advertised name and model from one announcement.
pub fn advertised_identity(
    instance_name: &str,
    service_type: &str,
    properties: &BTreeMap<String, String>,
) -> Advertised {
    let name = record(properties, NAME_KEYS, MAX_ADVERTISED_NAME_CHARS).or_else(|| {
        let label = clean(instance_label(instance_name, service_type), MAX_ADVERTISED_NAME_CHARS)?;
        (!looks_like_an_identifier(&label)).then_some(label)
    });
    let model = record(properties, MODEL_KEYS, MAX_ADVERTISED_MODEL_CHARS)
        .filter(|model| name.as_deref() != Some(model.as_str()));
    Advertised { name, model }
}

/// Cleans untrusted advertised text for display: at most `max_chars` characters, no control
/// or invisible formatting characters, runs of whitespace collapsed to one space. `None` when
/// nothing readable is left.
pub fn clean(raw: &str, max_chars: usize) -> Option<String> {
    let visible: String = raw
        .chars()
        .take(MAX_RAW_CHARS)
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .collect();
    let collapsed = visible.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = collapsed.chars().take(max_chars).collect();
    let cut = cut.trim();
    (!cut.is_empty()).then(|| cut.to_string())
}

/// Zero-width, direction-override and other invisible formatting characters, which could make
/// a name read differently from what it is.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

fn record(properties: &BTreeMap<String, String>, keys: &[&str], max_chars: usize) -> Option<String> {
    keys.iter().find_map(|key| {
        properties
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .and_then(|(_, value)| clean(value, max_chars))
    })
}

/// The instance label of `Front Door._hap._tcp.local`: `Front Door`.
fn instance_label<'a>(instance_name: &'a str, service_type: &str) -> &'a str {
    let service = service_type.trim_end_matches('.');
    let lower = instance_name.to_ascii_lowercase();
    let suffix = format!(".{}", service.to_ascii_lowercase());
    match lower.find(&suffix) {
        Some(at) if !service.is_empty() => &instance_name[..at],
        _ => instance_name
            .split_once("._")
            .map_or(instance_name, |(label, _)| label),
    }
}

/// A label made only of hexadecimal runs (and separators) of 12 or more digits in all, such
/// as a Matter node's `<fabric>-<node>` or a bare serial number, names no one.
fn looks_like_an_identifier(label: &str) -> bool {
    let digits = label.chars().filter(char::is_ascii_hexdigit).count();
    digits >= 12
        && label
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '-' | '_' | ':' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn props(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn a_homekit_accessory_reads_as_its_label_and_model() {
        let found = advertised_identity(
            "Porch Light._hap._tcp.local",
            "_hap._tcp.local",
            &props(&[("md", "Outdoor Lantern 2"), ("c#", "3"), ("sf", "1")]),
        );
        assert_eq!(found.name.as_deref(), Some("Porch Light"));
        assert_eq!(found.model.as_deref(), Some("Outdoor Lantern 2"));
    }

    #[test]
    fn a_name_record_wins_over_the_label() {
        let found = advertised_identity(
            "esp-a1b2c3._esphomelib._tcp.local",
            "_esphomelib._tcp.local",
            &props(&[("friendly_name", "Garage sensor"), ("board", "esp32")]),
        );
        assert_eq!(found.name.as_deref(), Some("Garage sensor"));
        assert_eq!(found.model, None);
        let cast = advertised_identity(
            "Speaker-0123456789abcdef0123456789abcdef._googlecast._tcp.local",
            "_googlecast._tcp.local",
            &props(&[("FN", "Kitchen speaker"), ("MD", "Smart Speaker")]),
        );
        assert_eq!(cast.name.as_deref(), Some("Kitchen speaker"));
        assert_eq!(cast.model.as_deref(), Some("Smart Speaker"));
    }

    #[test]
    fn a_matter_node_identifier_is_not_a_name() {
        let found = advertised_identity(
            "0123456789ABCDEF-00000000000000A1._matter._tcp.local",
            "_matter._tcp.local",
            &props(&[]),
        );
        assert_eq!(found, Advertised::default());
    }

    #[test]
    fn advertised_text_is_cut_and_cleaned_and_never_interpreted() {
        let hostile = format!(
            "Lamp\u{7}\n\u{202E}evil\u{200B}  {{{{name}}}} <b>x</b>{}",
            "z".repeat(500)
        );
        let found = advertised_identity("x._hap._tcp.local", "_hap._tcp.local", &props(&[("fn", &hostile), ("md", "\u{1b}[31mRed")]));
        let name = found.name.unwrap();
        assert!(name.chars().count() <= MAX_ADVERTISED_NAME_CHARS, "{name}");
        assert!(name.starts_with("Lamp evil {{name}} <b>x</b>"), "{name}");
        assert!(!name.chars().any(|c| c.is_control() || is_invisible_format(c)));
        assert_eq!(found.model.as_deref(), Some("[31mRed"));
        assert_eq!(clean("\u{200B}\u{7} \n", 10), None);
    }
}
