//! Turns a [`ConfigError`] into the message a person sees: file, `[section] field`, the
//! problem and the fix.
//!
//! ```text
//! Problem in /etc/totem/totem.toml
//!   [hue] application_key uses ${HUE_KEY}, but that environment variable is not set
//!   Fix: set HUE_KEY in the hub's environment, or set enabled = false under [hue]
//! ```

use std::path::Path;

use crate::config::{field_label, ConfigError};

/// A configuration problem, split into what a person needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    /// The section the problem is in, when known (e.g. `hue`).
    pub section: Option<String>,
    /// What is wrong, naming `[section] field` where possible.
    pub problem: String,
    /// What to do next.
    pub fix: String,
}

/// Explains `error` in the user's terms.
pub fn explain(error: &ConfigError) -> Explanation {
    match error {
        ConfigError::Io { path, source } => Explanation {
            section: None,
            problem: format!(
                "could not read {}: {}",
                path.display(),
                crate::access::plain_io(source)
            ),
            fix: if source.kind() == std::io::ErrorKind::NotFound {
                "check the path, or run `totemd init` to write a starter configuration".to_string()
            } else {
                "check that the hub's user can read the file".to_string()
            },
        },
        ConfigError::File { problem, fix, .. } => Explanation {
            section: None,
            problem: problem.clone(),
            fix: fix.clone(),
        },
        ConfigError::Parse(parse) => explain_parse(&parse.to_string()),
        ConfigError::InvalidEnvSyntax(detail) => Explanation {
            section: None,
            problem: format!("an ${{...}} placeholder is malformed: {detail}"),
            fix: "write placeholders as ${NAME} using letters, digits and underscores".to_string(),
        },
        ConfigError::MissingEnvVar(var) => Explanation {
            section: None,
            problem: format!("the environment variable {var} is not set"),
            fix: format!("set {var} in the hub's environment"),
        },
        ConfigError::MissingEnvVarInField { field, var } => {
            let section = section_of(field);
            Explanation {
                problem: error.to_string(),
                fix: match section.as_deref().filter(|section| can_turn_off(section)) {
                    Some(section) => format!(
                        "set {var} in the hub's environment, or set enabled = false under [{section}] to turn it off"
                    ),
                    None => format!("set {var} in the hub's environment, or remove that line"),
                },
                section,
            }
        }
        ConfigError::PlaintextSecretInConfig { field } => Explanation {
            section: section_of(field),
            problem: format!("{} holds a secret written directly in the file", field_label(field)),
            fix: "move the value into an environment variable and write ${NAME} here, or save it \
                  with `totemd vault seal-secret` and write its secret:// handle here"
                .to_string(),
        },
        ConfigError::Validation(message) => explain_validation(message),
    }
}

/// What a value of the wrong kind is, in plain words, from the reader's own message.
fn plain_value_problem(message: &str) -> String {
    let unquoted = |text: &str| text.replace('`', "");
    if let Some(rest) = message.strip_prefix("invalid type: ") {
        if let Some((found, expected)) = rest.split_once(", expected ") {
            let (kind, value) = match found.split_once(" `") {
                Some((kind, value)) => (kind, Some(value.trim_end_matches('`'))),
                None => (found, None),
            };
            let kind = match kind {
                "integer" | "floating point" => "a number",
                "string" => "text",
                "boolean" => "true or false",
                "sequence" => "a list",
                "map" => "a table",
                other => other,
            };
            let value = value.map(|value| format!(" ({value})")).unwrap_or_default();
            return format!("is {kind}{value}, but it must be {}", expected_in_words(expected));
        }
    }
    if let Some(rest) = message.strip_prefix("unknown variant `") {
        if let Some((value, rest)) = rest.split_once('`') {
            let choices = rest
                .trim_start_matches(", expected ")
                .trim_start_matches("one of ");
            return format!("\"{value}\" is not one of the choices: {}", unquoted(choices));
        }
    }
    match message {
        "invalid socket address syntax" => {
            "is not an address with a port, like \"127.0.0.1:8787\"".to_string()
        }
        "invalid IP address syntax" => {
            "is not an address, like \"192.168.1.20\"".to_string()
        }
        other => unquoted(other),
    }
}

/// What the reader expected, in plain words.
fn expected_in_words(expected: &str) -> String {
    match expected.trim() {
        "socket address" => "an address with a port in quotes, like \"127.0.0.1:8787\"".to_string(),
        "IP address" => "an address in quotes, like \"192.168.1.20\"".to_string(),
        "a string" | "string" => "text in quotes".to_string(),
        "a boolean" | "boolean" => "true or false".to_string(),
        "u8" | "u16" | "u32" | "u64" | "usize" | "i32" | "i64" => "a whole number".to_string(),
        "f32" | "f64" => "a number".to_string(),
        "a sequence" | "sequence" => "a list in [ ]".to_string(),
        other if other.starts_with("struct ") || other == "a map" || other == "map" => "a table".to_string(),
        other => other.replace('`', ""),
    }
}

/// The dotted setting an error is about (`daemon.bind_addr`), when it names one.
fn setting_of(error: &ConfigError) -> Option<String> {
    match error {
        ConfigError::Parse(parse) => {
            let display = parse.to_string();
            let (message, keys) = display.rsplit_once("\nin `")?;
            let keys = keys.trim().trim_end_matches('`');
            // An unknown setting is named by the table it is in; find the setting itself.
            match message
                .rsplit_once("unknown field `")
                .and_then(|(_, rest)| rest.split_once('`'))
            {
                Some((unknown, _)) => Some(format!("{keys}.{unknown}")),
                None => Some(keys.to_string()),
            }
        }
        ConfigError::Validation(message) => {
            let rest = message.strip_prefix('[')?;
            let (section, rest) = rest.split_once("] ")?;
            let key = rest.split_whitespace().next()?;
            key.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                .then(|| format!("{section}.{key}"))
        }
        _ => None,
    }
}

/// The line (counted from 1) of `raw` that sets the dotted setting `keys`
/// (`daemon.bind_addr`, `helpers.input_booleans[1].path`).
pub fn line_of(raw: &str, keys: &str) -> Option<usize> {
    let (table, key) = keys.rsplit_once('.').unwrap_or(("", keys));
    let (table, index) = match table.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
        Some((name, index)) => (name, index.parse::<usize>().ok()),
        None => (table, None),
    };
    let mut current = (String::new(), None::<usize>);
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (at, line) in raw.lines().enumerate() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("[[").and_then(|rest| rest.split_once("]]")).map(|(name, _)| name.trim()) {
            let seen = counts.entry(name.to_string()).or_default();
            current = (name.to_string(), Some(*seen));
            *seen += 1;
        } else if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.split_once(']')).map(|(name, _)| name.trim()) {
            current = (name.to_string(), None);
        } else if current.0 == table
            && (index.is_none() || current.1 == index)
            && line
                .strip_prefix(key)
                .is_some_and(|rest| rest.trim_start().starts_with('='))
        {
            return Some(at + 1);
        }
    }
    None
}

/// Renders the full message for `path`.
pub fn render(path: &Path, error: &ConfigError) -> String {
    // The file is read again only to find a line, and never past what the hub would read: an
    // endless or huge "file" (`/dev/zero`) is refused, not read whole.
    let raw = match setting_of(error) {
        Some(_) => {
            use std::io::Read as _;
            let mut raw = String::new();
            if let Ok(file) = std::fs::File::open(path) {
                let _ = file.take(LINE_SEARCH_LIMIT).read_to_string(&mut raw);
            }
            raw
        }
        None => String::new(),
    };
    render_with(path, error, &raw)
}

/// Most bytes of a configuration file read again to find the line a problem is on.
const LINE_SEARCH_LIMIT: u64 = 4 * 1024 * 1024;

/// What `error` means in `raw`, with the line it is on named where the file gives one.
pub fn explain_in(error: &ConfigError, raw: &str) -> Explanation {
    let mut explanation = explain(error);
    // Name the line, so a long file needs no search.
    let line = setting_of(error).and_then(|keys| Some((field_label(&keys), line_of(raw, &keys)?)));
    if let Some((label, line)) = line {
        if let Some(rest) = explanation.problem.strip_prefix(&label) {
            explanation.problem = format!("{label} (line {line}){rest}");
        } else if !explanation.problem.contains(&format!("line {line}")) {
            explanation.problem = format!("line {line}: {}", explanation.problem);
        }
    }
    explanation
}

/// Renders the full message for `path`, whose text is `raw`.
pub fn render_with(path: &Path, error: &ConfigError, raw: &str) -> String {
    let explanation = explain_in(error, raw);
    let mut out = format!("Problem in {}\n", path.display());
    for line in explanation.problem.lines() {
        out.push_str("  ");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("  Fix: ");
    out.push_str(&explanation.fix);
    out
}

/// Whether `[section]` has an `enabled` setting, so turning it off is advice that works.
fn can_turn_off(section: &str) -> bool {
    !matches!(section, "daemon" | "federation")
}

fn section_of(dotted: &str) -> Option<String> {
    let head = dotted.split(['.', '[']).next().unwrap_or_default();
    (!head.is_empty()).then(|| head.to_string())
}

fn explain_parse(display: &str) -> Explanation {
    let body = display
        .strip_prefix("invalid TOML configuration: ")
        .unwrap_or(display);
    if body.starts_with("TOML parse error") {
        return Explanation {
            section: None,
            problem: body.trim_end().to_string(),
            fix: "correct the TOML syntax at the line shown".to_string(),
        };
    }
    let (message, keys) = match body.rsplit_once("\nin `") {
        Some((message, keys)) => (message.trim(), Some(keys.trim().trim_end_matches('`'))),
        None => (body.trim(), None),
    };
    let section = keys.and_then(section_of);
    let problem = if let Some(rest) = message.strip_prefix("unknown field `") {
        let unknown = rest.split('`').next().unwrap_or_default();
        match keys {
            Some(keys) => format!("[{keys}] has a setting named {unknown} that the hub does not know"),
            None => format!("the setting {unknown} is not known to the hub"),
        }
    } else {
        let plain = plain_value_problem(message);
        match keys {
            Some(keys) if plain.starts_with("is ") => format!("{} {plain}", field_label(keys)),
            Some(keys) => format!("{}: {plain}", field_label(keys)),
            None => plain,
        }
    };
    let fix = if message.starts_with("unknown field") {
        match message.split_once("expected one of ") {
            Some((_, expected)) => format!(
                "check the spelling; settings allowed here are {}",
                expected.replace('`', "")
            ),
            None => "check the spelling, or remove the line".to_string(),
        }
    } else {
        "correct the value".to_string()
    };
    Explanation {
        section,
        problem,
        fix,
    }
}

fn explain_validation(message: &str) -> Explanation {
    // Most validation messages lead with the dotted field, e.g.
    // `hue.base_url must not be empty`. Lift it into `[hue] base_url`.
    let first = message.split_whitespace().next().unwrap_or_default();
    let looks_like_field = first.contains('.')
        && first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '[' | ']'));
    if looks_like_field {
        let section = section_of(first);
        let rest = message[first.len()..].trim_start();
        if let Some((problem, fix)) = rest.split_once("; ").filter(|_| {
            rest.contains("the vault is turned off") || rest.contains("not a home network address")
        }) {
            return Explanation {
                problem: format!("{} {problem}", field_label(first)),
                fix: fix.to_string(),
                section,
            };
        }
        return Explanation {
            problem: format!("{} {rest}", field_label(first)),
            fix: match section.as_deref().filter(|section| can_turn_off(section)) {
                Some(section) => format!(
                    "correct that value, or set enabled = false under [{section}] to turn it off"
                ),
                None => "correct that value".to_string(),
            },
            section,
        };
    }
    let section = message
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .map(|(section, _)| section.to_string());
    Explanation {
        problem: message.to_string(),
        fix: match section.as_deref() {
            Some(section) if can_turn_off(section) => {
                format!("correct [{section}], or set enabled = false under it")
            }
            Some(section) => format!("correct the value under [{section}]"),
            None => "correct the value named above".to_string(),
        },
        section,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DaemonConfig;

    fn explain_raw(raw: &str) -> Explanation {
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
            .expect_err("the document is invalid");
        explain(&err)
    }

    #[test]
    fn unknown_fields_name_the_section_and_the_choices() {
        let explanation = explain_raw("[hue]\nenabled = true\nbase_urll = \"x\"\n");
        assert_eq!(explanation.section.as_deref(), Some("hue"));
        assert_eq!(
            explanation.problem,
            "[hue] has a setting named base_urll that the hub does not know"
        );
        assert!(explanation.fix.contains("base_url"), "{}", explanation.fix);
    }

    #[test]
    fn wrong_types_name_section_and_field() {
        let explanation = explain_raw("[daemon]\nbind_addr = \"nope\"\n");
        assert_eq!(
            explanation.problem,
            "[daemon] bind_addr is not an address with a port, like \"127.0.0.1:8787\""
        );
    }

    #[test]
    fn missing_env_vars_name_the_field_and_offer_to_turn_it_off() {
        let explanation = explain_raw(
            "[hue]\nenabled = true\nbase_url = \"https://192.0.2.4\"\napplication_key = \"${HUE_KEY}\"\n",
        );
        assert_eq!(
            explanation.problem,
            "[hue] application_key uses ${HUE_KEY}, but that environment variable is not set"
        );
        assert!(explanation.fix.contains("set HUE_KEY"));
        assert!(explanation.fix.contains("enabled = false under [hue]"));
    }

    #[test]
    fn disabled_sections_never_need_their_variables() {
        let off = "[hue]\nenabled = false\napplication_key = \"${HUE_KEY}\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(off, |_| None).is_ok());
        let on = "[hue]\nenabled = true\nbase_url = \"https://192.0.2.4\"\napplication_key = \"${HUE_KEY}\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(on, |_| None).is_err());
    }

    #[test]
    fn validation_messages_lift_the_field() {
        let explanation = explain_raw("[hue]\nenabled = true\napplication_key = \"secret://hue.home.application_key\"\n");
        assert_eq!(explanation.problem, "[hue] base_url must not be empty");
        assert!(explanation.fix.contains("enabled = false under [hue]"));
    }

    #[test]
    fn the_hubs_own_section_is_never_told_to_turn_itself_off() {
        let unset = explain_raw("[daemon]\nroot_token = \"${TOTEM_ROOT_TOKEN_UNSET_IN_TEST}\"\n");
        assert!(!unset.fix.contains("enabled = false"), "{}", unset.fix);
        assert!(unset.fix.contains("TOTEM_ROOT_TOKEN_UNSET_IN_TEST"), "{}", unset.fix);
        let empty = explain_raw("[daemon]\ndata_dir = \"\"\n");
        assert_eq!(empty.problem, "[daemon] data_dir must not be empty");
        assert!(!empty.fix.contains("enabled = false"), "{}", empty.fix);
        let level = explain_raw("[daemon]\nlog_level = \"verbose\"\n");
        assert!(level.problem.contains("verbose") && level.problem.contains("\"info\""), "{}", level.problem);
        assert!(!level.fix.contains("enabled = false"), "{}", level.fix);
    }

    #[test]
    fn literal_secrets_suggest_env_or_vault() {
        let explanation = explain_raw("[hue]\napplication_key = \"abc\"\n");
        assert_eq!(
            explanation.problem,
            "[hue] application_key holds a secret written directly in the file"
        );
        assert!(explanation.fix.contains("secret://"));
    }

    #[test]
    fn render_names_the_file_first() {
        let err = DaemonConfig::from_toml_str_with_env("[daemon\n", |_| None)
            .expect_err("syntax error");
        let text = render(Path::new("/etc/totem/totem.toml"), &err);
        assert!(text.starts_with("Problem in /etc/totem/totem.toml\n"), "{text}");
        assert!(text.contains("line 1"), "{text}");
        assert!(text.contains("Fix: "), "{text}");
    }

    #[test]
    fn an_unknown_setting_names_its_line() {
        let raw = "# my hub\n[daemon]\nbind_addr = \"127.0.0.1:8787\"\nbind_addrr = \"x\"\n";
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None).expect_err("unknown key");
        let text = render_with(Path::new("totem.toml"), &err, raw);
        assert!(text.contains("line 4"), "{text}");
        assert!(text.contains("bind_addrr"), "{text}");
    }

    #[test]
    fn a_file_from_a_newer_hub_is_refused_with_a_sentence() {
        let raw = "version = 2\n[daemon]\nbind_addr = \"127.0.0.1:8787\"\n";
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None).expect_err("newer");
        let text = render_with(Path::new("totem.toml"), &err, raw);
        assert!(text.contains("line 1"), "{text}");
        assert!(text.contains("newer Totem"), "{text}");
        assert!(!text.contains("does not know"), "{text}");
    }
}
