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

/// Renders the full message for `path`.
pub fn render(path: &Path, error: &ConfigError) -> String {
    let explanation = explain(error);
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
        match keys {
            Some(keys) => format!("{}: {message}", field_label(keys)),
            None => message.to_string(),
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
            "[daemon] bind_addr: invalid socket address syntax"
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
}
