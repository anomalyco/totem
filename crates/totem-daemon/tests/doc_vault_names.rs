//! Every vault name the docs give is one the hub reads.
//!
//! A saved password or key is read by one owner, `/adapters/<owner>`: the device's own name for
//! an integration with one entry per device (Tuya, Meross, Shelly and the others), the
//! integration's name otherwise. Before, the docs said to save every key under the
//! integration's name, so a Tuya or Meross key saved as documented was never found and the
//! integration retried forever.
//!
//! For each integration section of the docs whose example uses `secret://`, this check builds
//! the example with the hub's own loader, asks [`totem_daemon::secret_uses`] where the hub
//! reads each secret, and requires a `totemd vault seal-secret` command in that section that
//! saves it exactly there. Every `/adapters/<owner>` the docs name for a section's secrets is
//! checked the same way.

use std::path::{Path, PathBuf};

use totem_daemon::config::DaemonConfig;
use totem_daemon::secret_uses::{secret_uses, SecretUse};

fn docs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs")
}

/// `(heading, text)` for each `###` section of a page.
fn sections(page: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in page.lines() {
        if let Some(heading) = line.strip_prefix("### ") {
            out.push((heading.to_string(), String::new()));
        } else if line.starts_with("## ") {
            out.push((String::new(), String::new()));
        } else if let Some((_, text)) = out.last_mut() {
            text.push_str(line);
            text.push('\n');
        }
    }
    out
}

/// The contents of every fenced block of `kind` in `text`.
fn blocks(text: &str, kind: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        match current.as_mut() {
            None if line.trim() == format!("```{kind}") => current = Some(String::new()),
            Some(_) if line.trim() == "```" => out.push(current.take().expect("open block")),
            Some(body) => {
                body.push_str(line);
                body.push('\n');
            }
            None => {}
        }
    }
    out
}

/// The section's example, loaded with the vault on. `probe` turns every `${VARIABLE}` into a
/// saved secret, to ask where a value would be read if it were saved instead.
fn example(section: &str, probe: bool) -> Option<DaemonConfig> {
    let tomls = blocks(section, "toml");
    if tomls.is_empty() {
        return None;
    }
    let mut body = tomls.join("\n");
    if probe {
        while let Some(start) = body.find("\"${") {
            let end = body[start..].find("}\"").map(|end| start + end + 2)?;
            body.replace_range(start..end, "\"secret://probe\"");
        }
    }
    let raw = format!("[daemon]\ndata_dir = \"/srv/totem-docs\"\n\n[vault]\nenabled = true\n\n{body}");
    DaemonConfig::from_toml_str_with_env(&raw, |_| Some("123-45-679".to_string())).ok()
}

/// `(adapter, name)` of each `totemd vault seal-secret` command in the section.
fn seal_commands(section: &str) -> Vec<(Option<String>, String)> {
    blocks(section, "sh")
        .iter()
        .flat_map(|block| block.lines().map(str::to_string).collect::<Vec<_>>())
        .filter(|line| {
            line.contains("totemd vault seal-secret") || line.contains("totemd vault seal-oauth")
        })
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let after = |flag: &str| {
                words
                    .iter()
                    .position(|word| *word == flag)
                    .and_then(|at| words.get(at + 1))
                    .map(|word| word.to_string())
            };
            (after("--adapter"), after("--name").unwrap_or_default())
        })
        .collect()
}

fn describe(wanted: &SecretUse) -> String {
    format!("{} (expected: {})", wanted.handle, wanted.seal_command())
}

#[test]
fn every_vault_name_in_the_docs_is_one_the_hub_reads() {
    let mut problems = Vec::new();
    let mut checked = 0;
    for page in ["integrations.md", "adding-devices.md", "troubleshooting.md", "configuration.md"] {
        let text = std::fs::read_to_string(docs().join(page)).expect("read the page");
        // A walkthrough page saves in one step what an earlier step wrote: read it as one.
        let parts = if page == "adding-devices.md" {
            vec![(String::from("the whole page"), text.clone())]
        } else {
            sections(&text)
        };
        for (heading, section) in parts {
            let commands = seal_commands(&section);
            let uses = example(&section, false).map(|config| secret_uses(&config)).unwrap_or_default();
            // Each secret an example uses has a command that saves it where the hub reads it.
            for wanted in &uses {
                checked += 1;
                let saved = commands.iter().any(|(adapter, name)| {
                    *name == wanted.name && adapter.as_deref().is_none_or(|adapter| adapter == wanted.owner)
                });
                if !saved {
                    problems.push(format!("{page} \"{heading}\": no command saves {}", describe(wanted)));
                }
            }
            // Each command saves a secret the section's example uses, where the hub reads it.
            for (adapter, name) in &commands {
                if name.starts_with('<') {
                    continue;
                }
                checked += 1;
                let matching = uses.iter().any(|wanted| {
                    wanted.name == *name && adapter.as_deref().is_none_or(|adapter| adapter == wanted.owner)
                });
                if !matching {
                    problems.push(format!(
                        "{page} \"{heading}\": totemd vault seal-secret --adapter {} --name {name} \
                         saves a secret the hub does not read there; it reads {:?}",
                        adapter.as_deref().unwrap_or("(left out)"),
                        uses.iter().map(|wanted| (&wanted.owner, &wanted.name)).collect::<Vec<_>>()
                    ));
                }
            }
            // Each `/adapters/<owner>` the prose names for this section's secrets is one the hub
            // reads them as.
            if let Some(probed) = example(&section, true) {
                let owners: Vec<String> = secret_uses(&probed).into_iter().map(|wanted| wanted.owner).collect();
                let prose: String = section
                    .split("```")
                    .step_by(2)
                    .collect::<Vec<_>>()
                    .join(" ");
                for (at, _) in prose.match_indices("/adapters/") {
                    let owner: String = prose[at..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '<' | '>'))
                        .collect();
                    if owner.contains('<') || owner.contains("/adapters/clock") {
                        continue;
                    }
                    checked += 1;
                    if !owners.contains(&owner) {
                        problems.push(format!(
                            "{page} \"{heading}\": names {owner} for a saved secret, but the hub \
                             reads this section's secrets as {owners:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(checked > 10, "the check found almost nothing to check ({checked}): has the page layout changed?");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
