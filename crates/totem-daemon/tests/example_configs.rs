//! Every configuration a person can copy must load through the real config loader.
//!
//! - `totem.example.toml` and the configs shipped for Docker and systemd load with no
//!   environment variables at all, bind port 8787 and need nothing else.
//! - Every ```toml block in `README.md` and `docs/` (contributor docs excluded) loads when it is
//!   added to the starter config, the way the guide tells people to use it. `${VAR}` references
//!   get placeholder values, because the guide always says which variable to set.
//! - Every built-in integration and every hub section has a reference entry in the docs, so a
//!   new section cannot ship undocumented.

use std::path::{Path, PathBuf};

use totem_daemon::integrations::INTEGRATION_IDS;
use totem_daemon::DaemonConfig;

/// Hub sections documented in `docs/configuration.md` that are not integrations.
const HUB_SECTIONS: &[&str] = &["daemon", "vault", "recorder", "clock", "flows"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("workspace root")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

/// Placeholder values for `${VAR}` references in documented examples.
fn placeholder_env(name: &str) -> Option<String> {
    let value = if name.contains("HOMEKIT") || name.contains("ACCESSORY_CODE") {
        "482-19-637"
    } else {
        "example-value-0123456789"
    };
    Some(value.to_string())
}

fn no_env(_: &str) -> Option<String> {
    None
}

/// Overlays `over` on `base`: tables merge key by key, anything else is replaced.
fn merge(base: &mut toml::Value, over: toml::Value) {
    match (base, over) {
        (toml::Value::Table(base), toml::Value::Table(over)) => {
            for (key, value) in over {
                match base.get_mut(&key) {
                    Some(existing) => merge(existing, value),
                    None => {
                        base.insert(key, value);
                    }
                }
            }
        }
        (base, over) => *base = over,
    }
}

/// A fenced ```toml block and the 1-based line its fence opens on.
struct Block {
    line: usize,
    text: String,
}

/// Pure: every ```toml fenced block in a Markdown document.
fn toml_blocks(markdown: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut current: Option<Block> = None;
    for (index, line) in markdown.lines().enumerate() {
        let trimmed = line.trim();
        match current.as_mut() {
            Some(block) if trimmed.starts_with("```") => {
                blocks.push(Block {
                    line: block.line,
                    text: std::mem::take(&mut block.text),
                });
                current = None;
            }
            Some(block) => {
                block.text.push_str(line);
                block.text.push('\n');
            }
            None if trimmed == "```toml" => {
                current = Some(Block {
                    line: index + 1,
                    text: String::new(),
                });
            }
            None => {}
        }
    }
    blocks
}

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "contributing") {
                continue;
            }
            markdown_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
}

fn user_docs() -> Vec<PathBuf> {
    let root = workspace_root();
    let mut files = vec![root.join("README.md")];
    markdown_files(&root.join("docs"), &mut files);
    files.sort();
    files
}

fn starter() -> toml::Value {
    toml::from_str(&read(&workspace_root().join("totem.example.toml")))
        .expect("totem.example.toml is valid TOML")
}

fn load(value: &toml::Value, env: fn(&str) -> Option<String>) -> Result<DaemonConfig, String> {
    let text = toml::to_string(value).map_err(|err| err.to_string())?;
    DaemonConfig::from_toml_str_with_env(&text, env).map_err(|err| err.to_string())
}

#[test]
fn starter_config_loads_with_no_environment_variables() {
    let raw = read(&workspace_root().join("totem.example.toml"));
    let config = DaemonConfig::from_toml_str_with_env(&raw, no_env)
        .unwrap_or_else(|err| panic!("totem.example.toml must load with no environment: {err}"));
    assert_eq!(config.daemon.bind_addr.port(), 8787);
    assert!(
        config.daemon.bind_addr.ip().is_loopback(),
        "the starter listens on this computer only"
    );
    assert!(config.daemon.root_token.is_none() && config.daemon.root_token_file.is_none());
    assert!(config.vault.as_ref().is_some_and(|vault| vault.enabled && vault.passphrase.is_none()));
    assert!(
        raw.lines().count() <= 60,
        "totem.example.toml is a short starter; the full reference lives in docs/"
    );
}

#[test]
fn packaged_configs_load_with_no_environment_variables() {
    let root = workspace_root();
    for (file, all_interfaces) in [
        ("deploy/docker/totem.toml", true),
        ("deploy/systemd/totem.toml", false),
    ] {
        let raw = read(&root.join(file));
        let config = DaemonConfig::from_toml_str_with_env(&raw, no_env)
            .unwrap_or_else(|err| panic!("{file} must load with no environment: {err}"));
        assert_eq!(config.daemon.bind_addr.port(), 8787, "{file}");
        assert_eq!(config.daemon.bind_addr.ip().is_unspecified(), all_interfaces, "{file}");
        assert_eq!(config.daemon.data_dir, Path::new("/var/lib/totem"), "{file}");
    }
}

#[test]
fn every_toml_example_in_the_docs_loads() {
    let root = workspace_root();
    let base = starter();
    let mut checked = 0;
    let mut failures = Vec::new();
    for file in user_docs() {
        let shown = file.strip_prefix(&root).unwrap_or(&file).display().to_string();
        for block in toml_blocks(&read(&file)) {
            checked += 1;
            let snippet: toml::Value = match toml::from_str(&block.text) {
                Ok(value) => value,
                Err(err) => {
                    failures.push(format!("{shown}:{}: not valid TOML: {err}", block.line));
                    continue;
                }
            };
            let mut merged = base.clone();
            merge(&mut merged, snippet);
            if let Err(err) = load(&merged, placeholder_env) {
                failures.push(format!("{shown}:{}: {err}", block.line));
            }
        }
    }
    assert!(checked >= 40, "expected the docs to carry their examples, found {checked}");
    assert!(failures.is_empty(), "documented examples that do not load:\n{}", failures.join("\n"));
}

#[test]
fn every_section_has_a_reference_entry() {
    let docs = workspace_root().join("docs");
    let reference = read(&docs.join("integrations.md")) + &read(&docs.join("configuration.md"));
    let missing: Vec<&str> = INTEGRATION_IDS
        .iter()
        .chain(HUB_SECTIONS)
        .copied()
        .filter(|id| !reference.contains(&format!("`[{id}]`")))
        .collect();
    assert!(
        missing.is_empty(),
        "add a reference entry (with the heading line `[<id>]`) for: {missing:?}"
    );
}

/// How the app titles each catalog category, as the README's integrations table uses them.
const CATEGORY_LABELS: &[(&str, &str)] = &[
    ("Lights", "lights"),
    ("Bridges and hubs", "hubs"),
    ("Climate", "climate"),
    ("Energy", "energy"),
    ("Security", "security"),
    ("Sensors", "sensors"),
    ("Media", "media"),
    ("Other", "other"),
];

/// Pure: the cells of every body row of the first table under the `## <heading>` heading.
fn table_rows(markdown: &str, heading: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut in_section = false;
    let mut seen_separator = false;
    for line in markdown.lines() {
        if let Some(title) = line.strip_prefix("## ") {
            if in_section {
                break;
            }
            in_section = title.trim() == heading;
            continue;
        }
        if !in_section {
            continue;
        }
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            if seen_separator {
                break;
            }
            continue;
        }
        let cells: Vec<String> = trimmed
            .trim_matches('|')
            .split('|')
            .map(|cell| cell.trim().to_string())
            .collect();
        if cells.iter().all(|cell| cell.chars().all(|c| c == '-' || c == ':')) {
            seen_separator = true;
        } else if seen_separator {
            rows.push(cells);
        }
    }
    rows
}

#[test]
fn readme_integrations_table_matches_the_catalog() {
    use std::collections::{BTreeMap, BTreeSet};
    use totem_daemon::catalog::spec;
    use totem_protocol::AddMethod;
    use totem_daemon::integrations::display_name;

    let specs: Vec<_> = INTEGRATION_IDS.iter().filter_map(|id| spec(id)).collect();
    let mut by_category: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for entry in &specs {
        by_category
            .entry(entry.category)
            .or_default()
            .insert(display_name(entry.id).to_string());
    }

    let readme = read(&workspace_root().join("README.md"));
    let rows = table_rows(&readme, "Integrations");
    let mut listed = BTreeSet::new();
    for row in &rows {
        let [label, count, names] = row.as_slice() else {
            panic!("README integrations row should have three cells: {row:?}");
        };
        let category = CATEGORY_LABELS
            .iter()
            .find(|(shown, _)| shown == label)
            .map(|(_, category)| *category)
            .unwrap_or_else(|| panic!("README category {label:?} is not one the app shows"));
        listed.insert(category);
        let names: BTreeSet<String> = names.split(", ").map(str::to_string).collect();
        let expected = by_category.get(category).cloned().unwrap_or_default();
        assert_eq!(names, expected, "README row {label:?} should list the catalog's integrations");
        assert_eq!(count, &expected.len().to_string(), "README count for {label:?}");
    }
    let categories: BTreeSet<&str> = by_category.keys().copied().collect();
    assert_eq!(listed, categories, "README should have one row per catalog category");

    let count = |method: AddMethod| specs.iter().filter(|entry| entry.add_method() == method).count();
    let (forms, pairings, files) = (
        count(AddMethod::Form),
        count(AddMethod::Pairing),
        count(AddMethod::ConfigFile),
    );
    for (file, phrases) in [
        (
            "README.md",
            vec![
                format!("{} integrations, by the category", specs.len()),
                format!("{} are added from the app: {forms} with a", forms + pairings),
                format!("The other {files}"),
            ],
        ),
        (
            "docs/integrations.md",
            vec![format!("{forms} are added with a short form"), format!("The other {files} need")],
        ),
    ] {
        let text = read(&workspace_root().join(file)).split_whitespace().collect::<Vec<_>>().join(" ");
        for phrase in phrases {
            assert!(text.contains(&phrase), "{file} should say {phrase:?}, to match the catalog");
        }
    }
}

#[test]
fn table_rows_reads_the_first_table_under_a_heading() {
    let doc = "## Other\n| a | b |\n| --- | --- |\n| x | y |\n## Integrations\nText.\n\n| A | B |\n| --- | --- |\n| 1 | p, q |\n| 2 | r |\n\nAfter.\n| 9 | 9 |\n";
    assert_eq!(
        table_rows(doc, "Integrations"),
        vec![vec!["1".to_string(), "p, q".to_string()], vec!["2".to_string(), "r".to_string()]]
    );
}

/// Pure: the targets of every inline Markdown link and image outside fenced code blocks.
fn link_targets(markdown: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("](") {
            let after = &rest[start + 2..];
            let Some(end) = after.find(')') else { break };
            targets.push(after[..end].trim().to_string());
            rest = &after[end..];
        }
    }
    targets
}

/// Pure: the anchor GitHub gives a heading: lower case, punctuation dropped, spaces to dashes.
fn heading_anchor(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

fn anchors(markdown: &str) -> Vec<String> {
    let mut in_fence = false;
    let mut found = Vec::new();
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence && line.starts_with('#') {
            found.push(heading_anchor(line.trim_start_matches('#')));
        }
    }
    found
}

#[test]
fn every_relative_link_in_the_docs_resolves() {
    let root = workspace_root();
    let mut files = vec![root.join("README.md")];
    let mut docs = Vec::new();
    collect_all_markdown(&root.join("docs"), &mut docs);
    files.extend(docs);
    let mut broken = Vec::new();
    for file in &files {
        let text = read(file);
        let dir = file.parent().expect("a file has a folder");
        for target in link_targets(&text) {
            if target.starts_with("http://") || target.starts_with("https://") || target.starts_with("mailto:") {
                continue;
            }
            let (path_part, anchor) = match target.split_once('#') {
                Some((path, anchor)) => (path, Some(anchor)),
                None => (target.as_str(), None),
            };
            let resolved = if path_part.is_empty() { file.clone() } else { dir.join(path_part) };
            let shown = file.strip_prefix(&root).unwrap_or(file).display().to_string();
            if !resolved.exists() {
                broken.push(format!("{shown}: {target} (no such file)"));
                continue;
            }
            if let Some(anchor) = anchor {
                if resolved.extension().is_some_and(|ext| ext == "md")
                    && !anchors(&read(&resolved)).iter().any(|found| found == anchor)
                {
                    broken.push(format!("{shown}: {target} (no such heading)"));
                }
            }
        }
    }
    assert!(broken.is_empty(), "broken links:\n{}", broken.join("\n"));
}

fn collect_all_markdown(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_all_markdown(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
}

#[test]
fn install_docs_and_packaging_have_no_em_dash_or_middle_dot() {
    let root = workspace_root();
    let mut files = vec![
        root.join("README.md"),
        root.join("CHANGELOG.md"),
        root.join("SECURITY.md"),
        root.join("totem.example.toml"),
        root.join("Dockerfile"),
        root.join("compose.yaml"),
        root.join("deploy/install.sh"),
        root.join("deploy/uninstall.sh"),
        root.join("deploy/systemd/totem.service"),
        root.join("deploy/systemd/totem.toml"),
        root.join("deploy/docker/totem.toml"),
    ];
    collect_all_markdown(&root.join("docs"), &mut files);
    let mut found = Vec::new();
    for file in &files {
        for (index, line) in read(file).lines().enumerate() {
            if line.contains('\u{2014}') || line.contains('\u{00B7}') {
                let shown = file.strip_prefix(&root).unwrap_or(file).display().to_string();
                found.push(format!("{shown}:{}", index + 1));
            }
        }
    }
    assert!(found.is_empty(), "em dash or middle dot in:\n{}", found.join("\n"));
}

#[test]
fn links_and_anchors_are_read_like_github() {
    assert_eq!(
        link_targets("See [a](a.md) and ![b](images/b.png).\n```\n[c](c.md)\n```\n"),
        vec!["a.md".to_string(), "images/b.png".to_string()]
    );
    assert_eq!(heading_anchor(" 4. Store the key or password"), "4-store-the-key-or-password");
    assert_eq!(heading_anchor("Battery backup (UPS)"), "battery-backup-ups");
    assert_eq!(heading_anchor("Device discovery and Apple Home"), "device-discovery-and-apple-home");
}

#[test]
fn toml_blocks_are_found_with_their_line_numbers() {
    let doc = "intro\n```toml\n[hue]\nenabled = true\n```\ntext\n```sh\nls\n```\n```toml\n[sun]\n```\n";
    let blocks = toml_blocks(doc);
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].line, 2);
    assert_eq!(blocks[0].text, "[hue]\nenabled = true\n");
    assert_eq!(blocks[1].line, 10);
    assert_eq!(blocks[1].text, "[sun]\n");
}

#[test]
fn merge_overlays_tables_and_replaces_values() {
    let mut base: toml::Value = toml::from_str("[daemon]\nbus_id = \"home\"\nlog_level = \"info\"\n").unwrap();
    let over: toml::Value = toml::from_str("[daemon]\nlog_level = \"debug\"\n[sun]\nenabled = true\n").unwrap();
    merge(&mut base, over);
    assert_eq!(base["daemon"]["bus_id"].as_str(), Some("home"));
    assert_eq!(base["daemon"]["log_level"].as_str(), Some("debug"));
    assert_eq!(base["sun"]["enabled"].as_bool(), Some(true));
}
