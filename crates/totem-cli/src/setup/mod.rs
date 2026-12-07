//! `totem integrations ...`: see, add, change, turn off and remove integrations from the
//! terminal, through the same hub routes the app's **Settings > Integrations** uses.
//!
//! Only the hub's own access token may change integrations. Passwords and keys are never
//! read from the command line: they come from an environment variable named with
//! `--secret-env`, from standard input with `--secret-stdin`, or from a prompt that does not
//! echo. They are never printed.

pub mod form;

use std::io::{BufRead, Write};
use std::time::Duration;

use serde_json::{json, Value};
use totem_client::AdminCallError;
use totem_protocol::{
    AddIntegrationRequest, AddMethod, CatalogEntry, CatalogState, ChangeIntegrationRequest,
    ContinuePairingRequest, HomekitPairingResponse, IntegrationChangeResponse, IntegrationState,
    IntegrationStatus, PairingIntegration, PairingResponse, PairingState, SettingsSource,
};

use crate::cli::{IntegrationName, IntegrationsCommand, SettingArgs};
use crate::everyday::Hub;
use crate::format::{sanitize_terminal, write_json};
use crate::home::text;
use crate::problem::{self, Problem};
use form::{Slot, Values};

type Done = Result<(), Problem>;

/// What a command needs from outside the hub: standard input, whether a person is at the
/// terminal, and the environment.
pub struct Console<'a, R: BufRead> {
    pub input: &'a mut R,
    /// A person can answer prompts: standard input is a terminal and `--json` is off.
    pub interactive: bool,
    pub env: &'a dyn Fn(&str) -> Option<String>,
}

/// How long `totem` waits for a pairing to finish once the person has done the step.
const PAIRING_WAIT: Duration = Duration::from_secs(90);

fn io(err: std::io::Error) -> Problem {
    Problem::failed("output_failed", format!("Couldn't write the output: {err}."))
}

fn print<W: Write>(out: &mut W, text: &str) -> Done {
    out.write_all(text.as_bytes()).map_err(io)
}

fn json_out<W: Write>(out: &mut W, value: &Value) -> Done {
    write_json(out, value).map_err(io)
}

/// A failed call as a problem, with the setting it is about named the command line's way.
fn admin_problem(hub: &Hub, entry: Option<&CatalogEntry>, err: AdminCallError) -> Problem {
    let base = problem::from_client(&err.error, &hub.conn.url, hub.conn.problem.as_deref());
    let Some(field) = err.field.as_deref().map(form::cli_field) else {
        return base;
    };
    let label = entry
        .and_then(|entry| Slot::parse(&field).ok().and_then(|slot| form::field_for(entry, &slot).ok()))
        .map(|f| format!(" ({})", f.label))
        .unwrap_or_default();
    let mut problem = base.with_field(Some(field.clone()));
    if !hub.json {
        problem.message = format!("{field}{label}: {}", problem.message);
    }
    problem
}

async fn catalog(hub: &Hub) -> Result<Vec<CatalogEntry>, Problem> {
    hub.client
        .integration_catalog()
        .await
        .map(|c| c.integrations)
        .map_err(|e| admin_problem(hub, None, e))
}

/// Runs one `totem integrations` subcommand.
pub async fn run<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    command: &IntegrationsCommand,
    console: &mut Console<'_, R>,
    out: &mut W,
    err: &mut E,
) -> Done {
    match command {
        IntegrationsCommand::Available { words } => available(hub, words, out).await,
        IntegrationsCommand::Found => found(hub, out).await,
        IntegrationsCommand::Add {
            integration,
            found,
            settings,
        } => add(hub, integration, found.as_deref(), settings, console, out, err).await,
        IntegrationsCommand::Continue { pairing } => continue_pairing(hub, pairing, out).await,
        IntegrationsCommand::Cancel { pairing } => cancel_pairing(hub, pairing, out).await,
        IntegrationsCommand::Settings(name) => settings(hub, name, out).await,
        IntegrationsCommand::Change { name, settings, clear, remove, add } => {
            change(hub, name, settings, clear, ListChanges { remove, add }, console, out).await
        }
        IntegrationsCommand::Off(name) => turn(hub, name, false, out).await,
        IntegrationsCommand::On(name) => turn(hub, name, true, out).await,
        IntegrationsCommand::Remove { name, yes } => remove(hub, name, *yes, console, out, err).await,
        IntegrationsCommand::AppleHome => apple_home(hub, out).await,
    }
}

// ---------------------------------------------------------------------------------------
// available, found
// ---------------------------------------------------------------------------------------

fn state_words(entry: &CatalogEntry) -> &'static str {
    match entry.state {
        CatalogState::NotAdded if !entry.allowed && entry.add != AddMethod::ConfigFile => "Not allowed on this hub",
        CatalogState::NotAdded => "Not added",
        CatalogState::Added => "Added",
        CatalogState::AddedInConfigFile => "Added in totem.toml",
    }
}

async fn available<W: Write>(hub: &Hub, words: &[String], out: &mut W) -> Done {
    let all = catalog(hub).await?;
    let list: Vec<&CatalogEntry> = if words.is_empty() { all.iter().collect() } else { form::search(&all, words) };
    if hub.json {
        return json_out(out, &json!({ "integrations": list }));
    }
    if list.is_empty() {
        return print(
            out,
            &format!(
                "Nothing matches \"{}\". Run `totem integrations available` to see everything this hub can add.\n",
                words.join(" ")
            ),
        );
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|e| {
            vec![
                e.name.clone(),
                e.id.clone(),
                form::category_label(&e.category).to_owned(),
                form::how_added(e.add).to_owned(),
                state_words(e).to_owned(),
            ]
        })
        .collect();
    let mut text = text::table(&["Integration", "Id", "Category", "How it is added", "State"], &rows);
    if let [one] = list.as_slice() {
        text.push('\n');
        text.push_str(&details(one));
    } else {
        text.push_str("\nRun `totem integrations available <name>` to see what one needs.\n");
    }
    print(out, &text)
}

/// What adding one integration takes, for a person reading the terminal.
fn details(entry: &CatalogEntry) -> String {
    let mut lines = vec![format!("{}: {}", entry.name, entry.summary)];
    if entry.add == AddMethod::ConfigFile || !entry.allowed {
        if let Some(reason) = &entry.blocked_reason {
            lines.push(reason.clone());
        }
        return lines.join("\n") + "\n";
    }
    if entry.fields.is_empty() {
        lines.push("Settings: none.".to_owned());
    } else {
        lines.push("Settings:".to_owned());
        lines.extend(form::describe_fields(&entry.fields).into_iter().map(|l| format!("  {l}")));
    }
    for step in &entry.steps {
        lines.push(format!(
            "Then: {}. {}",
            step.title,
            form::step_message(&step.message, "run the command totem prints")
        ));
    }
    lines.push(format!("Add it with: totem integrations add {}{}", entry.id, example_sets(entry)));
    lines.join("\n") + "\n"
}

fn example_sets(entry: &CatalogEntry) -> String {
    entry
        .fields
        .iter()
        .filter(|f| f.required && f.kind != totem_protocol::FieldKind::Secret)
        .map(|f| match f.kind {
            totem_protocol::FieldKind::Group => format!(" --set {}.1.<setting>=...", f.key),
            _ => format!(" --set {}=...", f.key),
        })
        .collect()
}

async fn found<W: Write>(hub: &Hub, out: &mut W) -> Done {
    let found = hub
        .client
        .found_integrations()
        .await
        .map_err(|e| admin_problem(hub, None, e))?
        .found;
    if hub.json {
        return json_out(out, &json!({ "found": found }));
    }
    if found.is_empty() {
        return print(
            out,
            "Nothing found on your network yet. Devices appear here as they announce themselves; \
             try again in a minute, or add one by its address with `totem integrations add`.\n",
        );
    }
    let names: std::collections::BTreeMap<String, String> = catalog(hub)
        .await
        .map(|all| all.into_iter().map(|e| (e.id, e.name)).collect())
        .unwrap_or_default();
    let rows: Vec<Vec<String>> = found
        .iter()
        .map(|f| {
            vec![
                f.found_id.clone(),
                f.name.clone(),
                names.get(&f.integration).cloned().unwrap_or_else(|| f.integration.clone()),
                f.address.clone(),
                f.model.clone().unwrap_or_default(),
                if f.already_added { "Added" } else { "Not added" }.to_owned(),
            ]
        })
        .collect();
    let mut text = text::table(&["Id", "Name", "Integration", "Address", "Model", "State"], &rows);
    text.push_str("\nAdd one with: totem integrations add --found <id>\n");
    print(out, &text)
}

// ---------------------------------------------------------------------------------------
// add, continue, cancel
// ---------------------------------------------------------------------------------------

/// Reads one line from standard input, without the line ending.
fn read_line<R: BufRead>(input: &mut R) -> Result<String, Problem> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| Problem::failed("input_failed", format!("Couldn't read standard input: {e}.")))?;
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

/// Turns terminal echo off and back on, so a typed password is not shown.
struct HiddenInput;

impl HiddenInput {
    fn start() -> Self {
        let _ = std::process::Command::new("stty")
            .arg("-echo")
            .stdin(std::process::Stdio::inherit())
            .status();
        Self
    }
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        let _ = std::process::Command::new("stty")
            .arg("echo")
            .stdin(std::process::Stdio::inherit())
            .status();
    }
}

fn ask_hidden<R: BufRead, E: Write>(input: &mut R, err: &mut E, prompt: &str) -> Result<String, Problem> {
    let _ = write!(err, "{prompt}: ");
    let _ = err.flush();
    let value = {
        let _hidden = HiddenInput::start();
        read_line(input)?
    };
    let _ = writeln!(err);
    Ok(value)
}

/// Reads the passwords and keys from `--secret-env`, `--secret-stdin` and, when `ask` is
/// set, a prompt for each required one still missing.
fn gather_secrets<R: BufRead, E: Write>(
    entry: &CatalogEntry,
    values: &mut Values,
    args: &SettingArgs,
    console: &mut Console<'_, R>,
    err: &mut E,
    ask: bool,
) -> Done {
    for raw in &args.secret_env {
        let (key, variable) = form::assignment(raw, "--secret-env")?;
        let secret = (console.env)(variable.trim()).filter(|v| !v.is_empty()).ok_or_else(|| {
            Problem::usage(
                "secret_not_set",
                format!("The environment variable {} is not set, so {key} has no value.", variable.trim()),
            )
        })?;
        form::apply_secret(entry, values, &key, secret)?;
    }
    if let Some(key) = &args.secret_stdin {
        let secret = read_line(console.input)?;
        form::apply_secret(entry, values, key, secret)?;
    }
    if ask && console.interactive {
        for gap in form::missing(entry, values).into_iter().filter(|m| m.secret) {
            let secret = ask_hidden(console.input, err, &format!("{} ({})", gap.label, gap.key))?;
            form::apply_secret(entry, values, &gap.key, secret)?;
        }
    }
    Ok(())
}

/// The problem for required settings nobody gave, in one sentence: the terminal shows a
/// problem on one line.
fn missing_problem(entry: &CatalogEntry, gaps: &[form::Missing]) -> Problem {
    let named: Vec<String> = gaps
        .iter()
        .map(|m| {
            let help = m.help.trim().trim_end_matches('.');
            if help.is_empty() {
                format!("{} ({})", m.key, m.label)
            } else {
                format!("{} ({}: {help})", m.key, m.label)
            }
        })
        .collect();
    let flags: Vec<String> = gaps
        .iter()
        .map(|m| {
            if m.secret {
                format!("--secret-env {}=VARIABLE", m.key)
            } else {
                format!("--set {}=VALUE", m.key)
            }
        })
        .collect();
    let them = if gaps.len() == 1 { "it" } else { "them" };
    Problem::usage(
        "missing_setting",
        format!(
            "{} needs {}. Give {them} with {}.",
            entry.name,
            named.join(", and "),
            flags.join(" ")
        ),
    )
    .with_field(Some(gaps[0].key.clone()))
}

/// One line saying how an integration is doing after a change.
fn status_words(verb: &str, status: &IntegrationStatus) -> String {
    let name = &status.name;
    let detail = text::integration_detail(status, chrono::Utc::now().timestamp_millis());
    match status.state {
        IntegrationState::Running if detail.is_empty() => format!("{verb} {name}. It is running."),
        IntegrationState::Running => format!("{verb} {name}. It is running: {detail}."),
        // Nothing it reaches has answered yet: say only that, never that it is running.
        IntegrationState::Starting => format!(
            "{verb} {name}; waiting for its first answer. Run `totem integrations` in a moment to see \
             whether it answered."
        ),
        IntegrationState::Stopped => format!("{verb} {name}. It is turned off."),
        IntegrationState::Failed | IntegrationState::Retrying | IntegrationState::Unknown => {
            let why = if detail.is_empty() { String::new() } else { format!(": {detail}") };
            format!(
                "{verb} {name}, but it is not working yet{why}. The hub keeps trying; run `totem \
                 integrations` to follow it."
            )
        }
    }
}

/// `text` with its first letter in capitals.
fn capitalise(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// What to say when a device's name in `sets` (`key=value`) was typed with spaces around it or
/// a run of spaces inside: the hub keeps it tidied, and a name is never changed without a word.
fn names_note(sets: &[String]) -> &'static str {
    let tidied_one = sets.iter().filter_map(|raw| raw.split_once('=')).any(|(key, value)| {
        let key = key.trim();
        let tidied = value.split_whitespace().collect::<Vec<_>>().join(" ");
        (key == "name" || key.ends_with(".name")) && !tidied.is_empty() && tidied != value
    });
    if tidied_one { " The name was kept without the extra spaces you typed." } else { "" }
}

fn changed<W: Write>(hub: &Hub, out: &mut W, verb: &str, response: &IntegrationChangeResponse, after: &str) -> Done {
    if hub.json {
        return json_out(
            out,
            &json!({ "ok": true, "integration": response.integration, "source": response.source, "kept": response.kept }),
        );
    }
    let kept = response
        .kept
        .as_deref()
        .map(|sentence| format!("Note: {}.\n", capitalise(sentence)))
        .unwrap_or_default();
    print(out, &format!("{}{after}\n{kept}", status_words(verb, &response.integration)))
}

#[allow(clippy::too_many_arguments)]
async fn add<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    words: &[String],
    found_id: Option<&str>,
    args: &SettingArgs,
    console: &mut Console<'_, R>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let all = catalog(hub).await?;
    let mut values = Values::new();
    let entry = match found_id {
        Some(id) => {
            let found = hub
                .client
                .found_integrations()
                .await
                .map_err(|e| admin_problem(hub, None, e))?
                .found;
            let item = found.into_iter().find(|f| f.found_id == id).ok_or_else(|| {
                Problem::not_found(
                    "unknown_found",
                    format!("Nothing found has the id {id}. Run `totem integrations found` to see what the hub found."),
                )
            })?;
            let entry = all.iter().find(|e| e.id == item.integration).ok_or_else(|| {
                Problem::failed("unknown_integration", "The hub found a device it cannot add. Update totem and the hub.")
            })?;
            if !words.is_empty() && form::find_entry(&all, words)?.id != entry.id {
                return Err(Problem::usage(
                    "invalid_argument",
                    format!("{id} is a device for {}, not {}.", entry.name, words.join(" ")),
                ));
            }
            values = item.values;
            entry
        }
        None if words.is_empty() => {
            return Err(Problem::usage(
                "invalid_argument",
                "Name the integration to add, for example: totem integrations add sun, or start from \
                 a device the hub found with --found <id>.",
            ))
        }
        None => form::find_entry(&all, words)?,
    };

    if entry.state == CatalogState::Added || entry.state == CatalogState::AddedInConfigFile {
        let where_ = if entry.state == CatalogState::Added { "" } else { " in the hub's totem.toml file" };
        return Err(Problem::failed(
            "already_added",
            format!(
                "{} is already added{where_}. Run `totem integrations settings {}` to see it.",
                entry.name, entry.id
            ),
        ));
    }
    if entry.add == AddMethod::ConfigFile || !entry.allowed {
        let reason = entry
            .blocked_reason
            .clone()
            .unwrap_or_else(|| format!("{} is set up in the hub's totem.toml file.", entry.name));
        return Err(Problem::failed(
            "managed_by_config_file",
            format!("{reason} The guide: {}", guide_link(&entry.name)),
        ));
    }

    form::apply_settings(entry, &mut values, &args.set)?;
    gather_secrets(entry, &mut values, args, console, err, true)?;
    form::fill_defaults(entry, &mut values);
    let gaps = form::missing(entry, &values);
    if !gaps.is_empty() {
        return Err(missing_problem(entry, &gaps));
    }
    let request = AddIntegrationRequest {
        values,
        found_id: found_id.map(str::to_owned),
    };

    if entry.add == AddMethod::Pairing {
        let started = hub
            .client
            .start_pairing(&entry.id, &request)
            .await
            .map_err(|e| admin_problem(hub, Some(entry), e))?;
        return follow_pairing(hub, Some(entry), started, console, out, err).await;
    }

    let response = hub
        .client
        .add_integration(&entry.id, &request)
        .await
        .map_err(|e| admin_problem(hub, Some(entry), e))?;
    let after = if entry.id == "homekit" { apple_home_after_add(&response.integration) } else { "" };
    let after = format!("{}{after}", names_note(&args.set));
    changed(hub, out, "Added", &response, &after)
}

/// What to do next once Apple Home is added: scan the code while it runs, or move it to a
/// free port when another program holds its port.
fn apple_home_after_add(status: &IntegrationStatus) -> &'static str {
    let port_taken = status.message.as_deref().is_some_and(|message| message.contains("port is already in use"));
    if status.state == IntegrationState::Running {
        "\nRun `totem integrations apple-home` for the code to scan in the Home app."
    } else if port_taken {
        "\nTo use another port, run: totem integrations change homekit --set port=51827"
    } else {
        ""
    }
}

/// Polls a pairing until the hub is no longer talking to the device.
async fn settle(hub: &Hub, entry: Option<&CatalogEntry>, mut pairing: PairingResponse) -> Result<PairingResponse, Problem> {
    let deadline = tokio::time::Instant::now() + PAIRING_WAIT;
    while pairing.status == PairingState::Pairing {
        if tokio::time::Instant::now() >= deadline {
            return Err(Problem::failed(
                "pairing_slow",
                format!(
                    "The device has not answered yet. Run `totem integrations continue {}` to check again.",
                    pairing.pairing_id
                ),
            ));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        pairing = hub
            .client
            .pairing(&pairing.pairing_id)
            .await
            .map_err(|e| admin_problem(hub, entry, e))?;
    }
    Ok(pairing)
}

fn pairing_name(pairing: &PairingResponse, entry: Option<&CatalogEntry>) -> String {
    match (&pairing.integration, entry) {
        (PairingIntegration::Status(status), _) => status.name.clone(),
        (_, Some(entry)) => entry.name.clone(),
        (PairingIntegration::Id(id), None) => id.clone(),
    }
}

/// Shows what a pairing waits for and, with a person at the terminal, waits for them; then
/// goes on until it is done, failed or needs them again.
async fn follow_pairing<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    entry: Option<&CatalogEntry>,
    mut pairing: PairingResponse,
    console: &mut Console<'_, R>,
    out: &mut W,
    err: &mut E,
) -> Done {
    loop {
        pairing = settle(hub, entry, pairing).await?;
        match pairing.status {
            PairingState::Done => return pairing_done(hub, &pairing, entry, out),
            PairingState::Waiting if console.interactive => {
                if let Some(problem) = &pairing.error {
                    let _ = writeln!(err, "{}", sanitize_terminal(&form::step_message(&problem.message, "press Enter")));
                }
                if let Some(step) = &pairing.step {
                    let _ = writeln!(
                        err,
                        "{}: {}",
                        sanitize_terminal(&step.title),
                        sanitize_terminal(&form::step_message(&step.message, "press Enter"))
                    );
                }
                let _ = write!(err, "Press Enter when you have done it, or Ctrl-C to stop. ");
                let _ = err.flush();
                read_line(console.input)?;
                pairing = hub
                    .client
                    .continue_pairing(&pairing.pairing_id, &ContinuePairingRequest::default())
                    .await
                    .map_err(|e| admin_problem(hub, entry, e))?;
            }
            PairingState::Waiting => return pairing_waits(hub, &pairing, out),
            PairingState::Failed | PairingState::Cancelled | PairingState::Pairing => {
                return Err(pairing_failed(&pairing, entry))
            }
        }
    }
}

fn pairing_done<W: Write>(hub: &Hub, pairing: &PairingResponse, entry: Option<&CatalogEntry>, out: &mut W) -> Done {
    if hub.json {
        return json_out(out, &json!({ "ok": true, "pairing": pairing }));
    }
    let line = match &pairing.integration {
        PairingIntegration::Status(status) => status_words("Added", status),
        PairingIntegration::Id(_) => format!("Added {}.", pairing_name(pairing, entry)),
    };
    print(out, &format!("{line}\n"))
}

fn pairing_failed(pairing: &PairingResponse, entry: Option<&CatalogEntry>) -> Problem {
    let name = pairing_name(pairing, entry);
    match (&pairing.status, &pairing.error) {
        (PairingState::Cancelled, _) => Problem::failed("pairing_cancelled", format!("Pairing {name} was stopped. Nothing was added.")),
        (_, Some(problem)) => Problem::failed(&problem.code, sanitize_terminal(&problem.message)),
        _ => Problem::failed("pairing_failed", format!("Pairing {name} did not finish. Nothing was added; try again.")),
    }
}

/// Without a person at the terminal: say what they must do and the command that goes on.
fn pairing_waits<W: Write>(hub: &Hub, pairing: &PairingResponse, out: &mut W) -> Done {
    let next = format!("totem integrations continue {}", pairing.pairing_id);
    if hub.json {
        return json_out(out, &json!({ "ok": true, "pairing": pairing, "next": next }));
    }
    let mut lines = Vec::new();
    if let Some(problem) = &pairing.error {
        lines.push(form::step_message(&problem.message, "run the command below"));
    }
    if let Some(step) = &pairing.step {
        lines.push(format!(
            "{}: {}",
            step.title,
            form::step_message(&step.message, "run the command below")
        ));
    }
    lines.push(format!("When that is done, run: {next}"));
    lines.push(format!("To stop, run: totem integrations cancel {}", pairing.pairing_id));
    let text: Vec<String> = lines.iter().map(|l| sanitize_terminal(l)).collect();
    print(out, &(text.join("\n") + "\n"))
}

async fn continue_pairing<W: Write>(hub: &Hub, pairing_id: &str, out: &mut W) -> Done {
    let pairing = hub
        .client
        .continue_pairing(pairing_id, &ContinuePairingRequest::default())
        .await
        .map_err(|e| admin_problem(hub, None, e))?;
    let pairing = settle(hub, None, pairing).await?;
    match pairing.status {
        PairingState::Done => pairing_done(hub, &pairing, None, out),
        PairingState::Waiting => {
            pairing_waits(hub, &pairing, out)?;
            match &pairing.error {
                // Not done yet: the step must be done again.
                Some(problem) => Err(Problem::failed(&problem.code, "The pairing is still waiting.")),
                None => Ok(()),
            }
        }
        _ => Err(pairing_failed(&pairing, None)),
    }
}

async fn cancel_pairing<W: Write>(hub: &Hub, pairing_id: &str, out: &mut W) -> Done {
    let pairing = hub
        .client
        .cancel_pairing(pairing_id)
        .await
        .map_err(|e| admin_problem(hub, None, e))?;
    if hub.json {
        return json_out(out, &json!({ "ok": true, "pairing": pairing }));
    }
    print(out, "Stopped. Nothing was added.\n")
}

// ---------------------------------------------------------------------------------------
// settings, change, off, on, remove
// ---------------------------------------------------------------------------------------

fn named<'a>(all: &'a [CatalogEntry], name: &IntegrationName) -> Result<&'a CatalogEntry, Problem> {
    form::find_entry(all, &name.integration)
}

async fn settings<W: Write>(hub: &Hub, name: &IntegrationName, out: &mut W) -> Done {
    let all = catalog(hub).await?;
    let entry = named(&all, name)?;
    let saved = hub
        .client
        .integration_settings(&entry.id)
        .await
        .map_err(|e| admin_problem(hub, Some(entry), e))?;
    if hub.json {
        return json_out(out, &json!({ "name": entry.name, "settings": saved }));
    }
    let pairs: Vec<(&str, String)> = vec![
        ("Integration", format!("{} ({})", entry.name, entry.id)),
        (
            "Set up in",
            match saved.source {
                SettingsSource::App => "The app or totem".to_owned(),
                SettingsSource::ConfigFile => "The hub's totem.toml file: change it there, then restart the hub".to_owned(),
            },
        ),
        ("Turned", if saved.enabled { "On" } else { "Off" }.to_owned()),
    ];
    let lines = form::settings_lines_with_secrets(&saved.values, &saved.secrets);
    let mut text = text::pairs(&pairs);
    if !lines.is_empty() {
        text.push_str("\nSettings\n");
        for (key, value) in lines {
            text.push_str(&format!("  {key} = {}\n", sanitize_terminal(&value)));
        }
    }
    print(out, &text)
}

/// What `totem integrations change` was asked to do to the lists: devices to remove, and
/// settings of one device to add to each list.
struct ListChanges<'a> {
    remove: &'a [String],
    add: &'a [String],
}

#[allow(clippy::too_many_arguments)]
async fn change<R: BufRead, W: Write>(
    hub: &Hub,
    name: &IntegrationName,
    args: &SettingArgs,
    clear: &[String],
    lists: ListChanges<'_>,
    console: &mut Console<'_, R>,
    out: &mut W,
) -> Done {
    if args.set.is_empty()
        && args.secret_env.is_empty()
        && args.secret_stdin.is_none()
        && clear.is_empty()
        && lists.remove.is_empty()
        && lists.add.is_empty()
    {
        return Err(Problem::usage(
            "nothing_to_change",
            "Say what to change, for example: totem integrations change weather --set latitude=48.85",
        ));
    }
    let all = catalog(hub).await?;
    let entry = named(&all, name)?;
    let saved = hub
        .client
        .integration_settings(&entry.id)
        .await
        .map_err(|e| admin_problem(hub, Some(entry), e))?;
    // A list of devices is sent whole: start each touched list from what is saved.
    let mut values = Values::new();
    // A device renamed on the hub is removed by the name the device list shows, too.
    let shown = if lists.remove.is_empty() {
        Vec::new()
    } else {
        hub.client.list_devices().await.map(|listed| listed.devices).unwrap_or_default()
    };
    let removals = lists
        .remove
        .iter()
        .map(|raw| form::removal_shown(entry, &saved.values, raw, &shown))
        .collect::<Result<Vec<_>, _>>()?;
    let touched: Vec<String> = args
        .set
        .iter()
        .chain(args.secret_env.iter())
        .chain(args.secret_stdin.iter())
        .chain(lists.add.iter())
        .filter_map(|raw| raw.split(['=', '.']).next().map(str::to_owned))
        .chain(removals.iter().map(|(list, _)| list.clone()))
        .collect();
    for key in touched {
        if let Some(list @ Value::Array(_)) = saved.values.get(&key) {
            values.insert(key, list.clone());
        }
    }
    // Numbers in --set and --remove are the ones `settings` shows; removed devices leave after
    // the settings are applied, and an added one goes at the end.
    form::apply_settings(entry, &mut values, &args.set)?;
    form::remove_items(&mut values, &removals);
    let (added, numbers) = form::additions(&values, lists.add)?;
    form::apply_settings(entry, &mut values, &added)?;
    let secrets = SettingArgs {
        set: Vec::new(),
        secret_env: args
            .secret_env
            .iter()
            .map(|raw| match raw.split_once('=') {
                Some((key, variable)) => form::numbered_new(key.trim(), &numbers).map(|key| format!("{key}={variable}")),
                None => Ok(raw.clone()),
            })
            .collect::<Result<_, _>>()?,
        secret_stdin: args.secret_stdin.as_deref().map(|key| form::numbered_new(key, &numbers)).transpose()?,
    };
    let mut sink = std::io::sink();
    gather_secrets(entry, &mut values, &secrets, console, &mut sink, false)?;
    let clear_secrets = clear
        .iter()
        .map(|key| form::saved_secret_key(entry, &saved.values, key))
        .collect::<Result<Vec<_>, _>>()?;
    let response = hub
        .client
        .change_integration(
            &entry.id,
            &ChangeIntegrationRequest {
                values: Some(values),
                enabled: None,
                clear_secrets,
            },
        )
        .await
        .map_err(|e| admin_problem(hub, Some(entry), e))?;
    let typed: Vec<String> = args.set.iter().chain(lists.add.iter()).cloned().collect();
    changed(hub, out, "Changed", &response, names_note(&typed))
}

async fn turn<W: Write>(hub: &Hub, name: &IntegrationName, on: bool, out: &mut W) -> Done {
    let all = catalog(hub).await?;
    let entry = named(&all, name)?;
    let response = hub
        .client
        .change_integration(
            &entry.id,
            &ChangeIntegrationRequest {
                values: None,
                enabled: Some(on),
                clear_secrets: Vec::new(),
            },
        )
        .await
        .map_err(|e| admin_problem(hub, Some(entry), e))?;
    if on {
        return changed(hub, out, "Turned on", &response, "");
    }
    let after = format!(
        "\nIts settings are kept. Run `totem integrations on {}` to start it again.",
        entry.id
    );
    if hub.json {
        return changed(hub, out, "Turned off", &response, "");
    }
    print(out, &format!("Turned off {}.{after}\n", response.integration.name))
}

async fn remove<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    name: &IntegrationName,
    yes: bool,
    console: &mut Console<'_, R>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let all = catalog(hub).await?;
    let entry = named(&all, name)?;
    // One set up in totem.toml can only be removed there: say so before asking to confirm.
    if let Ok(saved) = hub.client.integration_settings(&entry.id).await {
        if saved.source == SettingsSource::ConfigFile {
            return Err(Problem::failed(
                "set_in_config_file",
                format!(
                    "{} is set up in the hub's totem.toml file, so it can't be removed from here. \
                     Delete its [{}] section there (or set enabled = false in it), then restart \
                     the hub.",
                    entry.name, entry.id
                ),
            ));
        }
    }
    if !yes {
        if !console.interactive {
            return Err(Problem::usage(
                "confirm_remove",
                format!(
                    "Removing {} deletes its settings, saved passwords and devices. To remove it, \
                     run: totem integrations remove {} --yes",
                    entry.name, entry.id
                ),
            ));
        }
        let _ = write!(
            err,
            "Remove {}? This deletes its settings, saved passwords and devices. Type yes to remove it: ",
            entry.name
        );
        let _ = err.flush();
        if !read_line(console.input)?.trim().eq_ignore_ascii_case("yes") {
            return Err(Problem::failed("cancelled", "Nothing was removed."));
        }
    }
    let removed = hub
        .client
        .remove_integration(&entry.id)
        .await
        .map_err(|e| admin_problem(hub, Some(entry), e))?;
    if hub.json {
        return json_out(out, &json!({ "ok": true, "id": removed.id, "removed": removed.removed }));
    }
    print(out, &format!("Removed {}. Its settings, saved passwords and devices are gone.\n", entry.name))
}

// ---------------------------------------------------------------------------------------
// Apple Home
// ---------------------------------------------------------------------------------------

/// The setup link as a QR code drawn with text, the way `totemd homekit` draws it.
pub fn qr_text(setup_uri: &str) -> Option<String> {
    let code = qrcode::QrCode::with_error_correction_level(setup_uri.as_bytes(), qrcode::EcLevel::M).ok()?;
    Some(
        code.render::<char>()
            .quiet_zone(true)
            .module_dimensions(2, 1)
            .dark_color('#')
            .light_color(' ')
            .build(),
    )
}

/// Why the code cannot be shown, from Apple Home's saved settings (`None` when it is not
/// added). The hub only gives the code while Apple Home is on.
fn apple_home_unavailable(settings: Option<(bool, SettingsSource)>, hub_said: Problem) -> Problem {
    match settings {
        None => Problem::not_found(
            "not_added",
            "Apple Home is not added to this hub. To add it, run: totem integrations add homekit",
        ),
        Some((false, SettingsSource::App)) => Problem::failed(
            "turned_off",
            "Apple Home is turned off. To start it, run: totem integrations on homekit",
        ),
        Some((false, SettingsSource::ConfigFile)) => Problem::failed(
            "turned_off",
            "Apple Home is turned off in the hub's totem.toml file. Set enabled = true under [homekit] there, then restart the hub.",
        ),
        Some((true, _)) => hub_said,
    }
}

/// A warning for a code shown while the bridge cannot be reached, or `None` while it runs.
fn apple_home_not_listening(status: Option<&IntegrationStatus>) -> Option<String> {
    let status = status?;
    let detail = text::integration_detail(status, chrono::Utc::now().timestamp_millis());
    let why = if detail.is_empty() { String::new() } else { format!(": {detail}") };
    match status.state {
        IntegrationState::Running => None,
        IntegrationState::Starting => Some(
            "Apple Home is still starting. Run `totem integrations` to check it before you scan the code.".to_string(),
        ),
        IntegrationState::Stopped => Some(
            "Apple Home is turned off, so the Home app cannot reach it. To start it, run: totem integrations on homekit"
                .to_string(),
        ),
        IntegrationState::Failed | IntegrationState::Retrying | IntegrationState::Unknown => Some(format!(
            "Apple Home is not working yet{why}. The Home app cannot reach it until it is; run `totem integrations` to follow it."
        )),
    }
}

/// Shown instead of the code while pairing is locked after too many wrong codes: the code
/// would not work, so it is not offered.
fn apple_home_locked(details: &HomekitPairingResponse) -> Option<Problem> {
    details.locked.then(|| {
        Problem::failed(
            "pairing_locked",
            "Apple Home pairing is locked after too many wrong codes, so no Home app can add the hub with its code. To get a new code, run totem integrations remove homekit, then totem integrations add homekit.",
        )
    })
}

async fn apple_home<W: Write>(hub: &Hub, out: &mut W) -> Done {
    let details = match hub.client.homekit_pairing().await {
        Ok(details) => details,
        Err(e) => {
            let hub_said = admin_problem(hub, None, e);
            if hub_said.exit != problem::Exit::NotFound {
                return Err(hub_said);
            }
            // The hub answers "not added" for a turned-off Apple Home too; its settings tell
            // the two apart.
            let settings = hub
                .client
                .integration_settings("homekit")
                .await
                .ok()
                .map(|settings| (settings.enabled, settings.source));
            return Err(apple_home_unavailable(settings, hub_said));
        }
    };
    if hub.json {
        return json_out(out, &json!(details));
    }
    if let Some(locked) = apple_home_locked(&details) {
        return Err(locked);
    }
    let status = hub
        .client
        .list_integrations()
        .await
        .ok()
        .and_then(|list| list.integrations.into_iter().find(|status| status.id == "homekit"));
    let mut text = format!("Apple Home pairing code: {}\n", sanitize_terminal(&details.setup_code));
    if let Some(qr) = qr_text(&details.setup_uri) {
        text.push('\n');
        text.push_str(&qr);
        text.push('\n');
    }
    text.push_str("\nIn the Home app, tap Add Accessory, then scan the code or type the numbers.\n");
    if details.paired {
        text.push_str("This hub is already added to Apple Home.\n");
    }
    if let Some(warning) = apple_home_not_listening(status.as_ref()) {
        text.push('\n');
        text.push_str(&warning);
        text.push('\n');
    }
    print(out, &text)
}

/// Where the integrations guide is published, readable from any machine.
const GUIDE: &str = "https://github.com/anomalyco/totem/blob/dev/docs/integrations.md";

/// The link to an integration's own section of the guide, from the name people see.
fn guide_link(name: &str) -> String {
    let anchor: String = name
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect();
    format!("{GUIDE}#{anchor}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_device_name_kept_without_spaces_typed_around_it_says_so() {
        let sets = |raw: &[&str]| raw.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>();
        assert_eq!(
            super::names_note(&sets(&["switches.1.name=  Lead"])),
            " The name was kept without the extra spaces you typed."
        );
        assert_eq!(
            super::names_note(&sets(&["switches.2.name=Porch   light"])),
            " The name was kept without the extra spaces you typed."
        );
        assert_eq!(super::names_note(&sets(&["switches.1.name=Lead", "latitude= 48.85"])), "");
    }

    #[test]
    fn a_guide_is_a_link_to_the_integrations_own_section() {
        assert_eq!(
            guide_link("Schedules"),
            "https://github.com/anomalyco/totem/blob/dev/docs/integrations.md#schedules"
        );
        assert_eq!(guide_link("Battery backup (UPS)"), format!("{GUIDE}#battery-backup-ups"));
        let guide = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("docs/integrations.md"),
        )
        .expect("the guide");
        for name in [
            "Schedules", "Alarm panel", "Webhooks and web polling", "Notifications", "Presence",
            "Energy", "Voice control", "Adaptive lighting", "Power estimates",
        ] {
            assert!(guide.lines().any(|line| line == format!("### {name}")), "{name} has a section");
        }
    }

    use super::*;

    fn status(state: IntegrationState, message: Option<&str>) -> IntegrationStatus {
        IntegrationStatus {
            id: "weather".into(),
            name: "Weather".into(),
            state,
            message: message.map(str::to_owned),
            since_ms: 0,
            retry_at_ms: None,
        }
    }

    #[test]
    fn a_change_says_how_the_integration_is_doing() {
        assert_eq!(status_words("Added", &status(IntegrationState::Running, None)), "Added Weather. It is running.");
        let retrying = status_words("Added", &status(IntegrationState::Retrying, Some("Could not connect.")));
        assert!(retrying.starts_with("Added Weather, but it is not working yet: Could not connect."), "{retrying}");
        assert_eq!(status_words("Turned off", &status(IntegrationState::Stopped, None)), "Turned off Weather. It is turned off.");
        let waiting = status_words("Added", &status(IntegrationState::Starting, None));
        assert!(waiting.starts_with("Added Weather; waiting for its first answer."), "{waiting}");
        assert!(!waiting.contains("running"), "{waiting}");
    }

    #[test]
    fn apple_home_says_whether_it_is_turned_off_or_not_added() {
        let hub_said = || Problem::not_found("not_added", "not added");
        let none = apple_home_unavailable(None, hub_said());
        assert!(none.message.contains("totem integrations add homekit"), "{}", none.message);
        assert_eq!(none.exit, problem::Exit::NotFound);
        let off = apple_home_unavailable(Some((false, SettingsSource::App)), hub_said());
        assert!(off.message.contains("turned off") && off.message.contains("totem integrations on homekit"));
        assert!(!off.message.contains("not added"));
        let in_file = apple_home_unavailable(Some((false, SettingsSource::ConfigFile)), hub_said());
        assert!(in_file.message.contains("totem.toml"), "{}", in_file.message);
    }

    #[test]
    fn adding_apple_home_on_a_taken_port_points_at_another_port() {
        let running = status(IntegrationState::Running, None);
        assert!(apple_home_after_add(&running).contains("apple-home"));
        let taken = status(
            IntegrationState::Retrying,
            Some("Its network port is already in use by another program"),
        );
        let next = apple_home_after_add(&taken);
        assert!(next.contains("--set port=") && !next.contains("apple-home"), "{next}");
    }

    #[test]
    fn a_code_shown_while_apple_home_is_not_listening_says_so() {
        let mut apple = status(IntegrationState::Running, None);
        apple.id = "homekit".into();
        apple.name = "Apple Home".into();
        assert_eq!(apple_home_not_listening(Some(&apple)), None);
        let mut retrying = status(
            IntegrationState::Retrying,
            Some("Its network port is already in use by another program"),
        );
        retrying.name = "Apple Home".into();
        let warning = apple_home_not_listening(Some(&retrying)).expect("a warning");
        assert!(warning.contains("not working yet") && warning.contains("already in use"), "{warning}");
    }

    #[test]
    fn a_code_is_not_offered_while_pairing_is_locked() {
        let details = |locked| HomekitPairingResponse {
            setup_code: "764-10-825".into(),
            setup_uri: "X-HM://0023ISYWYTOTM".into(),
            paired: false,
            locked,
        };
        assert!(apple_home_locked(&details(false)).is_none());
        let refused = apple_home_locked(&details(true)).expect("refused");
        assert!(refused.message.contains("locked after too many wrong codes"), "{}", refused.message);
        assert!(refused.message.contains("totem integrations remove homekit"), "{}", refused.message);
        assert!(!refused.message.contains("764-10-825"), "the code is not shown");
    }

    #[test]
    fn the_apple_home_link_draws_as_a_qr_code() {
        let qr = qr_text("X-HM://0023ISYWYTOTM").expect("renders");
        assert!(qr.contains('#') && qr.lines().count() > 20);
    }
}
