//! `wrath-cli`: the `wrath` command, a client of the hub's public HTTP and SSE API.
//!
//! Everyday commands speak the home's language (devices, rooms, approvals, integrations);
//! the raw API lives under `wrath dev`. Pure helpers are in [`home`], [`connect`] and
//! [`problem`]; the async command runners are in [`everyday`] and [`dev`].

pub mod adapter;
pub mod cli;
pub mod closed_pipe;
pub mod connect;
pub mod dev;
pub mod everyday;
pub mod format;
pub mod home;
pub mod home_time;
mod import;
pub mod logs;
pub mod matter;
pub mod plugins;
pub mod problem;
pub mod rooms;
pub mod routines;
pub mod setup;
pub mod sunrun;

use std::io::{BufRead, Write};

use clap::CommandFactory;
use thiserror::Error;
use wrath_client::{ClientError, WrathClient};

use crate::adapter::AdapterError;
use crate::cli::{Cli, Command};
use crate::connect::Connection;
use crate::everyday::Hub;
use crate::home::control::Action;
use crate::problem::{Exit, Problem};

/// Errors from `wrath dev` commands, turned into a [`Problem`] at the top.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("operation cancelled by operator")]
    Cancelled,

    #[error(transparent)]
    Client(#[from] ClientError),

    #[error(transparent)]
    Adapter(#[from] AdapterError),

    /// An `wrath dev adapter` gate rejected the input with a specific process exit code.
    #[error("{message}")]
    AdapterExit {
        /// Process exit code (`2` escalation, `3` revoked).
        code: u8,
        /// Operator-readable explanation.
        message: String,
    },

    #[error("output I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The hub answered, and the answer was a refusal: printed, then reported as a failure.
    #[error("{}", .0.message)]
    Refused(Problem),
}

impl CliError {
    /// The problem to show for this error when talking to the hub at `conn`.
    pub fn into_problem(self, conn: Option<&Connection>) -> Problem {
        let url = conn.map_or(connect::DEFAULT_URL, |c| c.url.as_str());
        let note = conn.and_then(|c| c.problem.as_deref());
        match self {
            Self::Client(err) => problem::from_client(&err, url, note),
            Self::InvalidArg(message) => Problem::usage("invalid_argument", capitalized(&message)),
            Self::Cancelled => Problem::failed("cancelled", "Cancelled. Nothing was sent."),
            // `wrath dev adapter` keeps its exact earlier output: `error: <message>`, exit 1.
            Self::Adapter(err) => {
                let mut problem = Problem::failed("adapter_failed", err.to_string());
                problem.raw_exit = Some(1);
                problem
            }
            Self::AdapterExit { code, message } => {
                let mut problem = Problem::failed("adapter_gate", message);
                problem.raw_exit = Some(code);
                problem
            }
            Self::Io(err) => Problem::failed("output_failed", format!("Couldn't write the output: {err}.")),
            Self::Refused(problem) => problem,
        }
    }
}

fn capitalized(message: &str) -> String {
    home::text::capitalize(message)
}

/// Publish a complete private file in one step. The no-clobber operation checks for
/// an existing destination at publication, without a check-then-rename race.
fn write_export_atomic(
    dest: &std::path::Path,
    content: &[u8],
    replace: bool,
) -> std::io::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content)?;
    file.as_file().sync_all()?;
    if replace {
        file.persist(dest)?;
    } else {
        file.persist_noclobber(dest)?;
    }
    Ok(())
}

/// Works out the hub's address and token for this run.
pub fn connection(cli: &Cli) -> Connection {
    // Only hub commands inherit Wrath credentials. An import contacts another server.
    let hub_token = std::env::var("WRATH_TOKEN").ok();
    let hub_url = std::env::var("WRATH_URL").ok();
    let token = cli.token.as_deref().or(hub_token.as_deref());
    let url = cli.url.as_deref().or(hub_url.as_deref());
    let lookup = if token.is_none_or(|s| s.trim().is_empty()) {
        connect::discover(cli.config.as_deref(), connect::Lookup::AddressAndToken)
    } else if url.is_none_or(|s| s.trim().is_empty()) {
        connect::discover(cli.config.as_deref(), connect::Lookup::AddressOnly)
    } else {
        connect::HubLookup::default()
    };
    connect::resolve(url, token, &lookup)
}

fn client_for(conn: &Connection) -> Result<WrathClient, ClientError> {
    WrathClient::new(&conn.url, conn.token.as_deref().map(str::to_owned))
}

/// Runs a parsed command. `input` answers interactive prompts (`wrath dev approve`, and the
/// passwords, pairing steps and confirmations of `wrath integrations`).
pub async fn run<R: BufRead, W: Write, E: Write>(
    cli: Cli,
    input: &mut R,
    out: &mut W,
    err: &mut E,
) -> Result<(), Problem> {
    let json = cli.json;
    if let Command::Completions(args) = &cli.command {
        let mut command = Cli::command();
        if !json {
            clap_complete::generate(args.shell, &mut command, "wrath", out);
            return Ok(());
        }
        // A script asked for JSON: the completion script is its one string value.
        let mut script = Vec::new();
        clap_complete::generate(args.shell, &mut command, "wrath", &mut script);
        let document = serde_json::json!({
            "shell": args.shell.to_string(),
            "script": String::from_utf8_lossy(&script),
        });
        return format::write_json(out, &document)
            .map_err(|e| Problem::failed("output_failed", format!("Couldn't write the output: {e}.")));
    }

    if let Command::Import(cli::ImportCommand::Ha { write_rooms, force }) = cli.command {
        return import::run(cli.url.as_deref(), cli.token, write_rooms.as_deref(), force, json, out).await;
    }

    // `wrath plugins` works on folders, never on the hub.
    if let Command::Plugins(args) = &cli.command {
        return plugins::run(args, cli.config.as_deref(), json, out, err);
    }

    // `wrath matter parse` is strictly offline: never look for a hub or token.
    if let Command::Matter(args) = &cli.command {
        if let matter::MatterCommand::Parse { code } = &args.command {
            return matter::parse_code(code, json, out);
        }
    }

    // `wrath dev adapter` never touches the hub, so it never looks for one either.
    let offline = matches!(&cli.command, Command::Dev(d) if matches!(d.command, cli::DevCommand::Adapter(_)));
    let conn = (!offline).then(|| connection(&cli));
    // A hub configuration file that does not load is said plainly, never hidden behind
    // "can't reach the hub": it stops the command when no hub address is known at all.
    if let Some(config_problem) = conn.as_ref().and_then(|c| c.config_problem.as_ref()) {
        if config_problem.stop {
            return Err(Problem::usage("config_problem", config_problem.message.clone()));
        }
        let _ = writeln!(err, "{}", config_problem.message);
    }

    if let Command::Dev(args) = cli.command {
        let make = || -> Result<WrathClient, CliError> {
            let conn = conn.as_ref().expect("connection resolved for online commands");
            client_for(conn).map_err(CliError::from)
        };
        return dev::run(args.command, make, json, input, out, err)
            .await
            .map_err(|e| e.into_problem(conn.as_ref()));
    }

    let conn = conn.expect("connection resolved for online commands");
    let client = client_for(&conn).map_err(|e| problem::from_client(&e, &conn.url, None))?;
    let hub = Hub { client, conn, json, unit: cli.temp_unit.unwrap_or_default() };

    // A change to a lock, garage door or the alarm is confirmed first, as in the app.
    let interactive = {
        use std::io::IsTerminal as _;
        !json && std::io::stdin().is_terminal()
    };
    let mut confirm = everyday::Confirm { input: &mut *input, interactive };
    let confirm = &mut confirm;
    match &cli.command {
        Command::Status => everyday::status(&hub, out).await,
        Command::History(args) => everyday::history(&hub, args, out).await,
        Command::Devices(args) => match &args.command {
            None | Some(cli::DevicesCommand::Show { .. }) => everyday::devices(&hub, args, out).await,
            Some(cli::DevicesCommand::Identify { device, seconds }) => {
                everyday::identify(&hub, device, *seconds, confirm, out, err).await
            }
            Some(command) => rooms::device(&hub, command, out).await,
        },
        Command::Rooms(args) => match &args.command {
            None => everyday::rooms(&hub, out).await,
            Some(command) => {
                use std::io::IsTerminal as _;
                let interactive = !json && std::io::stdin().is_terminal();
                rooms::run(&hub, command, input, interactive, out, err).await
            }
        },
        Command::On(args) => everyday::control(&hub, args, Action::On, "on", confirm, out, err).await,
        Command::Off(args) => everyday::control(&hub, args, Action::Off, "off", confirm, out, err).await,
        Command::Toggle(args) => everyday::control(&hub, args, Action::Toggle, "toggle", confirm, out, err).await,
        Command::Set(args) => everyday::set(&hub, args, confirm, out, err).await,
        Command::Lock(args) => everyday::control(&hub, args, Action::Lock, "lock", confirm, out, err).await,
        Command::Unlock(args) => everyday::control(&hub, args, Action::Unlock, "unlock", confirm, out, err).await,
        Command::Open(args) => everyday::control(&hub, args, Action::Open, "open", confirm, out, err).await,
        Command::Close(args) => everyday::control(&hub, args, Action::Close, "close", confirm, out, err).await,
        Command::Arm(args) => everyday::arm(&hub, args, confirm, out, err).await,
        Command::Disarm(args) => everyday::disarm(&hub, args, confirm, out, err).await,
        Command::Routines(args) => match &args.command {
            Some(command @ (cli::RoutinesCommand::Add { .. }
            | cli::RoutinesCommand::Remove { .. }
            | cli::RoutinesCommand::On { .. }
            | cli::RoutinesCommand::Off { .. }
            | cli::RoutinesCommand::Rename { .. })) => {
                use std::io::IsTerminal as _;
                let interactive = !json && std::io::stdin().is_terminal();
                routines::run(&hub, command, input, interactive, out, err).await
            }
            other => everyday::routines(&hub, other.as_ref(), out).await,
        },
        Command::Scenes(args) => everyday::scenes(&hub, args.command.as_ref(), out).await,
        Command::Approvals(args) => everyday::approvals(&hub, args.command.as_ref(), out).await,
        Command::Integrations(args) => match &args.command {
            None => everyday::integrations(&hub, out).await,
            Some(command) => {
                use std::io::IsTerminal as _;
                let env = |name: &str| std::env::var(name).ok();
                let mut console = setup::Console {
                    input,
                    interactive: !json && std::io::stdin().is_terminal(),
                    env: &env,
                };
                setup::run(&hub, command, &mut console, out, err).await
            }
        },
        Command::Watch(args) => everyday::watch(&hub, args, out, err).await,
        Command::Logs(args) => logs::run(&hub, args, out).await,
        Command::Matter(args) => {
            use std::io::IsTerminal as _;
            let interactive = !json && std::io::stdin().is_terminal();
            matter::run(&hub, &args.command, input, interactive, out, err).await
        }
        Command::Sunrun(args) => {
            use std::io::IsTerminal as _;
            let interactive = !json && std::io::stdin().is_terminal();
            sunrun::run(&hub, &args.command, input, interactive, json, out, err).await
        }
        Command::Completions(_) | Command::Dev(_) | Command::Plugins(_) | Command::Import(_) => Err(Problem::new(
            Exit::Failed,
            "internal",
            "This command was handled earlier.",
        )),
    }
}
