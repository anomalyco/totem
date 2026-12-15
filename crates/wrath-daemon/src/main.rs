//! `wrathd`: the Wrath home hub.
//!
//! `wrathd` with no command starts the hub. When no configuration exists it writes a
//! starter one, creates its own access token and vault key, says where, and keeps going.
//! Secrets never appear on the command line: tokens are printed only by `wrathd token`,
//! and passphrases come from an environment variable or stdin.
//!
//! Exit codes: 0 ok, 1 the hub (or a command) failed while running, 2 bad command line or
//! configuration.

use std::io::{BufRead as _, IsTerminal as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use wrath_adapter_flow::FlowSpec;
use wrath_adapter_state::{PrincipalRole, StateStorage, StateStore};
use wrath_core::PrincipalId;
use wrath_daemon::access::{self, TokenSource};
use wrath_daemon::backup::{
    create_encrypted_backup, restore_encrypted_backup_into_folder, verify_encrypted_backup,
    BackupCreateRequest, BackupError, BackupKdfParams, BackupManifest, BackupRestoreReport,
};
use wrath_daemon::banner::{self, BannerInput, FirstRun};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::integrations::display_name;
use wrath_daemon::locate::{self, Located};
use wrath_daemon::runtime::{configured_integrations, hub_is_running, DaemonError, DaemonRuntime};
use wrath_daemon::{config_report, homekit_setup, logging, supervise};
use uuid::Uuid;
use zeroize::Zeroizing;

const DEFAULT_BACKUP_PASSPHRASE_ENV: &str = "WRATH_BACKUP_PASSPHRASE";

/// A command failure, carrying the exit code it maps to.
enum CliError {
    /// Bad command line or configuration: exit code 2.
    Usage(String),
    /// Something failed while running: exit code 1.
    Runtime(String),
}

impl<E: std::fmt::Display> From<E> for CliError {
    fn from(err: E) -> Self {
        CliError::Runtime(err.to_string())
    }
}

type CliResult<T = ()> = Result<T, CliError>;

#[derive(Parser)]
#[command(
    name = "wrathd",
    version,
    about = "Wrath home hub. Run it with no command to start the hub.",
    after_help = "Configuration is read from --config, $WRATH_CONFIG, ./wrath.toml, \
                  /etc/wrath/wrath.toml or ~/.config/wrath/wrath.toml, in that order.\n\
                  Exit codes: 0 ok, 1 failed while running, 2 bad command line or configuration."
)]
struct Cli {
    /// Configuration file to use instead of the default locations.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the hub (what plain `wrathd` does).
    Run(RunArgs),
    /// Write a starter configuration without starting the hub.
    Init(InitArgs),
    /// Check the configuration and list the integrations that would start.
    Check,
    /// Print the access token and a one-click sign-in link.
    Token(TokenArgs),
    /// Print the Apple Home pairing code and a QR code to scan.
    Homekit,
    /// Create, list, check or restore encrypted backups.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Store passwords and sign-ins for your devices in the encrypted vault.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Access tokens for other apps and people.
    #[command(alias = "principal")]
    Access {
        #[command(subcommand)]
        action: AccessAction,
    },
}

#[derive(Args, Default)]
struct RunArgs {
    /// Also print the access token when the hub starts (prefer `wrathd token`).
    #[arg(long, hide = true)]
    print_root_token: bool,
}

#[derive(Args)]
struct InitArgs {
    /// Configuration file to create.
    #[arg(long, value_name = "PATH", default_value = "wrath.toml")]
    output: PathBuf,
    /// Folder for the hub's data (default: ~/.local/share/wrath).
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
    /// Replace an existing configuration file.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct TokenArgs {
    /// Print only the token, for scripts.
    #[arg(long)]
    raw: bool,
}

#[derive(Subcommand)]
enum BackupAction {
    /// Save the configuration, devices, routines and vault into one encrypted file.
    Create(BackupCreateArgs),
    /// List the backups in a folder.
    List(BackupListArgs),
    /// Check that a backup opens with its passphrase and is not damaged.
    Verify(BackupVerifyArgs),
    /// Restore a backup into a folder. Refuses while the hub is running.
    Restore(BackupRestoreArgs),
}

#[derive(Args)]
struct PassphraseArgs {
    /// Environment variable holding the backup passphrase (default: WRATH_BACKUP_PASSPHRASE).
    #[arg(long, value_name = "NAME")]
    passphrase_env: Option<String>,
    /// Read the passphrase from stdin instead.
    #[arg(long)]
    passphrase_stdin: bool,
}

#[derive(Args)]
struct BackupCreateArgs {
    /// Backup file to create. A file already there is kept unless you add --replace.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
    /// Replace the file at --output. The new backup is complete before the old one is removed.
    #[arg(long)]
    replace: bool,
    #[command(flatten)]
    passphrase: PassphraseArgs,
    /// Extra key files to include, as NAME=PATH (repeatable).
    #[arg(long = "extra-key", value_name = "NAME=PATH")]
    extra_keys: Vec<String>,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct BackupListArgs {
    /// Folder to look in (default: the [backup] archive folder, or <data_dir>/backups).
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,
}

#[derive(Args)]
struct BackupVerifyArgs {
    /// Backup file to check.
    #[arg(long, value_name = "PATH")]
    archive: PathBuf,
    #[command(flatten)]
    passphrase: PassphraseArgs,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct BackupRestoreArgs {
    /// Backup file to restore.
    #[arg(long, value_name = "PATH")]
    archive: PathBuf,
    /// Folder that receives the restored files.
    #[arg(long, value_name = "DIR")]
    target_dir: PathBuf,
    /// Where to write the restored configuration file (default: <target-dir>/wrath.toml).
    #[arg(long, value_name = "PATH")]
    config_out: Option<PathBuf>,
    /// Write over files already in the target folder (without this, a folder that is not
    /// empty is refused).
    #[arg(long)]
    replace: bool,
    #[command(flatten)]
    passphrase: PassphraseArgs,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum AccessAction {
    /// Create an access token for an app or a person. It is shown once.
    Mint(AccessMintArgs),
    /// List who has access (never shows tokens).
    List(JsonArgs),
    /// Take access away, including every token already given out.
    Revoke(AccessRevokeArgs),
}

#[derive(Args)]
struct JsonArgs {
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct AccessMintArgs {
    /// Id for this person or app, for example /principals/alex.
    #[arg(long, value_name = "ID")]
    id: String,
    /// What they may do: admin, family, guest or agent.
    #[arg(long, value_name = "ROLE", value_parser = ["admin", "family", "guest", "agent"])]
    role: String,
    /// Name shown in the app, for example "Alex".
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct AccessRevokeArgs {
    /// Id given when the access was created, for example /principals/alex.
    #[arg(long, value_name = "ID")]
    id: String,
}

#[derive(Subcommand)]
enum VaultAction {
    /// Save an API key, token or password for an integration.
    SealSecret(SealSecretArgs),
    /// Save an OAuth sign-in (refresh token) for an integration.
    SealOauth(SealOauthArgs),
    /// List what is saved (never shows the values).
    List,
}

#[derive(Args)]
struct SealSecretArgs {
    /// Integration that reads it, for example /adapters/hue. Leave it out to use the one the
    /// configuration reads secret://<name> as (for a device's key: /adapters/<device name>).
    #[arg(long, value_name = "ID")]
    adapter: Option<String>,
    /// Name to save it under; the configuration refers to it as secret://<name>.
    #[arg(long, value_name = "NAME")]
    name: String,
    /// What it is: api-key, bearer-token or password.
    #[arg(long, value_name = "KIND", value_parser = ["api-key", "bearer-token", "password"])]
    kind: String,
    /// Host it may be sent to (repeatable).
    #[arg(long = "allowed-host", value_name = "HOST", required = true)]
    allowed_hosts: Vec<String>,
    /// Environment variable holding the value; read from stdin when omitted.
    #[arg(long, value_name = "ENV")]
    value_env: Option<String>,
}

#[derive(Args)]
struct SealOauthArgs {
    /// Integration that may use it, for example /adapters/nest.
    #[arg(long, value_name = "ID")]
    adapter: String,
    /// Name to save it under; the configuration refers to it as secret://<name>.
    #[arg(long, value_name = "NAME")]
    name: String,
    /// OAuth 2.0 token address.
    #[arg(long, value_name = "URL")]
    token_url: String,
    /// Host the sign-in may be sent to (repeatable).
    #[arg(long = "allowed-host", value_name = "HOST", required = true)]
    allowed_hosts: Vec<String>,
    /// OAuth 2.0 client id, when the service needs one.
    #[arg(long, value_name = "ID")]
    client_id: Option<String>,
    /// Environment variable holding the OAuth client secret.
    #[arg(long, value_name = "ENV")]
    client_secret_env: Option<String>,
    /// Environment variable holding the refresh token; read from stdin when omitted.
    #[arg(long, value_name = "ENV")]
    refresh_token_env: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    wrath_daemon::closed_pipe::install();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Usage(message)) => {
            print_error(&message);
            ExitCode::from(2)
        }
        Err(CliError::Runtime(message)) => {
            print_error(&message);
            ExitCode::FAILURE
        }
    }
}

fn print_error(message: &str) {
    if message.starts_with("Problem in ") || message.starts_with("Wrath ") {
        eprintln!("{message}");
    } else {
        eprintln!("wrathd: {message}");
    }
}

async fn run(cli: Cli) -> CliResult {
    let flag = cli.config.as_deref();
    match cli.command.unwrap_or(Command::Run(RunArgs::default())) {
        Command::Run(args) => run_hub(flag, args).await,
        Command::Init(args) => run_init(args),
        Command::Check => run_check(flag),
        Command::Token(args) => run_token(flag, args),
        Command::Homekit => run_homekit(flag),
        Command::Backup { action } => match action {
            BackupAction::Create(args) => run_backup_create(flag, args).await,
            BackupAction::List(args) => run_backup_list(flag, args),
            BackupAction::Verify(args) => run_backup_verify(args).await,
            BackupAction::Restore(args) => run_backup_restore(flag, args).await,
        },
        Command::Access { action } => match action {
            AccessAction::Mint(args) => run_access_mint(flag, args),
            AccessAction::List(args) => run_access_list(flag, args),
            AccessAction::Revoke(args) => run_access_revoke(flag, args),
        },
        Command::Vault { action } => run_vault(flag, action),
    }
}

/// Finds an existing configuration file, or explains where it looked.
fn existing_config(flag: Option<&Path>) -> CliResult<PathBuf> {
    match locate::locate_from_env(flag).map_err(CliError::Usage)? {
        Located::Found(path, _) => Ok(path),
        Located::Missing { searched } => Err(CliError::Usage(locate::missing_message(&searched))),
    }
}

/// Loads and validates `path`, turning problems into the file/field/fix message.
fn load_config(path: &Path) -> CliResult<DaemonConfig> {
    DaemonConfig::load(path).map_err(|err| CliError::Usage(config_report::render(path, &err)))
}

/// Loads `path` like [`load_config`], then moves data an older version of the hub kept outside
/// the data folder into it (once, saying so), so every command sees the same home.
fn load_settled(path: &Path) -> CliResult<DaemonConfig> {
    let config = load_config(path)?;
    settle_earlier_data(path, &config)?;
    Ok(config)
}

/// The moving half of [`load_settled`].
fn settle_earlier_data(path: &Path, config: &DaemonConfig) -> CliResult {
    if hub_is_running(&config.daemon.data_dir) {
        // A running hub of this version has already moved it.
        return Ok(());
    }
    let started_in = std::env::current_dir()?;
    let earlier = locate::earlier_data(path, config, &started_in);
    let moved = locate::move_earlier_data(&earlier).map_err(CliError::Runtime)?;
    eprint!("{}", locate::moved_notice(&moved));
    eprint!("{}", locate::left_behind_notice(&earlier));
    for place in &moved {
        tracing::warn!(
            from = %place.from.display(),
            to = %place.to.display(),
            "moved the hub's {} into its data folder", place.what
        );
    }
    Ok(())
}

fn quiet_logs() {
    logging::init("warn", wrath_daemon::config::LogFormat::Human);
}

async fn run_hub(flag: Option<&Path>, args: RunArgs) -> CliResult {
    let mut first_run = FirstRun::default();
    let config_path = match locate::locate_from_env(flag).map_err(CliError::Usage)? {
        Located::Found(path, _) => path,
        Located::Missing { searched } => {
            let home = locate::home_dir()
                .ok_or_else(|| CliError::Usage(locate::missing_message(&searched)))?;
            let (config_path, data_dir) = locate::first_run_paths(&home);
            locate::write_starter_config(&config_path, &data_dir).map_err(CliError::Runtime)?;
            first_run.config = Some(config_path.clone());
            first_run.data_dir = Some(data_dir);
            config_path
        }
    };
    let config = load_config(&config_path)?;
    let error_log_store = std::sync::Arc::new(
        wrath_daemon::error_log::LocalErrorLogStore::from_config(&config),
    );
    logging::init_with_error_log(
        &config.daemon.log_level,
        config.daemon.log_format,
        Some(&error_log_store),
    );
    settle_earlier_data(&config_path, &config)?;

    let uses_vault_key = config.vault.as_ref().is_some_and(|vault| {
        vault.enabled
            && vault
                .passphrase
                .as_deref()
                .is_none_or(|passphrase| passphrase.trim().is_empty())
    });
    let vault_key = access::vault_key_file(&config);
    let vault_key_existed = vault_key.exists();
    // A hub that has run before keeps its state database; a credential file made now on such a
    // hub replaces one that went missing, which is not a first start.
    let established = config.daemon.state_db.exists();
    let homekit_on = config.homekit.as_ref().is_some_and(|hk| hk.enabled);

    // Install shutdown signal listeners BEFORE startup so PID 1 catches SIGTERM
    // cleanly even while integrations are still connecting (H4).
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    // The hub is up at once: nothing here waits on a device, and each integration says in the
    // log when it knows whether it works.
    let start_fut = DaemonRuntime::start_with_options(
        config.clone(),
        wrath_daemon::runtime::DaemonOptions {
            answer_at_once: true,
            error_log_store: Some(error_log_store),
            ..Default::default()
        },
    );
    tokio::pin!(start_fut);

    let started = {
        #[cfg(unix)]
        {
            tokio::select! {
                res = &mut start_fut => res,
                _ = tokio::signal::ctrl_c() => {
                    eprintln!("Wrath stopped before it finished starting");
                    return Ok(());
                }
                _ = sigterm.recv() => {
                    eprintln!("Wrath stopped before it finished starting");
                    return Ok(());
                }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                res = &mut start_fut => res,
                _ = tokio::signal::ctrl_c() => {
                    eprintln!("Wrath stopped before it finished starting");
                    return Ok(());
                }
            }
        }
    };
    let daemon = started.map_err(|err| match err {
        DaemonError::Config(config_err) => {
            CliError::Usage(config_report::render(&config_path, &config_err))
        }
        other => CliError::Runtime(other.to_string()),
    })?;

    // Say where this hub answers, so `wrath` can find it even if wrath.toml is later broken.
    if let Err(err) = locate::record_running_hub(
        &config.daemon.data_dir,
        &banner::open_url(daemon.http_addr()),
        Some(daemon.root_token()),
    ) {
        tracing::warn!(error = %err, "could not record the hub's address in its lock file");
    }
    let new_vault_key = uses_vault_key && !vault_key_existed && vault_key.exists();
    match daemon.token_source() {
        TokenSource::File {
            path,
            created: true,
        } if established => {
            tracing::warn!(
                path = %path.display(),
                "the access token file was missing, so the hub made a new one; every app must sign in again"
            );
            eprint!("{}", replaced_token_notice(path));
        }
        TokenSource::File {
            path,
            created: true,
        } => first_run.token_file = Some(path.clone()),
        _ => {}
    }
    if new_vault_key && established {
        eprintln!("The hub made a new vault key: {}", vault_key.display());
        eprintln!("  Keep it private and include it in your backups.");
    } else if new_vault_key {
        first_run.vault_key = Some(vault_key);
    }
    if !first_run.is_empty() {
        first_run
            .data_dir
            .get_or_insert_with(|| config.daemon.data_dir.clone());
        eprint!("{}", first_run.render());
    }
    let statuses = daemon.integrations();
    eprint!(
        "{}",
        banner::render(&BannerInput {
            version: env!("CARGO_PKG_VERSION"),
            http_addr: daemon.http_addr(),
            integrations: statuses.values().collect(),
            homekit: homekit_on,
            now_ms: supervise::now_ms(),
        })
    );
    // The hub's own files, read as `wrathd check` reads them: wrath.toml with no settings, a
    // file under config/ it left as it is because it cannot use it, and kept copies.
    if let Some(notice) = wrath_daemon::hand_files::defaults_notice(&config_path, &config) {
        for line in notice.lines() {
            eprintln!("  {:<10}{line}", "Note");
        }
    }
    for note in wrath_daemon::hand_files::start_notes(&config) {
        eprintln!("  {:<10}{note}", "Files");
    }
    if args.print_root_token {
        // stderr only: the token never travels through the log or stdout.
        eprintln!("  Token     {}", daemon.root_token());
    }
    tracing::info!(address = %daemon.http_addr(), "hub started");

    // Watch the hub's own parts alongside shutdown signals: if one of them dies the hub
    // exits non-zero so a service manager restarts it (H4).
    let mut health_tick = tokio::time::interval(std::time::Duration::from_millis(500));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let failure: Option<String> = loop {
        #[cfg(unix)]
        let stop = tokio::select! {
            res = tokio::signal::ctrl_c() => { res?; None }
            _ = sigterm.recv() => None,
            _ = health_tick.tick() => Some(daemon.failed_critical_adapters()),
        };
        #[cfg(not(unix))]
        let stop = tokio::select! {
            res = tokio::signal::ctrl_c() => { res?; None }
            _ = health_tick.tick() => Some(daemon.failed_critical_adapters()),
        };
        match stop {
            None => break None,
            Some(failed) if failed.is_empty() => continue,
            Some(failed) => {
                let summary = failed
                    .iter()
                    .map(|(principal, message)| {
                        format!("the {} failed: {message}", hub_part_name(principal))
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                tracing::error!("stopping the hub because {summary}");
                break Some(summary);
            }
        }
    };

    eprintln!("Stopping Wrath...");
    // The activity history writes what is still queued as it stops; the process must not exit
    // under it, or a burst just before the stop is lost.
    let recorder_stopped = daemon.recorder_handle().map(|handle| handle.stop_watch());
    let stopped = daemon.shutdown().await;
    if let Some(watch) = recorder_stopped {
        let limit = wrath_adapter_recorder::DEFAULT_STOP_BUDGET + std::time::Duration::from_secs(5);
        match watch.wait(limit).await {
            Some(report) if report.out_of_time => eprintln!(
                "  Activity history: {} recent events were not saved because stopping took \
                 longer than {} seconds",
                report.left_behind,
                wrath_adapter_recorder::DEFAULT_STOP_BUDGET.as_secs()
            ),
            Some(report) if report.left_behind > 0 => eprintln!(
                "  Activity history: {} recent events could not be saved (see the log)",
                report.left_behind
            ),
            Some(_) => {}
            None => eprintln!(
                "  Activity history: saving recent events did not finish within {} seconds, \
                 so some may be missing",
                limit.as_secs()
            ),
        }
    }
    stopped?;
    eprintln!("Wrath stopped");
    match failure {
        Some(reason) => Err(CliError::Runtime(format!("the hub stopped because {reason}"))),
        None => Ok(()),
    }
}

/// What the hub says when it had to make a new access token for a hub that has run before.
fn replaced_token_notice(path: &Path) -> String {
    format!(
        "The hub's access token file was missing, so the hub made a new one\n\
         \x20 Token     {}\n\
         \x20 Every app, phone and browser that was signed in must sign in again: run \
         `wrathd token` for a one-click link.\n\
         \x20 To keep the old sign-ins instead, stop the hub, put the access-token file back \
         from a backup, and start the hub again.\n",
        path.display()
    )
}

/// Plain name for one of the hub's own parts.
fn hub_part_name(principal: &PrincipalId) -> &'static str {
    match principal.as_str() {
        "/adapters/state" => "state store",
        "/adapters/vault" => "vault",
        "/adapters/recorder" | "/adapters/recorder-query" => "activity history",
        "/adapters/flow" | "/adapters/flows" => "routines engine",
        "/adapters/integrations" => "integration status",
        "/adapters/http" => "HTTP listener",
        _ => "hub component",
    }
}

fn default_data_dir() -> PathBuf {
    match locate::home_dir() {
        Some(home) => locate::first_run_paths(&home).1,
        None => std::env::current_dir()
            .map(|cwd| cwd.join("wrath-data"))
            .unwrap_or_else(|_| PathBuf::from("wrath-data")),
    }
}

fn run_init(args: InitArgs) -> CliResult {
    if args.output.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is a folder. Fix: give a file name for --output, for example --output {}",
            args.output.display(),
            args.output.join("wrath.toml").display()
        )));
    }
    if args.output.exists() && !args.force {
        return Err(CliError::Usage(format!(
            "{} already exists. Fix: pass --force to replace it, or choose another --output",
            args.output.display()
        )));
    }
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = if data_dir.is_absolute() {
        data_dir
    } else {
        std::env::current_dir()?.join(data_dir)
    };
    let template = DaemonConfig::default_template(&data_dir.to_string_lossy());
    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let file_name = args
        .output
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("wrath.toml");
    let temporary = parent.join(format!(".{file_name}.tmp.{}", Uuid::now_v7()));
    std::fs::write(&temporary, template.as_bytes())?;
    if let Err(err) = std::fs::rename(&temporary, &args.output) {
        let _ = std::fs::remove_file(&temporary);
        return Err(err.into());
    }
    println!("Wrote {}", args.output.display());
    println!("  Data folder: {}", data_dir.display());
    println!(
        "  Next: run `wrathd --config {}` to start the hub",
        args.output.display()
    );
    Ok(())
}

fn run_check(flag: Option<&Path>) -> CliResult {
    let (path, origin) = match locate::locate_from_env(flag).map_err(CliError::Usage)? {
        Located::Found(path, origin) => (path, origin),
        Located::Missing { searched } => {
            return Err(CliError::Usage(locate::missing_message(&searched)))
        }
    };
    let base = load_config(&path)?;
    base.check_folders_are_folders()
        .map_err(|err| CliError::Usage(wrath_daemon::config_report::render(&path, &err)))?;
    let report = wrath_daemon::managed::merge_managed(&base);
    let config = report.config;
    let integrations = configured_integrations(&config);
    // A vault key that does not open the vault is a problem the hub would only show later as
    // integrations failing one by one, so check it here before saying everything is fine.
    let mut saved: Vec<(String, String)> = Vec::new();
    if let Some(section) = config
        .vault
        .as_ref()
        .filter(|section| section.enabled && section.path.exists())
    {
        let store = access::vault_passphrase(&config)
            .and_then(|passphrase| access::open_vault(&config, section, &passphrase))
            .map_err(|problem| CliError::Runtime(format!("Problem with the vault: {problem}")))?;
        saved = store
            .list_metadata(None)
            .map_err(|err| CliError::Runtime(format!("Problem with the vault: {err}")))?
            .into_iter()
            .map(|entry| (entry.adapter_id.to_string(), entry.secret_name))
            .collect();
    }
    // What the hub would refuse while starting: the same rules, checked now.
    let mut wont_start = wrath_daemon::start_check::missing_secrets(&config, &saved);
    for clash in wrath_daemon::start_check::definition_clashes(&integrations, &config) {
        if !wont_start.iter().any(|known| known.id == clash.id) {
            wont_start.push(clash);
        }
    }
    for problem in wrath_daemon::start_check::matter_trust_problems(&config) {
        if !wont_start.iter().any(|known| known.id == problem.id) {
            wont_start.push(problem);
        }
    }
    // Every file the hub reads besides wrath.toml, checked by the same code the hub runs at
    // start: the saved integration files and the configuration tree (home, rooms, routines).
    let unusable = wrath_daemon::hand_files::unusable_files(&config, &report.managed);
    let kept = wrath_daemon::hand_files::kept_copies(&config);
    if wont_start.is_empty() && unusable.is_empty() {
        println!("Configuration OK: {}", path.display());
    } else if wont_start.is_empty() {
        println!("Configuration read, but some files cannot be used: {}", path.display());
    } else {
        println!("Configuration read, but not everything will start: {}", path.display());
    }
    if let Some(notice) = wrath_daemon::hand_files::defaults_notice(&path, &config) {
        for line in notice.lines() {
            println!("  {:<11}{line}", "Note");
        }
    }
    println!(
        "  {:<11}{}",
        "Hub",
        banner::open_url(config.daemon.bind_addr)
    );
    if let Some([reach, plain]) = banner::network_notice(config.daemon.bind_addr) {
        println!("  {:<11}{reach}", "Network");
        println!("  {:<11}{plain}", "");
    }
    println!("  {:<11}{}", "Data", config.daemon.data_dir.display());
    println!("  {:<11}{}", "State", config.daemon.state_db.display());
    if let Some(vault) = config.vault.as_ref().filter(|vault| vault.enabled) {
        println!("  {:<11}{}", "Vault", vault.path.display());
    }
    if let Ok(started_in) = std::env::current_dir() {
        for place in locate::earlier_data(&path, &config, &started_in) {
            if place.both_exist() {
                println!(
                    "  {:<11}an older {} is at {}; the hub uses {}",
                    "Note",
                    place.what,
                    place.from.display(),
                    place.to.display()
                );
            } else {
                println!(
                    "  {:<11}the hub's {} is at {}, where an older version kept it; the hub \
                     moves it to {} when it starts",
                    "Note",
                    place.what,
                    place.from.display(),
                    place.to.display()
                );
            }
        }
    }
    match access::access_token_file(&config) {
        Some(file) => println!("  {:<11}{}", "Token", file.display()),
        None => println!("  {:<11}set in the configuration", "Token"),
    }
    let web_app = wrath_daemon::web_app::locate(config.daemon.ui_dir.as_deref());
    println!("  {:<11}{}", "Web app", web_app.describe());
    if origin == locate::Origin::Default {
        let used = std::fs::canonicalize(&path).ok();
        for other in locate::candidates(locate::home_dir().as_deref()) {
            if other.is_file() && std::fs::canonicalize(&other).ok() != used {
                println!(
                    "  {:<11}also found {}, which is not used (the first file found wins; see \
                     `wrathd --help`)",
                    "Note",
                    other.display()
                );
            }
        }
    }
    // What restores of the hub's folders that were stopped part way left beside them.
    let mut restore_targets = vec![config.daemon.data_dir.clone()];
    if let Some(folder) = path.parent().filter(|folder| !folder.as_os_str().is_empty()) {
        if !restore_targets.iter().any(|known| known == folder) {
            restore_targets.push(folder.to_path_buf());
        }
    }
    for target in &restore_targets {
        for leftover in wrath_daemon::backup::restore_leftovers(target) {
            let what = if leftover.removable {
                format!(
                    "{} ({}) was left by an interrupted restore of {}; the next restore into it removes it, or delete it",
                    leftover.path.display(),
                    human_size(leftover.bytes),
                    target.display()
                )
            } else {
                format!(
                    "{} ({}) holds what {} held before an interrupted restore, and {} is missing; move it back to {}",
                    leftover.path.display(),
                    human_size(leftover.bytes),
                    target.display(),
                    target.display(),
                    target.display()
                )
            };
            println!("  {:<11}{what}", "Note");
        }
    }
    if hub_is_running(&config.daemon.data_dir) {
        println!("  {:<11}a hub is running with this data folder", "Status");
    }
    let enabled_drivers = config.integrations.iter()
        .filter_map(|(id, settings)| settings.enabled.then_some(id.as_str()));
    let starting: Vec<&str> = integrations
        .iter()
        .copied()
        .chain(enabled_drivers)
        .filter(|id| !wont_start.iter().any(|known| known.id == *id))
        .collect();
    if starting.is_empty() && wont_start.is_empty() {
        println!("No integrations are turned on yet.");
    } else if !starting.is_empty() {
        println!("Integrations that will start ({}):", starting.len());
        for id in starting {
            if report.managed.contains_key(id) {
                println!("  {} (added from the app or the wrath command)", display_name(id));
            } else {
                println!("  {}", display_name(id));
            }
        }
    }
    let turned_off: Vec<&str> = report
        .managed
        .iter()
        .filter(|(_, entry)| !entry.enabled && entry.problem.is_none())
        .map(|(id, _)| display_name(id))
        .collect();
    if !turned_off.is_empty() {
        println!("Added from the app or the wrath command, but turned off: {}", turned_off.join(", "));
    }
    for id in &report.shadowed {
        println!(
            "  Note      {} is set in wrath.toml, so the settings saved from the app or the wrath command are not used.",
            display_name(id)
        );
    }
    for (id, added) in &report.joined {
        println!(
            "  Note      {}",
            wrath_daemon::managed::joined_note(
                id,
                *added,
                &wrath_daemon::managed::managed_file(&base.daemon.data_dir, id)
            )
        );
    }
    for file in &unusable {
        println!("{}", file.render());
    }
    if !kept.is_empty() {
        println!(
            "Copies the hub kept of files changed by hand before it wrote over them ({}); remove each once you no longer need it:",
            kept.len()
        );
        for copy in &kept {
            println!("  {}", copy.display());
        }
    }
    if !wont_start.is_empty() {
        println!("Integrations that will not start ({}):", wont_start.len());
        for problem in &wont_start {
            println!("  {}: {}", display_name(&problem.id), problem.problem);
            println!("    Fix: {}", problem.fix);
        }
        return Err(CliError::Usage(format!(
            "{} will not start; the reasons and fixes are listed above",
            match wont_start.len() {
                1 => "1 integration".to_string(),
                n => format!("{n} integrations"),
            }
        )));
    }
    if !unusable.is_empty() {
        return Err(CliError::Usage(format!(
            "the hub cannot use {}; the problems and fixes are listed above",
            match unusable.len() {
                1 => "1 file".to_string(),
                n => format!("{n} files"),
            }
        )));
    }
    Ok(())
}

fn run_token(flag: Option<&Path>, args: TokenArgs) -> CliResult {
    let path = existing_config(flag)?;
    let config = load_settled(&path)?;
    // One source of truth: while a hub runs, its token is the one it started with. A token
    // file made or changed since would print a token that hub rejects.
    if let Some(file) = access::access_token_file(&config) {
        let current = std::fs::read_to_string(&file).ok();
        if let Some(problem) = locate::token_file_problem(
            &config.daemon.data_dir,
            &file,
            current.as_deref().map(str::trim).filter(|token| !token.is_empty()),
        ) {
            return Err(CliError::Runtime(problem));
        }
    }
    let token = access::load_or_create_access_token(&config).map_err(CliError::Runtime)?;
    if args.raw {
        println!("{}", token.token.as_str());
        return Ok(());
    }
    println!("Access token   {}", token.token.as_str());
    println!(
        "Sign-in link   {}",
        banner::sign_in_link(config.daemon.bind_addr, &token.token)
    );
    if let Some(addr) = banner::lan_address(config.daemon.bind_addr) {
        println!("On your LAN    {}", banner::sign_in_link(addr, &token.token));
    }
    eprintln!("Anyone with this token can control your home. Keep it private.");
    Ok(())
}

fn run_homekit(flag: Option<&Path>) -> CliResult {
    let path = existing_config(flag)?;
    // Apple Home may have been turned on from the app rather than in wrath.toml.
    let merged = wrath_daemon::managed::merge_managed(&load_config(&path)?);
    let from_app = merged.managed.contains_key("homekit");
    let config = merged.config;
    let section = config.homekit.as_ref();
    // Nothing is created for a bridge that is not added or is turned off: the code only
    // means something once the bridge runs.
    homekit_setup::check_added(section, from_app, &path).map_err(CliError::Runtime)?;
    let vault = if config.vault.as_ref().is_some_and(|section| section.enabled) {
        Some(std::sync::Arc::new(
            wrath_daemon::vault_cli::open_vault_for(&config)?,
        ))
    } else {
        None
    };
    let configured = section
        .map(|hk| hk.setup_code.trim().to_string())
        .unwrap_or_default();
    let configured = if wrath_daemon::config::is_vault_handle(&configured) {
        wrath_daemon::runtime::resolve_config_secret(
            vault.as_ref(),
            "homekit.setup_code",
            "/adapters/homekit",
            &configured,
        )?
    } else {
        configured
    };
    let details = homekit_setup::load_pairing_details(
        &config.homekit_pairing_store(),
        &configured,
        vault.as_ref(),
    )
    .map_err(CliError::Runtime)?;
    if details.locked {
        return Err(CliError::Runtime(homekit_setup::LOCKED.to_string()));
    }

    println!("Bridge device ID: {}", details.device_id);
    println!("Paired controllers: {}", details.paired_controllers);
    println!("Apple Home pairing code: {}", details.setup_code);
    println!();
    match details.qr {
        Ok(qr) => {
            println!("{qr}");
            println!("In the Home app, tap Add Accessory, then scan the code or type the numbers.");
        }
        Err(_) => {
            println!("Could not draw the QR code. In the Home app, tap Add Accessory and type the pairing code.");
            if let Some(uri) = details.setup_uri {
                println!("Setup link: {uri}");
            }
        }
    }
    if details.paired {
        println!("This hub is already added to Apple Home.");
    }
    Ok(())
}

fn run_vault(flag: Option<&Path>, action: VaultAction) -> CliResult {
    quiet_logs();
    let path = existing_config(flag)?;
    let config = load_settled(&path)?;
    let report = match action {
        VaultAction::SealSecret(args) => wrath_daemon::vault_cli::seal_secret(
            &path,
            &wrath_daemon::vault_cli::owner_for(
                &wrath_daemon::managed::merge_managed(&config).config,
                &args.name,
                args.adapter.as_deref(),
            )
                .map_err(CliError::Usage)?,
            &args.name,
            &args.kind,
            &args.allowed_hosts,
            args.value_env.as_deref(),
        )?,
        VaultAction::SealOauth(args) => wrath_daemon::vault_cli::seal_oauth(
            &path,
            &args.adapter,
            &args.name,
            &args.token_url,
            &args.allowed_hosts,
            args.client_id.as_deref(),
            args.client_secret_env.as_deref(),
            args.refresh_token_env.as_deref(),
        )?,
        VaultAction::List => wrath_daemon::vault_cli::list(&path)?,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn run_backup_create(flag: Option<&Path>, args: BackupCreateArgs) -> CliResult {
    quiet_logs();
    let config_path = existing_config(flag)?;
    let config = load_settled(&config_path)?;
    let passphrase = read_passphrase(&args.passphrase).await?;

    let mut extra_key_files = Vec::new();
    for spec in &args.extra_keys {
        let Some((name, path)) = spec.split_once('=') else {
            return Err(CliError::Usage(format!(
                "--extra-key {spec} is not NAME=PATH. Fix: write it like --extra-key lutron=/path/to/key.pem"
            )));
        };
        extra_key_files.push((name.to_string(), PathBuf::from(path)));
    }
    // Everything the hub keeps in its data folder that a restore needs (one checked list).
    let sources = wrath_daemon::backup::hub_backup_sources(&config);
    sources.require_complete().map_err(CliError::Runtime)?;
    for (name, file) in sources.extra_files {
        if !extra_key_files.iter().any(|(existing, _)| *existing == name) {
            extra_key_files.push((name, file));
        }
    }
    let request = BackupCreateRequest {
        config_path: Some(config_path.clone()),
        rooms_path: sources.rooms_path,
        state_db_path: sources.state_db_path,
        active_flows: load_persisted_flows(&config)?,
        vault_path: sources.vault_path,
        homekit_pairing_path: sources.homekit_pairing_path,
        extra_key_files,
        kdf_params: BackupKdfParams::default(),
    };

    if let Some(parent) = args.output.parent().filter(|p| !p.as_os_str().is_empty()) {
        access::create_private_dir(parent).map_err(CliError::Runtime)?;
    }
    let manifest = if args.replace {
        wrath_daemon::backup::create_encrypted_backup_replacing(&request, passphrase.as_bytes(), &args.output)
    } else {
        create_encrypted_backup(&request, passphrase.as_bytes(), &args.output)
    }
    .map_err(backup_failed)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&manifest_json(&manifest))?);
    } else {
        println!("Backup saved to {}", args.output.display());
        println!("  Contains: {}", wrath_daemon::backup::describe_contents(&manifest));
    }
    Ok(())
}

/// A backup failure in plain words.
fn backup_failed(err: BackupError) -> CliError {
    CliError::Runtime(match err {
        BackupError::Io { path, source } => {
            format!("could not use {}: {}", path.display(), access::plain_io(&source))
        }
        BackupError::AuthenticationFailed => "the backup did not open: the passphrase is wrong, \
                                             or the file was changed or damaged"
            .to_string(),
        BackupError::ChecksumMismatch(_) | BackupError::InvalidArchive(_) => {
            format!("the backup is damaged and cannot be used ({err})")
        }
        BackupError::OutputExists(path) => format!(
            "{} already exists, so nothing was written. Fix: choose another --output, or add \
             --replace to replace it (the new backup is complete before the old one is removed)",
            path.display()
        ),
        BackupError::IsAFolder(path) => format!(
            "{} is a folder, so no file was written there. Fix: give the file's name too, for \
             example --output {}",
            path.display(),
            path.join("home.wrathbak").display()
        ),
        BackupError::FolderInTheWay(path) => format!(
            "{} is a folder, where the backup has a file. Fix: move that folder away (or \
             remove it), then restore again",
            path.display()
        ),
        BackupError::NotAFolder(path) => format!(
            "{} is a file, not a folder. Fix: choose a folder with --target-dir",
            path.display()
        ),
        BackupError::SwapUndone { old, source } => format!(
            "the restored home could not be put in place, and the old one could not be moved \
             back ({}). The old home is kept whole at {}: move it back by hand",
            access::plain_io(&source),
            old.display()
        ),
        BackupError::PassphraseTooShort => {
            "the backup passphrase must be at least 12 characters".to_string()
        }
        BackupError::UnsupportedVersion(version) => format!(
            "this backup was made by a different version of Wrath (format {version}); \
             use a matching wrathd to restore it"
        ),
        other => other.to_string(),
    })
}

fn run_backup_list(flag: Option<&Path>, args: BackupListArgs) -> CliResult {
    let dir = match args.dir {
        Some(dir) => dir,
        None => {
            let config = load_config(&existing_config(flag)?)?;
            config
                .backup
                .as_ref()
                .and_then(|section| section.archive_dir.clone())
                .unwrap_or_else(|| config.daemon.data_dir.join("backups"))
        }
    };
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("No backups yet in {}", dir.display());
            return Ok(());
        }
        Err(err) => {
            return Err(CliError::Runtime(format!(
                "could not read {}: {}",
                dir.display(),
                access::plain_io(&err)
            )))
        }
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_backup = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "wrathbak");
        if !is_backup {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .map(chrono::DateTime::<chrono::Local>::from);
        found.push((modified, meta.len(), path));
    }
    if found.is_empty() {
        println!("No backups yet in {}", dir.display());
        return Ok(());
    }
    found.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    println!("Backups in {} (newest first):", dir.display());
    for (modified, size, path) in found {
        let when = modified
            .map(|time| time.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "unknown date".to_string());
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        println!("  {when}  {:>8}  {name}", human_size(size));
    }
    Ok(())
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

async fn run_backup_verify(args: BackupVerifyArgs) -> CliResult {
    quiet_logs();
    let passphrase = read_passphrase(&args.passphrase).await?;
    let manifest =
        verify_encrypted_backup(&args.archive, passphrase.as_bytes()).map_err(backup_failed)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&manifest_json(&manifest))?);
    } else {
        println!("Backup is intact: {}", args.archive.display());
        println!(
            "  Created:  {}",
            manifest.created_at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M")
        );
        println!("  Contains: {}", wrath_daemon::backup::describe_contents(&manifest));
    }
    Ok(())
}

async fn run_backup_restore(flag: Option<&Path>, args: BackupRestoreArgs) -> CliResult {
    quiet_logs();
    let mut live_dirs = vec![args.target_dir.clone()];
    if let Ok(path) = existing_config(flag) {
        if let Ok(config) = DaemonConfig::load(&path) {
            live_dirs.push(config.daemon.data_dir);
        }
    }
    for dir in &live_dirs {
        if hub_is_running(dir) {
            return Err(CliError::Runtime(format!(
                "the hub is running with data in {}. Stop the hub first, then restore",
                dir.display()
            )));
        }
    }

    if !args.replace {
        let mut present = wrath_daemon::backup::restore_target_contents(&args.target_dir).map_err(
            |err| {
                CliError::Runtime(format!(
                    "could not read {}: {}",
                    args.target_dir.display(),
                    access::plain_io(&err)
                ))
            },
        )?;
        if let Some(config_out) = args.config_out.as_ref().filter(|path| path.exists()) {
            present.push(config_out.display().to_string());
        }
        if !present.is_empty() {
            return Err(CliError::Runtime(
                wrath_daemon::backup::restore_target_not_empty(&args.target_dir, &present),
            ));
        }
    }
    let passphrase = read_passphrase(&args.passphrase).await?;
    // The restore is built beside the target and swapped in whole: a failure changes nothing.
    let report = restore_encrypted_backup_into_folder(
        &args.archive,
        passphrase.as_bytes(),
        &args.target_dir,
        args.config_out.as_deref(),
    )
    .map_err(|err| {
        let undone = matches!(err, BackupError::SwapUndone { .. });
        match backup_failed(err) {
            CliError::Runtime(words) if !undone => CliError::Runtime(format!(
                "{words}. Nothing was changed in {}",
                args.target_dir.display()
            )),
            other => other,
        }
    })?;
    let config_path = args.config_out.clone().unwrap_or_else(|| args.target_dir.join("wrath.toml"));
    let config_data_dir = restored_data_dir(&config_path);
    let next = restore_next_words(config_data_dir.as_deref());
    if args.json {
        let mut answer = restore_json(&report);
        answer["config_data_dir"] = json!(config_data_dir);
        answer["next"] = json!(next);
        println!("{}", serde_json::to_string_pretty(&answer)?);
    } else {
        println!("Restored {} into {}", args.archive.display(), args.target_dir.display());
        println!("  Contains: {}", wrath_daemon::backup::describe_contents(&report.manifest));
        println!("  Files written: {}", report.restored_files.len());
        if !report.removed_leftovers.is_empty() {
            println!(
                "  Removed {} left beside it by earlier interrupted restores",
                match report.removed_leftovers.len() {
                    1 => "a folder".to_owned(),
                    n => format!("{n} folders"),
                }
            );
        }
        println!("Next: {next}");
    }
    Ok(())
}

/// The data folder the restored configuration at `config_path` names, as written there.
fn restored_data_dir(config_path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(config_path).ok()?;
    let config: toml::Table = toml::from_str(&text).ok()?;
    config.get("daemon")?.get("data_dir")?.as_str().map(str::to_owned)
}

/// What to do with a restored folder: it holds the backup's files, and its configuration still
/// names the data folder of the hub the backup was made on.
fn restore_next_words(config_data_dir: Option<&str>) -> String {
    let names = config_data_dir
        .map(|dir| format!(" Its wrath.toml still names {dir} as its data folder, so a hub started with it as it is reads that folder, not this one."))
        .unwrap_or_default();
    format!(
        "this folder holds the backup's files; it is not a hub's data folder yet.{names} Put the files in place as the Restore steps of the Backup and restore guide say, then run wrathd check and start the hub."
    )
}

fn run_access_mint(flag: Option<&Path>, args: AccessMintArgs) -> CliResult {
    quiet_logs();
    let config = load_settled(&existing_config(flag)?)?;
    let store = open_state_store(&config)?;

    let principal = PrincipalId::new(&args.id)
        .map_err(|_| CliError::Usage(format!("--id {} is not a valid id. Fix: use a form like /principals/alex", args.id)))?;
    let role = PrincipalRole::parse(&args.role)?;
    let display_name = args.name.clone().unwrap_or_else(|| {
        args.id
            .rsplit('/')
            .next()
            .filter(|tail| !tail.is_empty())
            .unwrap_or(&args.id)
            .to_string()
    });
    let minted = store
        .mint_principal(principal, role, display_name)
        .map_err(|err| {
            if err.to_string().contains("already exists") {
                CliError::Usage(format!(
                    "{} already has access. Fix: to give it a new token, remove its access with \
                     `wrathd access revoke --id {}` and mint it again with the same command; or \
                     choose another --id",
                    args.id, args.id
                ))
            } else {
                state_problem(&config, &err)
            }
        })?;

    if args.json {
        let payload = json!({
            "principal": minted.record.principal.to_string(),
            "role": minted.record.role.as_str(),
            "display_name": &minted.record.display_name,
            "kind": &minted.record.kind,
            "subscriber_class": &minted.record.subscriber_class,
            "revoked": minted.record.revoked,
            "created_at": &minted.record.created_at,
            "updated_at": &minted.record.updated_at,
            "grant_count": minted.grants.len(),
            "bearer_token": &minted.bearer_token,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "Access for {} ({})",
            minted.record.display_name,
            minted.record.role.as_str()
        );
        println!("  Token  {}", minted.bearer_token.as_str());
    }
    eprintln!("Save this token now: it is shown once and cannot be shown again.");
    Ok(())
}

fn run_access_list(flag: Option<&Path>, args: JsonArgs) -> CliResult {
    quiet_logs();
    let config = load_settled(&existing_config(flag)?)?;
    let store = open_state_store(&config)?;
    let records = store.list_principals()?;

    if args.json {
        let principals = records
            .into_iter()
            .map(|record| {
                json!({
                    "principal": record.principal.to_string(),
                    "role": record.role.as_str(),
                    "display_name": record.display_name,
                    "kind": record.kind,
                    "subscriber_class": record.subscriber_class,
                    "revoked": record.revoked,
                    "created_at": record.created_at,
                    "updated_at": record.updated_at,
                })
            })
            .collect::<Vec<_>>();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "principals": principals }))?
        );
        return Ok(());
    }
    if records.is_empty() {
        println!("Only the hub's own access token exists. Add more with `wrathd access mint`.");
        return Ok(());
    }
    for record in records {
        let status = if record.revoked { "revoked" } else { "active" };
        println!(
            "  {:<20} {:<8} {:<8} {}",
            record.display_name,
            record.role.as_str(),
            status,
            record.principal
        );
    }
    Ok(())
}

fn run_access_revoke(flag: Option<&Path>, args: AccessRevokeArgs) -> CliResult {
    quiet_logs();
    let config = load_settled(&existing_config(flag)?)?;
    let store = open_state_store(&config)?;
    let principal = PrincipalId::new(&args.id)
        .map_err(|_| CliError::Usage(format!("--id {} is not a valid id", args.id)))?;
    let known = store
        .list_principals()?
        .into_iter()
        .any(|record| record.principal == principal);
    if store.revoke_principal(&principal).map_err(|err| state_problem(&config, &err))? {
        println!("Access removed for {}", args.id);
        println!(
            "  Its tokens no longer work. To give it access again: wrathd access mint --id {} --role <role>",
            args.id
        );
    } else if known {
        println!(
            "Access for {} was already removed. To give it access again: wrathd access mint --id {} --role <role>",
            args.id, args.id
        );
    } else {
        println!("Nothing to remove: no access exists for {}. See who has access with: wrathd access list", args.id);
    }
    Ok(())
}

fn open_state_store(config: &DaemonConfig) -> CliResult<StateStore> {
    if let Some(parent) = config
        .daemon
        .state_db
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    StateStore::open(&StateStorage::SqliteFile(config.daemon.state_db.clone()))
        .map_err(|err| state_problem(config, &err))
}

/// A failure of the hub's state database in plain words: a data folder the hub may not write
/// to, or a full disk, is said as that, naming the folder; anything else as it is.
fn state_problem(config: &DaemonConfig, err: &dyn std::fmt::Display) -> CliError {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    let folder = config
        .daemon
        .state_db
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(&config.daemon.data_dir)
        .display()
        .to_string();
    if ["readonly database", "read-only", "permission denied", "operation not permitted", "unable to open database file"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        CliError::Runtime(format!(
            "The hub may not write to its data folder {folder}. Nothing was changed. Let the hub's user write to that folder, then try again"
        ))
    } else if ["disk is full", "no space left", "quota"].iter().any(|needle| lower.contains(needle)) {
        CliError::Runtime(format!(
            "The disk the hub's data folder {folder} is on is full. Nothing was changed. Free some space, then try again"
        ))
    } else {
        CliError::Runtime(raw)
    }
}

fn load_persisted_flows(config: &DaemonConfig) -> CliResult<Vec<FlowSpec>> {
    if !config.daemon.state_db.exists() {
        return Ok(Vec::new());
    }
    let store = open_state_store(config)?;
    Ok(store.list_flows()?)
}

async fn read_passphrase(args: &PassphraseArgs) -> CliResult<Zeroizing<String>> {
    if args.passphrase_stdin {
        if std::io::stdin().is_terminal() {
            eprint!("Backup passphrase: ");
        }
        let mut line = tokio::task::spawn_blocking(read_line_from_stdin).await??;
        while line.ends_with(['\r', '\n']) {
            line.pop();
        }
        if line.is_empty() {
            return Err(CliError::Usage("the passphrase from stdin was empty".to_string()));
        }
        return Ok(line);
    }

    let name = args
        .passphrase_env
        .as_deref()
        .unwrap_or(DEFAULT_BACKUP_PASSPHRASE_ENV);
    let value = Zeroizing::new(std::env::var(name).map_err(|_| {
        CliError::Usage(format!(
            "the environment variable {name} is not set. Fix: set it to the backup passphrase, \
             or pass --passphrase-stdin"
        ))
    })?);
    if value.is_empty() {
        return Err(CliError::Usage(format!(
            "the environment variable {name} is empty"
        )));
    }
    Ok(value)
}

fn read_line_from_stdin() -> std::io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

fn manifest_json(manifest: &BackupManifest) -> serde_json::Value {
    json!({
        "version": manifest.version,
        "created_at": &manifest.created_at,
        "has_config": manifest.has_config,
        "has_rooms": manifest.has_rooms,
        "has_state_db": manifest.has_state_db,
        "flow_count": manifest.flow_count,
        "scene_count": manifest.scene_count,
        "access_count": manifest.access_count,
        "has_vault": manifest.has_vault,
        "has_homekit_pairings": manifest.has_homekit_pairings,
        "extra_key_files": &manifest.extra_key_files,
        "entries_sha256": &manifest.entries_sha256,
    })
}

fn restore_json(report: &BackupRestoreReport) -> serde_json::Value {
    json!({
        "manifest": manifest_json(&report.manifest),
        "restored_files": &report.restored_files,
        "restored_flows": &report.restored_flows,
        "removed_leftovers": &report.removed_leftovers,
    })
}
