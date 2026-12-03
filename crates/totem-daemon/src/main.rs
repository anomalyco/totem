//! `totemd`: the operating entry point for a Totem node.
//!
//! Every command is deliberately explicit. Secrets never appear on the command
//! line: the root bearer token is only printed when explicitly requested, and
//! backup passphrases are read from an environment variable or stdin.

use std::io::{BufRead as _, Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use totem_adapter_flow::FlowSpec;
use totem_adapter_state::{PrincipalRole, StateStorage, StateStore};
use totem_core::PrincipalId;
use totem_daemon::backup::{
    create_encrypted_backup, restore_encrypted_backup, BackupCreateRequest, BackupKdfParams,
    BackupManifest, BackupRestoreReport, BackupRestoreTargets,
};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;
use zeroize::Zeroizing;

const DEFAULT_BACKUP_PASSPHRASE_ENV: &str = "TOTEM_BACKUP_PASSPHRASE";

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(
    name = "totemd",
    version,
    about = "Totem daemon: one EventBus, one Supervisor, every enabled Adapter"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the daemon and run until SIGINT or SIGTERM.
    Run(RunArgs),
    /// Write a starter configuration file.
    Init(InitArgs),
    /// Create or restore an encrypted backup archive.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Mint, list, or revoke durable principals.
    Principal {
        #[command(subcommand)]
        action: PrincipalAction,
    },
    /// Seal secrets and OAuth credentials into the encrypted vault.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
}

#[derive(Args)]
struct RunArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
    /// Print the root bearer token to stderr once at startup.
    #[arg(long)]
    print_root_token: bool,
}

#[derive(Args)]
struct InitArgs {
    /// Configuration file to create.
    #[arg(long, value_name = "PATH", default_value = "totem.toml")]
    output: PathBuf,
    /// Data directory referenced by the generated configuration.
    #[arg(long, value_name = "DIR", default_value = "./totem-data")]
    data_dir: PathBuf,
    /// Overwrite an existing configuration file.
    #[arg(long)]
    force: bool,
}

#[derive(Subcommand)]
enum BackupAction {
    /// Encrypt configuration, state, and active Flows into one archive.
    Create(BackupCreateArgs),
    /// Decrypt an archive into a target directory.
    Restore(BackupRestoreArgs),
}

#[derive(Args)]
struct BackupCreateArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
    /// Archive to create.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
    /// Environment variable holding the passphrase.
    #[arg(long, value_name = "NAME")]
    passphrase_env: Option<String>,
    /// Read the passphrase from stdin instead of the environment.
    #[arg(long)]
    passphrase_stdin: bool,
    /// Additional key files to include as NAME=PATH (repeatable).
    #[arg(long = "extra-key", value_name = "NAME=PATH")]
    extra_keys: Vec<String>,
}

#[derive(Args)]
struct BackupRestoreArgs {
    /// Archive to restore.
    #[arg(long, value_name = "PATH")]
    archive: PathBuf,
    /// Directory receiving the restored files.
    #[arg(long, value_name = "DIR")]
    target_dir: PathBuf,
    /// Optional path for the restored configuration file.
    #[arg(long, value_name = "PATH")]
    config_out: Option<PathBuf>,
    /// Environment variable holding the passphrase.
    #[arg(long, value_name = "NAME")]
    passphrase_env: Option<String>,
    /// Read the passphrase from stdin instead of the environment.
    #[arg(long)]
    passphrase_stdin: bool,
}

#[derive(Subcommand)]
enum PrincipalAction {
    /// Mint a durable principal and print its bearer token once.
    Mint(PrincipalMintArgs),
    /// List principal metadata (never tokens).
    List(PrincipalListArgs),
    /// Revoke a principal and every token issued to it.
    Revoke(PrincipalRevokeArgs),
}

#[derive(Subcommand)]
enum VaultAction {
    /// Seal a static API key, bearer token, or password.
    SealSecret(SealSecretArgs),
    /// Seal an OAuth 2.0 refresh credential.
    SealOauth(SealOauthArgs),
    /// List sealed secret metadata (never values).
    List(VaultListArgs),
}

#[derive(Args)]
struct SealSecretArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
    /// Adapter principal that owns the secret, for example /adapters/aladdin.
    #[arg(long, value_name = "PRINCIPAL")]
    adapter: String,
    /// Bare secret name behind the secret:// handle, for example aladdin_oauth.
    #[arg(long, value_name = "NAME")]
    name: String,
    /// Secret kind: api-key, bearer-token, or password.
    #[arg(long, value_name = "KIND", value_parser = ["api-key", "bearer-token", "password"])]
    kind: String,
    /// Host the secret may be injected into (repeatable).
    #[arg(long = "allowed-host", value_name = "HOST", required = true)]
    allowed_hosts: Vec<String>,
    /// Environment variable holding the secret; stdin is read when omitted.
    #[arg(long, value_name = "ENV")]
    value_env: Option<String>,
}

#[derive(Args)]
struct SealOauthArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
    /// Adapter principal that owns the credential, for example /adapters/aladdin.
    #[arg(long, value_name = "PRINCIPAL")]
    adapter: String,
    /// Bare secret name behind the secret:// handle, for example aladdin_oauth.
    #[arg(long, value_name = "NAME")]
    name: String,
    /// OAuth 2.0 token endpoint.
    #[arg(long, value_name = "URL")]
    token_url: String,
    /// Host the access token may be injected into (repeatable).
    #[arg(long = "allowed-host", value_name = "HOST", required = true)]
    allowed_hosts: Vec<String>,
    /// OAuth 2.0 client id, when the token endpoint uses the RFC 6749 form grant.
    #[arg(long, value_name = "ID")]
    client_id: Option<String>,
    /// Environment variable holding the OAuth client secret.
    #[arg(long, value_name = "ENV")]
    client_secret_env: Option<String>,
    /// Environment variable holding the refresh token; stdin is read when omitted.
    #[arg(long, value_name = "ENV")]
    refresh_token_env: Option<String>,
}

#[derive(Args)]
struct VaultListArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

#[derive(Args)]
struct PrincipalMintArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
    /// Principal path, for example /principals/alex.
    #[arg(long, value_name = "PATH")]
    id: String,
    /// admin, family, guest, or agent.
    #[arg(long, value_name = "ROLE", value_parser = ["admin", "family", "guest", "agent"])]
    role: String,
    /// Optional human-readable display name.
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
}

#[derive(Args)]
struct PrincipalListArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

#[derive(Args)]
struct PrincipalRevokeArgs {
    /// Path to totem.toml.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
    /// Principal path, for example /principals/alex.
    #[arg(long, value_name = "PATH")]
    id: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("totemd: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> CliResult {
    match cli.command {
        Command::Run(args) => run_daemon(args).await,
        Command::Init(args) => run_init(args),
        Command::Backup { action } => match action {
            BackupAction::Create(args) => run_backup_create(args).await,
            BackupAction::Restore(args) => run_backup_restore(args).await,
        },
        Command::Principal { action } => match action {
            PrincipalAction::Mint(args) => run_principal_mint(args),
            PrincipalAction::List(args) => run_principal_list(args),
            PrincipalAction::Revoke(args) => run_principal_revoke(args),
        },
        Command::Vault { action } => run_vault(action),
    }
}

fn run_vault(action: VaultAction) -> CliResult {
    init_tracing("warn");
    let report = match action {
        VaultAction::SealSecret(args) => totem_daemon::vault_cli::seal_secret(
            &args.config,
            &args.adapter,
            &args.name,
            &args.kind,
            &args.allowed_hosts,
            args.value_env.as_deref(),
        )?,
        VaultAction::SealOauth(args) => totem_daemon::vault_cli::seal_oauth(
            &args.config,
            &args.adapter,
            &args.name,
            &args.token_url,
            &args.allowed_hosts,
            args.client_id.as_deref(),
            args.client_secret_env.as_deref(),
            args.refresh_token_env.as_deref(),
        )?,
        VaultAction::List(args) => totem_daemon::vault_cli::list(&args.config)?,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn run_daemon(args: RunArgs) -> CliResult {
    let config = DaemonConfig::load(&args.config)?;
    init_tracing(&config.daemon.log_level);

    // Install shutdown signal listeners BEFORE startup so PID 1 catches SIGTERM
    // cleanly even while Adapters are still booting (H4).
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let start_fut = DaemonRuntime::start(config);
    tokio::pin!(start_fut);

    let daemon = {
        #[cfg(unix)]
        {
            tokio::select! {
                res = &mut start_fut => res?,
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("SIGINT received during startup; aborting boot");
                    return Ok(());
                }
                _ = sigterm.recv() => {
                    tracing::info!("SIGTERM received during startup; aborting boot");
                    return Ok(());
                }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                res = &mut start_fut => res?,
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("SIGINT received during startup; aborting boot");
                    return Ok(());
                }
            }
        }
    };

    if args.print_root_token {
        // stderr only: the token must never travel through tracing or stdout.
        eprintln!(
            "root bearer token (shown once; store it securely): {}",
            daemon.root_token()
        );
    }
    tracing::info!(http_addr = %daemon.http_addr(), "totem daemon started");

    // Supervise critical Adapters alongside shutdown signals so a fatal Adapter
    // crash exits non-zero and lets systemd Restart=on-failure recover (H4).
    let mut health_tick = tokio::time::interval(std::time::Duration::from_millis(500));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let failure_reason: Option<String> = loop {
        #[cfg(unix)]
        {
            tokio::select! {
                res = tokio::signal::ctrl_c() => {
                    res?;
                    tracing::info!("SIGINT received; shutting down");
                    break None;
                }
                _ = sigterm.recv() => {
                    tracing::info!("SIGTERM received; shutting down");
                    break None;
                }
                _ = health_tick.tick() => {
                    let failed = daemon.failed_critical_adapters();
                    if !failed.is_empty() {
                        let summary = failed
                            .into_iter()
                            .map(|(p, msg)| format!("{p}: {msg}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        tracing::error!(reason = %summary, "critical Adapter failed; exiting");
                        break Some(summary);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                res = tokio::signal::ctrl_c() => {
                    res?;
                    tracing::info!("SIGINT received; shutting down");
                    break None;
                }
                _ = health_tick.tick() => {
                    let failed = daemon.failed_critical_adapters();
                    if !failed.is_empty() {
                        let summary = failed
                            .into_iter()
                            .map(|(p, msg)| format!("{p}: {msg}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        tracing::error!(reason = %summary, "critical Adapter failed; exiting");
                        break Some(summary);
                    }
                }
            }
        }
    };

    daemon.shutdown().await?;
    if let Some(reason) = failure_reason {
        return Err(IoError::other(format!("critical Adapter failure: {reason}")).into());
    }
    Ok(())
}

fn run_init(args: InitArgs) -> CliResult {
    init_tracing("warn");
    let data_dir_existed = args.data_dir.exists();
    std::fs::create_dir_all(&args.data_dir)?;
    #[cfg(unix)]
    if !data_dir_existed {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&args.data_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = data_dir_existed;

    if args.output.exists() && !args.force {
        return Err(IoError::new(
            ErrorKind::AlreadyExists,
            format!(
                "'{}' already exists; pass --force to overwrite it",
                args.output.display()
            ),
        )
        .into());
    }

    let template = DaemonConfig::default_template(&args.data_dir.to_string_lossy());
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
        .unwrap_or("totem.toml");
    let temporary = parent.join(format!(".{file_name}.tmp.{}", Uuid::now_v7()));
    std::fs::write(&temporary, template.as_bytes())?;
    if let Err(err) = std::fs::rename(&temporary, &args.output) {
        let _ = std::fs::remove_file(&temporary);
        return Err(err.into());
    }

    println!("wrote {}", args.output.display());
    Ok(())
}

async fn run_backup_create(args: BackupCreateArgs) -> CliResult {
    init_tracing("warn");
    let config = DaemonConfig::load(&args.config)?;
    let passphrase = read_passphrase(args.passphrase_env.as_deref(), args.passphrase_stdin).await?;

    let mut extra_key_files = Vec::new();
    for spec in &args.extra_keys {
        let Some((name, path)) = spec.split_once('=') else {
            return Err(IoError::new(
                ErrorKind::InvalidInput,
                format!("invalid --extra-key '{spec}': expected NAME=PATH"),
            )
            .into());
        };
        extra_key_files.push((name.to_string(), PathBuf::from(path)));
    }

    let request = BackupCreateRequest {
        config_path: Some(args.config.clone()),
        state_db_path: config
            .daemon
            .state_db
            .exists()
            .then(|| config.daemon.state_db.clone()),
        active_flows: load_persisted_flows(&config)?,
        vault_path: config
            .vault
            .as_ref()
            .filter(|section| section.enabled && section.path.exists())
            .map(|section| section.path.clone()),
        homekit_pairing_path: config
            .homekit
            .as_ref()
            .filter(|section| section.enabled && section.pairing_store_path.exists())
            .map(|section| section.pairing_store_path.clone()),
        extra_key_files,
        kdf_params: BackupKdfParams::default(),
    };

    let manifest = create_encrypted_backup(&request, passphrase.as_bytes(), &args.output)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&manifest_json(&manifest))?
    );
    Ok(())
}

async fn run_backup_restore(args: BackupRestoreArgs) -> CliResult {
    init_tracing("warn");
    let passphrase = read_passphrase(args.passphrase_env.as_deref(), args.passphrase_stdin).await?;

    std::fs::create_dir_all(&args.target_dir)?;
    let targets = BackupRestoreTargets {
        config_path: Some(
            args.config_out
                .clone()
                .unwrap_or_else(|| args.target_dir.join("totem.toml")),
        ),
        state_db_path: Some(args.target_dir.join("state.db")),
        vault_path: Some(args.target_dir.join("vault.bin")),
        homekit_pairing_path: Some(args.target_dir.join("homekit-pairings.json")),
        extra_keys_dir: Some(args.target_dir.join("keys")),
    };

    let report = restore_encrypted_backup(&args.archive, passphrase.as_bytes(), &targets)?;
    println!("{}", serde_json::to_string_pretty(&restore_json(&report))?);
    Ok(())
}

fn run_principal_mint(args: PrincipalMintArgs) -> CliResult {
    init_tracing("warn");
    let config = DaemonConfig::load(&args.config)?;
    let store = open_state_store(&config)?;

    let principal = PrincipalId::new(&args.id)?;
    let role = PrincipalRole::parse(&args.role)?;
    let display_name = args.name.unwrap_or_else(|| args.id.clone());
    let minted = store.mint_principal(principal, role, display_name)?;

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
    eprintln!("Store this bearer token now: it is shown once and cannot be recovered.");
    Ok(())
}

fn run_principal_list(args: PrincipalListArgs) -> CliResult {
    init_tracing("warn");
    let config = DaemonConfig::load(&args.config)?;
    let store = open_state_store(&config)?;

    let principals = store
        .list_principals()?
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
    Ok(())
}

fn run_principal_revoke(args: PrincipalRevokeArgs) -> CliResult {
    init_tracing("warn");
    let config = DaemonConfig::load(&args.config)?;
    let store = open_state_store(&config)?;

    let principal = PrincipalId::new(&args.id)?;
    let revoked = store.revoke_principal(&principal)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "principal": principal.to_string(),
            "revoked": revoked,
        }))?
    );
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
    Ok(StateStore::open(&StateStorage::SqliteFile(
        config.daemon.state_db.clone(),
    ))?)
}

fn load_persisted_flows(config: &DaemonConfig) -> CliResult<Vec<FlowSpec>> {
    if !config.daemon.state_db.exists() {
        return Ok(Vec::new());
    }
    let store = open_state_store(config)?;
    Ok(store.list_flows()?)
}

async fn read_passphrase(env_name: Option<&str>, from_stdin: bool) -> CliResult<Zeroizing<String>> {
    if from_stdin {
        let mut line = tokio::task::spawn_blocking(read_line_from_stdin).await??;
        while line.ends_with(['\r', '\n']) {
            line.pop();
        }
        if line.is_empty() {
            return Err(
                IoError::new(ErrorKind::InvalidInput, "passphrase from stdin was empty").into(),
            );
        }
        return Ok(line);
    }

    let name = env_name.unwrap_or(DEFAULT_BACKUP_PASSPHRASE_ENV);
    let value = Zeroizing::new(std::env::var(name).map_err(|_| {
        IoError::new(
            ErrorKind::NotFound,
            format!("environment variable {name} is not set; set it or pass --passphrase-stdin"),
        )
    })?);
    if value.is_empty() {
        return Err(IoError::new(
            ErrorKind::InvalidInput,
            format!("environment variable {name} is empty"),
        )
        .into());
    }
    Ok(value)
}

fn read_line_from_stdin() -> std::io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

fn init_tracing(level: &str) {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(_) => EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info")),
    };
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn manifest_json(manifest: &BackupManifest) -> serde_json::Value {
    json!({
        "version": manifest.version,
        "created_at": &manifest.created_at,
        "has_config": manifest.has_config,
        "has_state_db": manifest.has_state_db,
        "flow_count": manifest.flow_count,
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
    })
}
