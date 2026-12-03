//! `totem-daemon`: process entry points for a Totem node.
//!
//! The daemon builds one [`totem_core::EventBus`], one [`totem_core::Supervisor`],
//! and starts every enabled built-in Adapter declared in [`config::DaemonConfig`].
//! It intentionally owns no bus logic of its own: all coordination goes through the
//! public `totem-core` API, and every network surface is a normal `Adapter`.
//!
//! Two surfaces live here:
//! - [`runtime`] wires the bus, durable state, and Adapters into a [`runtime::RunningDaemon`].
//! - [`config`] and [`backup`] describe the on-disk configuration and encrypted backup format.
//!
//! The `totemd` binary in `src/main.rs` is a thin `clap` front end over these modules.

pub mod access;
pub mod backup;
pub mod config;
pub mod config_report;
pub mod ha_readonly;
pub mod homekit_setup;
pub mod integrations;
pub mod runtime;
pub mod supervise;
pub mod vault_cli;

pub use backup::{
    create_encrypted_backup, restore_encrypted_backup, BackupCreateRequest, BackupError,
    BackupKdfParams, BackupManifest, BackupRestoreReport, BackupRestoreTargets,
};
pub use config::{ConfigError, DaemonConfig, SafetyProfile};
pub use ha_readonly::{
    is_read_only_allowed_type, ReadOnlyHaBridgeAdapter, ReadOnlyWsConnection, ReadOnlyWsTransport,
    READ_ONLY_ALLOWED_HA_TYPES,
};
pub use runtime::{DaemonError, DaemonRuntime, RunningDaemon};
