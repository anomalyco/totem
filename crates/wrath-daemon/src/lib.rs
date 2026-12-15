//! `wrath-daemon`: the Wrath hub process (`wrathd`).
//!
//! The hub builds one [`wrath_core::EventBus`], one [`wrath_core::Supervisor`],
//! starts its own parts, then every configured integration declared in
//! [`config::DaemonConfig`], each isolated under [`supervise`].
//! It intentionally owns no bus logic of its own: all coordination goes through the
//! public `wrath-core` API, and every network surface is a normal `Adapter`.
//!
//! Two surfaces live here:
//! - [`runtime`] wires the bus, durable state, and Adapters into a [`runtime::RunningDaemon`].
//! - [`config`] and [`backup`] describe the on-disk configuration and encrypted backup format.
//!
//! The `wrathd` binary in `src/main.rs` is a thin `clap` front end over these modules.

pub mod access;
pub mod admin;
pub mod backup;
pub mod banner;
pub mod catalog;
pub mod cert_pin;
pub mod closed_pipe;
pub mod config;
pub mod config_report;
pub mod driver;
pub mod error_log;
pub(crate) mod helpers_check;
pub mod connect;
pub mod ha_readonly;
pub mod hand_files;
pub mod home_time;
pub mod homekit_setup;
pub mod integrations;
pub mod locate;
pub mod logging;
pub mod managed;
pub mod plugins;
pub(crate) mod rooms;
pub mod runtime;
pub mod secret_uses;
pub mod start_check;
pub mod serial_ports;
pub mod supervise;
pub mod typed_names;
pub mod vault_cli;
pub mod web_app;

pub use backup::{
    create_encrypted_backup, restore_encrypted_backup, verify_encrypted_backup,
    BackupCreateRequest, BackupError,
    BackupKdfParams, BackupManifest, BackupRestoreReport, BackupRestoreTargets,
};
pub use config::{ConfigError, DaemonConfig, SafetyProfile};
pub use ha_readonly::{
    is_read_only_allowed_type, ReadOnlyHaBridgeAdapter, ReadOnlyWsConnection, ReadOnlyWsTransport,
    READ_ONLY_ALLOWED_HA_TYPES,
};
pub use runtime::{DaemonError, DaemonOptions, DaemonRuntime, RunningDaemon};
