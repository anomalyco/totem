//! Minimal `totem-server` binary booting an in-memory `EventBus` + `Supervisor`
//! with `ServerAdapter` listening on `TOTEM_BIND` (default `127.0.0.1:8080`).
//!
//! Root credential provisioning (M8):
//! - `TOTEM_ROOT_TOKEN`: operator-supplied secret (minimum 32 printable ASCII characters)
//! - `TOTEM_ROOT_TOKEN_FILE`: path to write the token (or CSPRNG-generated token) with mode `0600`
//! - `--print-root-token`: prints the token to `stderr` only (never via `tracing::info!`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use totem_core::{
    BusAction, EventBus, Grant, GrantEffect, GrantTarget, PathGlob, PrincipalId, SchemaPattern,
    Supervisor,
};
use totem_server::{provision_root_token, RootTokenSource, ServerAdapter};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let mut print_root_token = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--print-root-token" => print_root_token = true,
            "--help" | "-h" => {
                eprintln!(
                    "Usage: totem-server [--print-root-token]\n\
                     Env:\n  \
                       TOTEM_BIND             Bind address (default 127.0.0.1:8080)\n  \
                       TOTEM_ROOT_TOKEN       Operator-supplied root bearer token (min 32 chars)\n  \
                       TOTEM_ROOT_TOKEN_FILE  Write root token to file with mode 0600"
                );
                return Ok(());
            }
            other => {
                return Err(format!("unknown argument '{other}'; pass --help for usage").into());
            }
        }
    }

    let env_token = std::env::var("TOTEM_ROOT_TOKEN").ok();
    let token_file = std::env::var("TOTEM_ROOT_TOKEN_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let provisioned = provision_root_token(
        env_token.as_deref(),
        token_file.as_deref(),
        print_root_token,
    )
    .map_err(std::io::Error::other)?;

    let bind_raw = std::env::var("TOTEM_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let bind_addr: SocketAddr = bind_raw.parse()?;

    let bus = EventBus::new("totem-local");
    totem_adapter_sdk::schemas::install_home_safety(&bus);
    let root = PrincipalId::root();

    // Bootstrap root principal grants (even root is governed by GrantTable).
    for action in [
        BusAction::Emit,
        BusAction::Receive,
        BusAction::Request,
        BusAction::Spawn,
        BusAction::Mount,
        BusAction::Approve,
        BusAction::RegisterSchema,
    ] {
        bus.grants().add_grant(Grant::new(
            root.clone(),
            action,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))?;
    }

    let root_cap_token = bus.grants().mint_stream_token(
        &root,
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        86_400 * 30,
    )?;

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let server = Arc::new(
        ServerAdapter::new(bind_addr).with_root_bearer(&provisioned.token, root_cap_token),
    );
    let mut addr_rx = server.bound_addr_watcher();
    supervisor.start_root_adapter(server)?;

    let bound = loop {
        if let Some(addr) = *addr_rx.borrow() {
            break addr;
        }
        addr_rx.changed().await?;
    };

    tracing::info!(%bound, "totem-server listening (in-memory core, zero disk persistence)");
    tracing::info!("OpenAPI 3.1 spec available at http://{bound}/v1/openapi.json");
    // M8: Never log capability bearer tokens via tracing at any log level.
    let source_label = match provisioned.source {
        RootTokenSource::EnvVar => "env",
        RootTokenSource::Generated => "csprng",
    };
    tracing::info!(
        principal = %root,
        source = source_label,
        wrote_file = provisioned.wrote_file.is_some(),
        "root bearer credential provisioned (redacted from logs)"
    );

    if provisioned.should_print_stderr {
        eprintln!("TOTEM_ROOT_TOKEN={}", provisioned.token);
    }

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down totem-server");
    supervisor.shutdown_all();
    Ok(())
}
