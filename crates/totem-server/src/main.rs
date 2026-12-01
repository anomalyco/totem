//! Minimal `totem-server` binary booting an in-memory `EventBus` + `Supervisor`
//! with `ServerAdapter` listening on `TOTEM_BIND` (default `127.0.0.1:8080`).

use std::net::SocketAddr;
use std::sync::Arc;

use totem_core::{
    BusAction, EventBus, Grant, GrantEffect, GrantTarget, PathGlob, PrincipalId, SchemaPattern,
    Supervisor,
};
use totem_server::ServerAdapter;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let bind_raw = std::env::var("TOTEM_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let bind_addr: SocketAddr = bind_raw.parse()?;

    let bus = EventBus::new("totem-local");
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

    let _bootstrap_token = bus
        .grants()
        .mint_stream_token(
            &root,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            3600,
        )?
        .encode_bearer()?;

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let server = Arc::new(ServerAdapter::new(bind_addr));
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
    // M8: Never log capability bearer tokens at info or any other log level.
    tracing::info!(principal = %root, ttl_secs = 3600, "ephemeral root capability token minted (redacted from logs)");

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down totem-server");
    supervisor.shutdown_all();
    Ok(())
}
