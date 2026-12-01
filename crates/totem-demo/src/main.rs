//! Runnable interactive Totem Demo (`cargo run -p totem-demo`).
//!
//! Launches all simulated multi-domain Adapters, Flows, Jarvis AI Agent, Storage
//! Recorder, and the zero-config dark-mode Control Plane at `http://127.0.0.1:7777`.

use std::net::SocketAddr;

use totem_demo::DemoApp;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let bind_raw =
        std::env::var("TOTEM_DEMO_BIND").unwrap_or_else(|_| "127.0.0.1:7777".to_string());
    let bind_addr: SocketAddr = bind_raw.parse()?;

    let app = DemoApp::start(bind_addr).await?;
    let addr = app.addr();

    println!();
    println!("  TOTEM — Interactive Live Demo");
    println!("  --------------------------------------------------------");
    println!("  Control Plane UI : http://{addr}/");
    println!("  OpenAPI 3.1 Spec : http://{addr}/v1/openapi.json");
    println!("  Health Endpoint  : http://{addr}/v1/health");
    println!("  Active Adapters  : {}", app.supervisor().running_count());
    println!("  --------------------------------------------------------");
    println!("  Zero YAML dashboards · Zero disk storage in core · Press Ctrl-C to stop.");
    println!();

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down totem-demo");
    app.shutdown();
    Ok(())
}
