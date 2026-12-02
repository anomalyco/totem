//! `totem-mcp` stdio MCP server binary.

use std::io::{self, Write as _};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::io::BufReader;
use totem_mcp::McpServer;

/// Totem Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
#[derive(Debug, Parser)]
#[command(name = "totem-mcp", version, about = "Totem Agent MCP stdio server")]
struct Args {
    /// Base URL of the Totem HTTP server.
    #[arg(long, env = "TOTEM_URL", default_value = "http://127.0.0.1:8080")]
    url: String,

    /// Agent principal capability token (dedicated env var, never sharing human TOTEM_TOKEN).
    #[arg(long, env = "TOTEM_AGENT_TOKEN")]
    token: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();

    // Direct all diagnostics strictly to stderr so stdout carries only JSON-RPC 2.0 frames.
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let server = match McpServer::try_new(args.url.as_str(), args.token.as_str()) {
        Ok(server) => Arc::new(server),
        Err(err) => {
            let _ = writeln!(io::stderr(), "totem-mcp error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();

    match server.serve(stdin, stdout).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "totem-mcp error: {err}");
            ExitCode::FAILURE
        }
    }
}
