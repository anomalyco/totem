//! `wrath-mcp` stdio MCP server binary.
//!
//! The hub's address is found by the same lookup `wrath` uses ([`wrath_daemon::connect`]):
//! `--url`, `$WRATH_URL`, the address in the hub's configuration on this machine, then
//! `http://127.0.0.1:8787`. A configuration file named with `--config` or `$WRATH_CONFIG` is
//! used, or `wrath-mcp` stops: it never falls back to another hub. The access token is the assistant's own (`--token` or
//! `$WRATH_AGENT_TOKEN`), never the hub's own token: an assistant always acts as itself, so
//! its changes are marked as an assistant's and can need a person's approval.

#![forbid(unsafe_code)]

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::io::BufReader;
use wrath_daemon::connect;
use wrath_mcp::McpServer;

const MISSING_TOKEN: &str = "wrath-mcp needs an access token for the assistant. Create one on \
the hub's machine with\n  wrathd access mint --id /principals/assistant --role agent --name \
Assistant\nthen set WRATH_AGENT_TOKEN to it (or pass --token). The hub's own access token is \
never used here: an assistant acts as itself, with only the access you gave it, and changes \
you asked to approve wait for you.";

/// Lets an AI assistant see and control your Wrath home over the Model Context Protocol (stdio).
#[derive(Debug, Parser)]
#[command(name = "wrath-mcp", version, about, long_about = None)]
struct Args {
    /// The hub's address [default: the hub on this machine, or http://127.0.0.1:8787]
    #[arg(long, env = "WRATH_URL", value_name = "URL")]
    url: Option<String>,

    /// The assistant's access token (from `wrathd access mint --role agent`)
    #[arg(long, env = "WRATH_AGENT_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// The hub's configuration file, used to find its address
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Ask a loopback-only daemon to run an Admin or Family credential as an isolated agent
    #[arg(long)]
    allow_privileged_dev: bool,

    /// Enable technical bus tools on a literal loopback hub (agent permissions still apply)
    #[arg(long)]
    enable_raw_bus: bool,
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

    let Some(token) = args.token.filter(|t| !t.trim().is_empty()) else {
        let _ = writeln!(io::stderr(), "{MISSING_TOKEN}");
        return ExitCode::from(2);
    };
    // The address only: an assistant never uses the hub's own token.
    let lookup = connect::discover(args.config.as_deref(), connect::Lookup::AddressOnly);
    let found = connect::resolve(args.url.as_deref(), None, &lookup);
    if let Some(problem) = &found.config_problem {
        let _ = writeln!(io::stderr(), "{}", problem.message);
        if problem.stop {
            return ExitCode::from(2);
        }
    }
    let url = found.url;

    let server = match McpServer::stdio(url, token, args.allow_privileged_dev, args.enable_raw_bus) {
        Ok(server) => Arc::new(server),
        Err(_) => {
            let _ = writeln!(
                io::stderr(),
                "Check the hub address and token. Developer flags require a literal loopback address."
            );
            return ExitCode::from(2);
        }
    };
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();

    match server.serve(stdin, stdout).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "wrath-mcp stopped: {err}.");
            ExitCode::FAILURE
        }
    }
}
