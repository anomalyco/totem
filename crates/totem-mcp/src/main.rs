//! `totem-mcp` stdio MCP server binary.
//!
//! The hub's address is found like `totem` finds it: `--url`, `$TOTEM_URL`, the address in
//! the hub's configuration on this machine (located exactly as `totemd` locates it), then
//! `http://127.0.0.1:8787`. The access token is the assistant's own (`--token` or
//! `$TOTEM_AGENT_TOKEN`), never the hub's own token: an assistant always acts as itself, so
//! its changes are marked as an assistant's and can need a person's approval.

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::io::BufReader;
use totem_daemon::locate::{self, Located};
use totem_daemon::{banner, DaemonConfig};
use totem_mcp::McpServer;

const DEFAULT_URL: &str = "http://127.0.0.1:8787";

const MISSING_TOKEN: &str = "totem-mcp needs an access token for the assistant. Create one on \
the hub's machine with\n  totemd access mint --id /principals/assistant --role agent --name \
Assistant\nthen set TOTEM_AGENT_TOKEN to it (or pass --token). The hub's own access token is \
never used here: an assistant acts as itself, with only the access you gave it, and changes \
you asked to approve wait for you.";

/// Lets an AI assistant see and control your Totem home over the Model Context Protocol (stdio).
#[derive(Debug, Parser)]
#[command(name = "totem-mcp", version, about, long_about = None)]
struct Args {
    /// The hub's address [default: the hub on this machine, or http://127.0.0.1:8787]
    #[arg(long, env = "TOTEM_URL", value_name = "URL")]
    url: Option<String>,

    /// The assistant's access token (from `totemd access mint --role agent`)
    #[arg(long, env = "TOTEM_AGENT_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// The hub's configuration file, used to find its address
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

/// The address the hub on this machine listens on, when its configuration can be read.
fn configured_url(flag: Option<&std::path::Path>) -> Option<String> {
    match locate::locate_from_env(flag) {
        Ok(Located::Found(path, _)) => DaemonConfig::load(&path)
            .ok()
            .map(|config| banner::open_url(config.daemon.bind_addr)),
        _ => None,
    }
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
    let url = args
        .url
        .filter(|u| !u.trim().is_empty())
        .or_else(|| configured_url(args.config.as_deref()))
        .unwrap_or_else(|| DEFAULT_URL.to_owned());

    let server = match McpServer::try_new(url.as_str(), token.as_str()) {
        Ok(server) => Arc::new(server),
        Err(_) => {
            let _ = writeln!(
                io::stderr(),
                "\"{url}\" is not a hub address, or the token has characters that can't be sent. \
                 Use an address like http://127.0.0.1:8787 and copy the token again."
            );
            return ExitCode::from(2);
        }
    };
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();

    match server.serve(stdin, stdout).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "totem-mcp stopped: {err}.");
            ExitCode::FAILURE
        }
    }
}
