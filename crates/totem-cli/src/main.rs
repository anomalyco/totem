//! `totem` binary entry point.

use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::Parser;
use totem_cli::cli::Cli;
use totem_cli::format::sanitize_terminal;
use totem_cli::{run_cli, CliError};
use totem_client::ClientError;

#[tokio::main]
async fn main() -> ExitCode {
    // A clap usage error must not share an exit code with a capability escalation: exit code 2 is
    // reserved for `totem adapter diff --fail-on-escalation`, so a typo exits 64 (EX_USAGE) while
    // `--help` and `--version` (which clap writes to stdout) still exit 0.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(if err.use_stderr() { 64 } else { 0 });
        }
    };
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();

    match run_cli(cli, &mut stdin_lock, &mut stdout, &mut stderr).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::AdapterExit { code, message }) => {
            let _ = writeln!(stderr, "error: {}", sanitize_terminal(&message));
            ExitCode::from(code)
        }
        Err(err) => {
            // Errors can embed server-supplied text, so strip ANSI escapes and control
            // characters before they reach the operator's terminal.
            if matches!(&err, CliError::Client(ClientError::MissingToken)) {
                let _ = writeln!(
                    stderr,
                    "error: {} (pass --token or set TOTEM_TOKEN)",
                    sanitize_terminal(&err.to_string())
                );
            } else {
                let _ = writeln!(stderr, "error: {}", sanitize_terminal(&err.to_string()));
            }
            ExitCode::FAILURE
        }
    }
}
