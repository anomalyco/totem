//! `totem` binary entry point.

use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::Parser;
use totem_cli::cli::Cli;
use totem_cli::run_cli;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();

    match run_cli(cli, &mut stdin_lock, &mut stdout, &mut stderr).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            ExitCode::FAILURE
        }
    }
}
