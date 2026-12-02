//! Thin binary wrapper: parse flags, boot the simulated home, print the setup banner,
//! and shut down cleanly on Ctrl-C.

use std::process::ExitCode;

use simulated_home::cli::{parse_args, USAGE};
use simulated_home::start_simulated_home;

#[tokio::main]
async fn main() -> ExitCode {
    let options = match parse_args(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("simulated-home: {err}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    if options.help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let running = match start_simulated_home(options.config).await {
        Ok(running) => running,
        Err(err) => {
            eprintln!("simulated-home: {err}");
            return ExitCode::FAILURE;
        }
    };

    println!("{}", running.startup_banner());
    println!("Press Ctrl-C to stop.");

    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("simulated-home: failed to listen for Ctrl-C: {err}");
    } else {
        println!("\nShutting down (unpublishing mDNS, stopping adapters)...");
    }

    running.shutdown().await;
    ExitCode::SUCCESS
}
